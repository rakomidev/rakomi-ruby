# frozen_string_literal: true

require "minitest/autorun"
require "digest"
require "json"
require "uri"
require "rakomi"

# Runs the shared conformance vectors of the Rakomi server-side SDKs (conformance/v1 at the root of this repository,
# synced from their source; never edited here) against Rakomi::Client. Every file of the manifest must name an
# operation this runner knows, or the run fails.
module Conformance
  DIR = File.expand_path("../../conformance/v1", __dir__)

  # A transport that answers from a vector: the requests of its discovery fixture any number of times, every other
  # request with the next scripted exchange after checking it.
  class Transport
    attr_reader :failures

    def initialize(fixture, exchanges, clock)
      @fixture = fixture ? fixture.fetch("exchanges") : []
      @exchanges = exchanges.dup
      @clock = clock
      @failures = []
    end

    def call(method, url, headers, body)
      served = @fixture.find { |e| e["request"]["method"] == method && e["request"]["url"] == url }
      return answer(served["response"]) if served

      exchange = @exchanges.shift
      unless exchange
        fail_with("unexpected request #{method} #{url}")
      end

      check(exchange["request"], method, url, headers, body)
      answer(exchange["response"])
    end

    def leftover
      @exchanges
    end

    private

    def fail_with(message)
      @failures << message
      raise IOError, "conformance transport: #{message}"
    end

    def check(expected, method, url, headers, body)
      fail_with("expected #{expected["method"]} #{expected["url"]}, got #{method} #{url}") unless
        expected["method"] == method && expected["url"] == url
      sent = headers.to_h { |name, value| [name.to_s.downcase, value] }
      (expected["headers"] || {}).each do |name, value|
        fail_with("header #{name}: expected #{value.inspect}, got #{sent[name.downcase].inspect}") unless
          sent[name.downcase] == value
      end
      (expected["headers_absent"] || []).each do |name|
        fail_with("header #{name} must be absent") if sent.key?(name.downcase)
      end
      form = URI.decode_www_form(body.to_s)
      (expected["form"] || {}).each do |name, value|
        values = form.select { |(n, _)| n == name }.map(&:last)
        fail_with("form #{name}: expected [#{value.inspect}], got #{values.inspect}") unless values == [value]
      end
      (expected["form_absent"] || []).each do |name|
        fail_with("form #{name} must be absent") if form.any? { |(n, _)| n == name }
      end
    end

    def answer(response)
      @clock.advance(response["delay_seconds"] || 0)
      raise Rakomi::Transport::NotSent, "not sent" if response["not_sent"]
      raise IOError, "no answer" if response["network_error"]

      body = response["body"]
      body = JSON.generate(body) if body.is_a?(Hash) || body.is_a?(Array)
      headers = (response["headers"] || {}).to_h { |name, value| [name.downcase, value] }
      Rakomi::Response.new(response.fetch("status"), headers, body.to_s)
    end
  end

  class Clock
    def initialize(now)
      @now = now.to_f
    end

    def call
      @now
    end

    def advance(seconds)
      @now += seconds
    end
  end

  OPERATIONS = {
    "new_client" => ->(_client, _input) { {} },
    "discover" => lambda do |client, _input|
      d = client.discover
      %w[issuer authorization_endpoint token_endpoint revocation_endpoint end_session_endpoint jwks_uri
         userinfo_endpoint authorization_response_iss_parameter_supported code_challenge_methods_supported]
        .to_h { |name| [name, d.public_send(name)] }
    end,
    "build_authorization_request" => lambda do |client, input|
      args = { redirect_uri: input["redirect_uri"] }
      args[:scope] = input["scope"] if input.key?("scope")
      args[:extra] = input["extra"] if input.key?("extra")
      client.build_authorization_request(**args).to_h.transform_keys(&:to_s)
    end,
    "validate_callback" => lambda do |client, input|
      { "code" => client.validate_callback(input["query"], expected_state: input["expected_state"]) }
    end,
    "exchange_code" => lambda do |client, input|
      client.exchange_code(input["code"], code_verifier: input["code_verifier"], redirect_uri: input["redirect_uri"],
                                          nonce: input["nonce"]).to_h.transform_keys(&:to_s)
    end,
    "refresh_token" => lambda do |client, input|
      client.refresh_token(input["refresh_token"], scope: input["scope"]).to_h.transform_keys(&:to_s)
    end,
    "revoke_token" => lambda do |client, input|
      args = input.key?("token_type_hint") ? { token_type_hint: input["token_type_hint"] } : {}
      client.revoke_token(input["token"], **args)
      {}
    end,
    "build_end_session_url" => lambda do |client, input|
      client.build_end_session_url(**input.transform_keys(&:to_sym)).to_h.transform_keys(&:to_s)
    end,
    "verify_access_token" => lambda do |client, input|
      args = input.except("token").transform_keys(&:to_sym)
      verified = client.verify_access_token(input["token"], **args)
      { "claims" => verified.claims, "client_id" => verified.client_id, "user_id" => verified.user_id,
        "is_m2m" => verified.m2m? }
    end
  }.freeze

  module_function

  def read(path)
    JSON.parse(File.read(File.join(DIR, path)))
  end

  def manifest
    read("manifest.json")
  end

  def b64url_sha256(value)
    [Digest::SHA256.digest(value)].pack("m0").tr("+/", "-_").delete("=")
  end
end

class ConformanceTest < Minitest::Test
  def self.vector_test(file)
    define_method("test_#{file.delete_suffix(".json").tr("/-", "__")}") { run_vector(file) }
  end

  Conformance.manifest.fetch("files").each { |file| vector_test(file) }

  def test_the_manifest_lists_only_operations_this_runner_knows
    unknown = Conformance.manifest.fetch("files").reject do |file|
      Conformance::OPERATIONS.key?(Conformance.read(file)["operation"])
    end
    assert_empty unknown
  end

  private

  def run_vector(file)
    vector = Conformance.read(file)
    operation = Conformance::OPERATIONS.fetch(vector["operation"]) { flunk "#{file}: unknown operation" }
    clock = Conformance::Clock.new(vector.fetch("now"))
    fixture = vector["discovery"] && Conformance.read(vector["discovery"])
    transport = Conformance::Transport.new(fixture, vector.fetch("exchanges"), clock)
    config = vector.fetch("config").transform_keys(&:to_sym)
    expect = vector.fetch("expect")

    result = nil
    error = nil
    begin
      client = Rakomi::Client.new(**config, http: transport, clock: clock, logger: QuietLogger)
      result = operation.call(client, vector.fetch("input"))
    rescue Rakomi::Error => e
      error = e
    end

    assert_empty transport.failures, "#{file}: transport"
    assert_empty transport.leftover.map { |e| e["request"]["url"] }, "#{file}: exchanges never requested"
    if expect.key?("error")
      check_error(file, expect["error"], error, result)
    else
      refute error, "#{file}: unexpected #{error&.code}: #{error&.message}"
      check_fields(file, expect["result"] || {}, result, result)
      check_url(file, expect["url"], result) if expect.key?("url")
    end
  end

  def check_error(file, expected, error, result)
    assert error, "#{file}: expected #{expected["code"]}, got a result #{result.inspect[0, 200]}"
    assert_equal expected["code"], error.code, "#{file}: code (#{error.message})"
    %w[status error error_description request_id retry_after_seconds].each do |field|
      assert_equal expected[field], error.public_send(field), "#{file}: #{field}" if expected.key?(field)
    end
    (expected["message_excludes"] || []).each do |secret|
      refute_includes error.message, secret, "#{file}: the message quotes a secret"
    end
  end

  def check_fields(file, expected, actual, result)
    expected.each do |name, matcher|
      value = actual.is_a?(Hash) ? actual[name] : nil
      check_value("#{file}: #{name}", matcher, value, result)
    end
  end

  def check_value(label, matcher, value, result)
    if matcher.is_a?(Hash) && matcher.keys.length == 1 && matcher.keys.first.start_with?("$")
      kind, arg = matcher.first
      case kind
      when "$pattern" then assert_match Regexp.new(arg), value.to_s, label
      when "$s256" then assert_equal Conformance.b64url_sha256(result.fetch(arg)), value, label
      when "$result" then assert_equal result.fetch(arg), value, label
      when "$absent" then assert_nil value, label
      else flunk "#{label}: unknown matcher #{kind}"
      end
    elsif matcher.is_a?(Hash)
      assert_kind_of Hash, value, label
      check_fields(label, matcher, value, result)
    else
      assert_equal matcher, value, label
    end
  end

  def check_url(file, expected, result)
    uri = URI.parse(result.fetch("url"))
    base = "#{uri.scheme}://#{uri.host}#{":#{uri.port}" unless uri.port == uri.default_port}#{uri.path}"
    assert_equal expected["base"], base, "#{file}: url base"
    params = URI.decode_www_form(uri.query.to_s)
    names = params.map(&:first)
    if expected["params_exact"]
      assert_equal names.uniq, names, "#{file}: a repeated parameter"
      assert_equal expected["params"].keys.sort, names.sort, "#{file}: url parameters"
    end
    expected["params"].each do |name, matcher|
      check_value("#{file}: url #{name}", matcher, params.to_h[name], result)
    end
  end

  # Swallows the warning of a failed revocation of a dropped answer, which some vectors provoke on purpose.
  module QuietLogger
    def self.warn(_message); end
  end
end
