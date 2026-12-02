# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "rakomi"

class FakeHTTP
  attr_reader :requested

  def initialize(responses)
    @responses = responses
    @requested = []
  end

  def get(uri)
    @requested << uri.to_s
    @responses.fetch(uri.to_s) { [404, "{}"] }
  end
end

class DiscoverTest < Minitest::Test
  ISSUER = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef"
  CONFIG_URL = "#{ISSUER}/.well-known/openid-configuration".freeze
  AS_URL = "https://api.rakomi.com/.well-known/oauth-authorization-server/t/tn_0123456789abcdef0123456789abcdef"
  JWKS_URL = "#{ISSUER}/.well-known/jwks.json".freeze

  def configuration(overrides = {})
    {
      "issuer" => ISSUER,
      "authorization_endpoint" => "https://accounts.rakomi.com/authorize",
      "token_endpoint" => "#{ISSUER}/oauth/token",
      "userinfo_endpoint" => "#{ISSUER}/oauth/userinfo",
      "jwks_uri" => JWKS_URL,
      "response_types_supported" => ["code"],
      "subject_types_supported" => ["public"],
      "id_token_signing_alg_values_supported" => ["RS256"]
    }.merge(overrides)
  end

  def jwks
    { "keys" => [{ "kty" => "RSA", "kid" => "k1", "alg" => "RS256", "use" => "sig", "n" => "AQAB", "e" => "AQAB" }] }
  end

  def http(config = configuration, keys = jwks)
    FakeHTTP.new(CONFIG_URL => [200, JSON.generate(config)], JWKS_URL => [200, JSON.generate(keys)])
  end

  def assert_refused(pattern, &block)
    error = assert_raises(Rakomi::DiscoveryError, &block)
    assert_match pattern, error.message
  end

  # A bad issuer argument is a configuration error, raised before any request.
  def assert_issuer_refused(issuer, pattern)
    fake = http
    error = assert_raises(Rakomi::ConfigurationError) { Rakomi.discover(issuer, http: fake) }
    assert_match pattern, error.message
    assert_empty fake.requested
  end

  def test_discovers_configuration_and_keys
    fake = http
    discovery = Rakomi.discover(ISSUER, http: fake)

    assert_equal ISSUER, discovery.issuer
    assert_equal "https://accounts.rakomi.com/authorize", discovery.authorization_endpoint
    assert_equal "#{ISSUER}/oauth/token", discovery.token_endpoint
    assert_equal "#{ISSUER}/oauth/userinfo", discovery.userinfo_endpoint
    assert_equal "k1", discovery.keys.first["kid"]
    assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
  end

  def as_metadata(overrides = {})
    configuration(overrides).reject { |k, _| %w[subject_types_supported id_token_signing_alg_values_supported].include?(k) }
  end

  def test_discovery_uris
    uris = ->(issuer) { Rakomi::Discoverer.discovery_uris(URI(issuer)).map(&:to_s) }
    assert_equal ["https://id.example.com/.well-known/oauth-authorization-server/t/tn_x",
                  "https://id.example.com/t/tn_x/.well-known/openid-configuration"], uris.("https://id.example.com/t/tn_x")
    assert_equal uris.("https://id.example.com/t/tn_x"), uris.("https://id.example.com/t/tn_x/")
    assert_equal ["https://id.example.com:8443/.well-known/oauth-authorization-server",
                  "https://id.example.com:8443/.well-known/openid-configuration"], uris.("https://id.example.com:8443")
  end

  def test_uses_authorization_server_metadata_first
    fake = FakeHTTP.new(AS_URL => [200, JSON.generate(as_metadata)], CONFIG_URL => [200, JSON.generate(configuration)],
                        JWKS_URL => [200, JSON.generate(jwks)])
    discovery = Rakomi.discover(ISSUER, http: fake)
    assert_equal ISSUER, discovery.issuer
    assert_equal [AS_URL, JWKS_URL], fake.requested
  end

  def test_authorization_server_metadata_needs_its_required_fields
    fake = FakeHTTP.new(AS_URL => [200, JSON.generate(as_metadata.except("response_types_supported"))],
                        CONFIG_URL => [200, JSON.generate(configuration)])
    assert_refused(/oauth-authorization-server lacks response_types_supported/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL], fake.requested
  end

  def test_falls_back_to_openid_configuration_after_a_failure
    [[500, "{}"], [200, "<html>"], [200, "[]"]].each do |failure|
      fake = FakeHTTP.new(AS_URL => failure, CONFIG_URL => [200, JSON.generate(configuration)],
                          JWKS_URL => [200, JSON.generate(jwks)])
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
    end
  end

  def test_falls_back_to_openid_configuration_after_a_transport_failure
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
    def fake.get(uri)
      raise Rakomi::DiscoveryError, "timed out fetching #{uri}" if uri.to_s == AS_URL

      super
    end
    assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
  end

  def test_metadata_of_another_issuer_stops_discovery
    ["https://api.rakomi.com", "#{ISSUER}/"].each do |other|
      fake = FakeHTTP.new(AS_URL => [200, JSON.generate(as_metadata("issuer" => other))],
                          CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
      assert_refused(/oauth-authorization-server names issuer/) { Rakomi.discover(ISSUER, http: fake) }
      assert_equal [AS_URL], fake.requested
    end
  end

  def test_reports_the_last_failure_other_than_not_found
    assert_refused(/answered HTTP 503/) { Rakomi.discover(ISSUER, http: FakeHTTP.new(AS_URL => [503, ""])) }
  end

  def test_no_discovery_document
    fake = FakeHTTP.new({})
    assert_refused(/no discovery document found/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_has_no_default_issuer
    refute Rakomi.const_defined?(:DEFAULT_ISSUER)
    fake = http
    assert_raises(ArgumentError) { Rakomi.discover(http: fake) }
    assert_empty fake.requested
  end

  def test_refuses_nil_issuer_before_any_request
    assert_issuer_refused(nil, /issuer is required and has no default/)
  end

  def test_refuses_blank_issuer_before_any_request
    assert_issuer_refused("", /issuer is required and has no default/)
    assert_issuer_refused("  ", /issuer is required and has no default/)
  end

  def test_refuses_non_string_issuer
    assert_issuer_refused(URI(ISSUER), /issuer must be a string/)
  end

  def test_refuses_invalid_issuer_url
    assert_issuer_refused("https://api.rakomi.com/t/tn_ x", /issuer is not a valid URL/)
  end

  def test_configuration_error_is_a_rakomi_error
    assert_operator Rakomi::ConfigurationError, :<, Rakomi::Error
    refute_operator Rakomi::ConfigurationError, :<, Rakomi::DiscoveryError
  end

  def test_issuer_with_path_keeps_the_path
    issuer = "https://id.example.com/tenant"
    fake = FakeHTTP.new(
      "#{issuer}/.well-known/openid-configuration" => [200, JSON.generate(configuration("issuer" => issuer))],
      JWKS_URL => [200, JSON.generate(jwks)]
    )
    assert_equal issuer, Rakomi.discover(issuer, http: fake).issuer
  end

  def test_refuses_http_issuer
    assert_issuer_refused(ISSUER.sub("https:", "http:"), /issuer must be an https URL/)
  end

  def test_refuses_http_issuer_on_a_host_that_only_looks_local
    %w[http://localhost.example.com http://127.0.0.2 http://0.0.0.0 http://[::2] http://localhost@example.com
       ftp://localhost].each do |issuer|
      fake = http
      assert_raises(Rakomi::ConfigurationError, issuer) { Rakomi.discover(issuer, http: fake) }
      assert_empty fake.requested, issuer
    end
  end

  def test_accepts_http_issuer_on_a_loopback_host
    %w[http://localhost:3001 http://127.0.0.1:3001 http://[::1]:3001 http://LOCALHOST:3001].each do |base|
      issuer = "#{base}/t/tn_x"
      jwks_url = "#{base}/.well-known/jwks.json"
      fake = FakeHTTP.new(
        "#{base}/t/tn_x/.well-known/openid-configuration" =>
          [200, JSON.generate(configuration("issuer" => issuer, "jwks_uri" => jwks_url,
                                            "token_endpoint" => "#{base}/oauth/token"))],
        jwks_url => [200, JSON.generate(jwks)]
      )
      assert_equal issuer, Rakomi.discover(issuer, http: fake).issuer
    end
  end

  def test_refuses_issuer_with_query
    assert_issuer_refused("#{ISSUER}?x=1", /query or fragment/)
  end

  def test_refuses_issuer_with_fragment
    assert_issuer_refused("#{ISSUER}#x", /query or fragment/)
  end

  def test_refuses_issuer_with_userinfo
    assert_issuer_refused(ISSUER.sub("https://", "https://u:p@"), /user information/)
  end

  def test_refuses_a_document_of_another_issuer_on_the_same_host
    config = configuration("issuer" => "https://api.rakomi.com")
    assert_refused(%r{names issuer "https://api\.rakomi\.com", expected}) do
      Rakomi.discover(ISSUER, http: http(config))
    end
  end

  def test_refuses_issuer_mismatch
    config = configuration("issuer" => "https://evil.example.com")
    assert_refused(/expected "#{Regexp.escape(ISSUER)}"/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_trailing_slash_is_not_the_same_issuer
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
    assert_refused(/names issuer/) { Rakomi.discover("#{ISSUER}/", http: fake) }
  end

  def test_refuses_missing_required_field
    config = configuration
    config.delete("jwks_uri")
    config.delete("subject_types_supported")
    assert_refused(/lacks jwks_uri, subject_types_supported/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_refuses_http_jwks_uri
    config = configuration("jwks_uri" => "http://api.rakomi.com/.well-known/jwks.json")
    assert_refused(/jwks_uri must be an https URL/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_refuses_http_endpoint
    config = configuration("token_endpoint" => "http://api.rakomi.com/oauth/token")
    assert_refused(/token_endpoint must be an https URL/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_refuses_non_200
    fake = FakeHTTP.new(CONFIG_URL => [302, ""])
    assert_refused(/answered HTTP 302/) { Rakomi.discover(ISSUER, http: fake) }
  end

  def test_refuses_invalid_json
    fake = FakeHTTP.new(CONFIG_URL => [200, "<html>"])
    assert_refused(/not valid JSON/) { Rakomi.discover(ISSUER, http: fake) }
  end

  def test_refuses_non_object_json
    fake = FakeHTTP.new(CONFIG_URL => [200, "[]"])
    assert_refused(/not a JSON object/) { Rakomi.discover(ISSUER, http: fake) }
  end

  def test_refuses_empty_jwks
    assert_refused(/jwks has no keys/) { Rakomi.discover(ISSUER, http: http(configuration, { "keys" => [] })) }
  end

  def test_refuses_jwks_without_keys_array
    assert_refused(/no keys array/) { Rakomi.discover(ISSUER, http: http(configuration, { "keys" => "x" })) }
  end

  def test_results_are_frozen
    discovery = Rakomi.discover(ISSUER, http: http)
    assert_predicate discovery.configuration, :frozen?
    assert_predicate discovery.jwks, :frozen?
  end
end

class HTTPClientTest < Minitest::Test
  def test_refuses_non_https_before_connecting
    %w[http://api.rakomi.com/x http://localhost.example.com/x http://127.0.0.2/x].each do |url|
      called = false
      with_net_http_start(->(*_args, **_kwargs) { called = true }) do
        error = assert_raises(Rakomi::DiscoveryError) { Rakomi::HTTPClient.new.get(URI(url)) }
        assert_match(/non-https/, error.message)
      end
      refute called, url
    end
  end

  def test_permits_plain_http_only_on_a_loopback_host
    %w[http://localhost:3001/x http://127.0.0.1/x http://[::1]:3001/x https://api.rakomi.com/x].each do |url|
      assert Rakomi::HTTPClient.permitted?(URI(url)), url
    end
    %w[http://api.rakomi.com/x http://localhost.example.com/x http://127.0.0.2/x http://[::2]/x ftp://localhost/x
       https:/x].each do |url|
      refute Rakomi::HTTPClient.permitted?(URI(url)), url
    end
  end

  def test_connects_without_tls_to_a_loopback_host
    seen = nil
    capture = lambda do |host, port, **options|
      seen = [host, port, options]
      raise Net::ReadTimeout
    end
    with_net_http_start(capture) do
      assert_raises(Rakomi::DiscoveryError) { Rakomi::HTTPClient.new.get(URI("http://[::1]:3001/x")) }
    end
    assert_equal "::1", seen[0]
    assert_equal 3001, seen[1]
    assert_equal false, seen[2][:use_ssl]
    refute seen[2].key?(:verify_mode)
  end

  def test_wraps_timeouts
    client = Rakomi::HTTPClient.new
    raise_timeout = ->(*_args, **_kwargs) { raise Net::OpenTimeout }
    with_net_http_start(raise_timeout) do
      error = assert_raises(Rakomi::DiscoveryError) { client.get(URI("https://api.rakomi.com/x")) }
      assert_match(/timed out/, error.message)
    end
  end

  def test_passes_timeouts_and_peer_verification
    seen = nil
    capture = lambda do |_host, _port, **options|
      seen = options
      raise Net::ReadTimeout
    end
    with_net_http_start(capture) do
      assert_raises(Rakomi::DiscoveryError) do
        Rakomi::HTTPClient.new(open_timeout: 2, read_timeout: 3).get(URI("https://api.rakomi.com/x"))
      end
    end
    assert_equal true, seen[:use_ssl]
    assert_equal OpenSSL::SSL::VERIFY_PEER, seen[:verify_mode]
    assert_equal 2, seen[:open_timeout]
    assert_equal 3, seen[:read_timeout]
  end

  private

  def with_net_http_start(replacement)
    original = Net::HTTP.method(:start)
    Net::HTTP.singleton_class.send(:remove_method, :start)
    Net::HTTP.define_singleton_method(:start, &replacement)
    yield
  ensure
    Net::HTTP.singleton_class.send(:remove_method, :start)
    Net::HTTP.define_singleton_method(:start, original)
  end
end
