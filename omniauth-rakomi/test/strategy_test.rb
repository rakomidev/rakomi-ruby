# frozen_string_literal: true

require "minitest/autorun"
require "rack/test"
require "json"
require "openssl"
require "uri"
require "stringio"
require "logger"
require "omniauth-rakomi"

OmniAuth.config.logger = Logger.new(IO::NULL)
OmniAuth.config.request_validation_phase = nil
OmniAuth.config.full_host = "https://app.test"

# A Rakomi issuer behind the transport contract of Rakomi::Transport: discovery, keys, token and revocation
# endpoints. It records every request, reads client authentication as RFC 6749 section 2.3 says, and signs ID tokens
# with a key of its own.
class FakeIssuer
  ISSUER = "https://issuer.test/t/tn_test"
  KEY = OpenSSL::PKey::RSA.new(2048)

  attr_reader :requests
  attr_accessor :token_answer, :revocation_status, :nonce_override, :end_session, :metadata_delay

  def initialize(client_id: "client-1", client_secret: "s3cr%t /+")
    @client_id = client_id
    @client_secret = client_secret
    @requests = []
    @revocation_status = 200
    @end_session = true
  end

  def self.b64(bytes)
    [bytes].pack("m0").tr("+/", "-_").delete("=")
  end

  def metadata
    doc = {
      issuer: ISSUER, authorization_endpoint: "#{ISSUER}/oauth/authorize", token_endpoint: "#{ISSUER}/oauth/token",
      revocation_endpoint: "#{ISSUER}/oauth/revoke", jwks_uri: "#{ISSUER}/.well-known/jwks.json",
      response_types_supported: ["code"], code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true
    }
    doc[:end_session_endpoint] = "#{ISSUER}/oauth/logout" if end_session
    doc
  end

  def jwks
    { keys: [{ kty: "RSA", kid: "k1", alg: "RS256", use: "sig", n: self.class.b64(KEY.n.to_s(2)),
               e: self.class.b64(KEY.e.to_s(2)) }] }
  end

  def id_token(nonce, **claims)
    now = Time.now.to_i
    payload = { iss: ISSUER, sub: "user-1", aud: @client_id, exp: now + 300, iat: now, nonce: nonce,
                email: "user@example.test", name: "Ada" }.merge(claims)
    input = "#{self.class.b64(JSON.generate(alg: "RS256", kid: "k1", typ: "JWT"))}.#{self.class.b64(JSON.generate(payload))}"
    "#{input}.#{self.class.b64(KEY.sign("SHA256", input))}"
  end

  def call(method, url, headers, body)
    @requests << { method: method, url: url, headers: headers, form: URI.decode_www_form(body.to_s).to_h }
    sleep metadata_delay if metadata_delay && url.include?("/.well-known/oauth-authorization-server/")
    case url
    when "https://issuer.test/.well-known/oauth-authorization-server/t/tn_test" then json(200, metadata)
    when "#{ISSUER}/.well-known/jwks.json" then json(200, jwks)
    when "#{ISSUER}/oauth/token" then token(headers, URI.decode_www_form(body).to_h)
    when "#{ISSUER}/oauth/revoke" then json(revocation_status, {})
    else raise IOError, "unexpected #{url}"
    end
  end

  # The code is "code-<nonce>", so the ID token can carry the nonce of the sign-in.
  def token(headers, form)
    return json(401, error: "invalid_client") unless authenticated?(headers, form)
    return json(400, error: "invalid_grant") unless form["code_verifier"].is_a?(String)

    nonce = nonce_override || form["code"].delete_prefix("code-")
    answer = { access_token: "at-1", token_type: "Bearer", expires_in: 900, refresh_token: "rt-1",
               id_token: id_token(nonce), scope: "openid profile email" }
    json(200, token_answer ? token_answer.call(answer) : answer)
  end

  def authenticated?(headers, form)
    basic = headers["authorization"]
    if basic
      return false if form.key?("client_secret")

      id, secret = basic.delete_prefix("Basic ").unpack1("m0").split(":", 2).map { |p| URI.decode_www_form_component(p) }
      return id == @client_id && secret == @client_secret
    end
    form["client_id"] == @client_id && form["client_secret"] == @client_secret
  end

  def json(status, body)
    Rakomi::Response.new(status, { "content-type" => "application/json" }, JSON.generate(body))
  end
end

class StrategyTest < Minitest::Test
  include Rack::Test::Methods

  def setup
    OmniAuth::Rakomi::Clients.clear
    @issuer = FakeIssuer.new
    @options = { issuer: FakeIssuer::ISSUER, client_id: "client-1", client_secret: "s3cr%t /+", http: @issuer,
                 post_logout_redirect_uri: "https://app.test/bye" }
  end

  # One session for the whole test, as a browser with a session cookie would have.
  class MemorySession
    def initialize(app, store)
      @app = app
      @store = store
    end

    def call(env)
      env["rack.session"] = @store
      @app.call(env)
    end
  end

  def app
    options = @options
    session = (@session ||= {})
    Rack::Builder.new do
      use MemorySession, session
      use OmniAuth::Builder do
        provider :rakomi, **options
      end
      run lambda { |env|
        auth = env["omniauth.auth"]
        body = auth ? JSON.generate(uid: auth.uid, info: auth.info.to_h, credentials: auth.credentials.to_h) : "app"
        [200, { "content-type" => "application/json" }, [body]]
      }
    end
  end

  def sign_in(params = {})
    post "/auth/rakomi", params
    assert_equal 302, last_response.status
    URI.parse(last_response.location)
  end

  def callback_with(location, **override)
    query = URI.decode_www_form(location.query).to_h
    get "/auth/rakomi/callback",
        { "code" => "code-#{query["nonce"]}", "state" => query["state"], "iss" => FakeIssuer::ISSUER }.merge(override)
  end

  def failure
    last_response.location && URI.decode_www_form(URI.parse(last_response.location).query.to_s).to_h["message"]
  end

  def test_a_sign_in_completes_with_basic
    location = sign_in
    query = URI.decode_www_form(location.query).to_h
    assert_equal "#{FakeIssuer::ISSUER}/oauth/authorize", "#{location.scheme}://#{location.host}#{location.path}"
    assert_equal "S256", query["code_challenge_method"]
    assert_equal "https://app.test/auth/rakomi/callback", query["redirect_uri"]
    callback_with(location)
    assert_equal 200, last_response.status, failure.to_s
    auth = JSON.parse(last_response.body)
    assert_equal "user-1", auth["uid"]
    assert_equal "user@example.test", auth["info"]["email"]
    assert_equal "rt-1", auth["credentials"]["refresh_token"]
    token_request = @issuer.requests.find { |r| r[:url].end_with?("/oauth/token") }
    assert token_request[:headers]["authorization"]
    refute token_request[:form].key?("client_secret")
    assert_equal query["redirect_uri"], token_request[:form]["redirect_uri"]
  end

  def test_a_sign_in_completes_with_client_secret_post
    @options[:client_auth_method] = "client_secret_post"
    callback_with(sign_in)
    assert_equal 200, last_response.status, failure.to_s
    token_request = @issuer.requests.find { |r| r[:url].end_with?("/oauth/token") }
    refute token_request[:headers].key?("authorization")
    assert_equal "client-1", token_request[:form]["client_id"]
  end

  def test_sign_in_request_options_reach_the_authorization_request
    location = sign_in("login_hint" => "ada@example.test", "prompt" => "login", "foo" => "bar")
    query = URI.decode_www_form(location.query).to_h
    assert_equal "ada@example.test", query["login_hint"]
    assert_equal "login", query["prompt"]
    refute query.key?("foo")
  end

  def test_a_wrong_state_fails_as_csrf
    callback_with(sign_in, "state" => "other")
    assert_equal "csrf_detected", failure
    assert_empty(@issuer.requests.select { |r| r[:url].end_with?("/oauth/token") })
  end

  def test_a_stored_sign_in_request_without_nonce_fails_as_csrf
    location = sign_in
    @session["omniauth.rakomi.authorize"].delete("nonce")
    callback_with(location)
    assert_equal "csrf_detected", failure
    assert_empty(@issuer.requests.select { |r| r[:url].end_with?("/oauth/token") })
  end

  def test_a_callback_without_iss_fails
    location = sign_in
    query = URI.decode_www_form(location.query).to_h
    get "/auth/rakomi/callback", "code" => "code-#{query["nonce"]}", "state" => query["state"]
    assert_equal "oauth_issuer_mismatch", failure
  end

  def test_a_callback_that_repeats_a_parameter_fails
    query = URI.decode_www_form(sign_in.query).to_h
    pairs = [["code", "code-#{query["nonce"]}"], ["state", query["state"]], ["iss", FakeIssuer::ISSUER], ["code", "other"]]
    get "/auth/rakomi/callback?#{URI.encode_www_form(pairs)}"
    assert_equal "oauth_invalid_request", failure
    assert_empty(@issuer.requests.select { |r| r[:url].end_with?("/oauth/token") })
  end

  def test_a_callback_is_used_once
    location = sign_in
    callback_with(location)
    assert_equal 200, last_response.status
    callback_with(location)
    assert_equal "csrf_detected", failure
  end

  def test_an_error_from_the_issuer_fails_with_its_code
    location = sign_in
    query = URI.decode_www_form(location.query).to_h
    get "/auth/rakomi/callback", "error" => "access_denied", "state" => query["state"], "iss" => FakeIssuer::ISSUER
    assert_equal "oauth_access_denied", failure
  end

  def test_an_id_token_with_another_nonce_fails_and_its_tokens_are_revoked
    @issuer.nonce_override = "another"
    callback_with(sign_in)
    assert_equal "token_invalid_nonce", failure
    revocations = @issuer.requests.select { |r| r[:url].end_with?("/oauth/revoke") }
    assert_equal [%w[rt-1 refresh_token], %w[at-1 access_token]],
                 revocations.map { |r| r[:form].values_at("token", "token_type_hint") }
  end

  def test_an_id_token_of_another_issuer_fails
    @issuer.token_answer = lambda do |answer|
      nonce = JSON.parse(answer[:id_token].split(".")[1].tr("-_", "+/").unpack1("m"))["nonce"]
      answer.merge(id_token: @issuer.id_token(nonce, iss: "#{FakeIssuer::ISSUER}/"))
    end
    callback_with(sign_in)
    assert_equal "token_invalid_issuer", failure
  end

  def test_an_answer_without_id_token_fails_and_is_revoked
    @issuer.token_answer = ->(answer) { answer.except(:id_token) }
    callback_with(sign_in)
    assert_equal "missing_id_token", failure
    revocations = @issuer.requests.select { |r| r[:url].end_with?("/oauth/revoke") }
    assert_equal [%w[rt-1 refresh_token], %w[at-1 access_token]],
                 revocations.map { |r| r[:form].values_at("token", "token_type_hint") }
  end

  def test_a_failed_refresh_token_revocation_still_revokes_the_access_token
    @issuer.token_answer = ->(answer) { answer.except(:id_token) }
    @issuer.revocation_status = 503
    callback_with(sign_in)
    assert_equal "missing_id_token", failure
    revocations = @issuer.requests.select { |r| r[:url].end_with?("/oauth/revoke") }
    assert_equal %w[rt-1 at-1], revocations.map { |r| r[:form]["token"] }
  end

  def revocations
    @issuer.requests.select { |r| r[:url].end_with?("/oauth/revoke") }
  end

  def with_log
    io = StringIO.new
    previous = OmniAuth.config.logger
    OmniAuth.config.logger = Logger.new(io)
    yield
    io.string
  ensure
    OmniAuth.config.logger = previous
  end

  def test_the_warnings_of_failed_revocations_omit_the_tokens
    @issuer.token_answer = ->(answer) { answer.except(:id_token).merge(access_token: "at-dropped", refresh_token: "rt-dropped") }
    @issuer.revocation_status = 503
    log = with_log { callback_with(sign_in) }
    assert_equal "missing_id_token", failure
    assert_equal 2, log.scan("of a dropped token answer was not revoked").length
    refute_includes log, "at-dropped"
    refute_includes log, "rt-dropped"
  end

  def test_an_unexpected_revocation_failure_keeps_the_failure_and_omits_the_token
    @issuer.token_answer = ->(answer) { answer.except(:id_token).merge(access_token: "at-dropped", refresh_token: "rt-dropped") }
    location = sign_in
    client = OmniAuth::Rakomi::Clients.fetch(issuer: FakeIssuer::ISSUER, client_id: "client-1", client_secret: "s3cr%t /+",
                                             client_auth_method: nil, clock_tolerance: 30, timeout: nil,
                                             http: @issuer)
    tried = []
    client.define_singleton_method(:revoke_token) do |token, **|
      tried << token
      raise ArgumentError, "unexpected #{token}"
    end
    log = with_log { callback_with(location) }
    assert_equal "missing_id_token", failure
    assert_equal %w[rt-dropped at-dropped], tried
    assert_equal 2, log.scan("(ArgumentError)").length
    refute_includes log, "at-dropped"
    refute_includes log, "rt-dropped"
  end

  def test_an_answer_without_a_refresh_token_has_only_its_access_token_revoked
    @issuer.token_answer = ->(answer) { answer.except(:id_token, :refresh_token) }
    callback_with(sign_in)
    assert_equal "missing_id_token", failure
    assert_equal [%w[at-1 access_token]], revocations.map { |r| r[:form].values_at("token", "token_type_hint") }
  end

  def test_a_dropped_answer_is_revoked_with_client_secret_post
    @options[:client_auth_method] = "client_secret_post"
    @issuer.token_answer = ->(answer) { answer.except(:id_token) }
    callback_with(sign_in)
    assert_equal "missing_id_token", failure
    assert_equal 2, revocations.length
    revocations.each do |r|
      refute r[:headers].key?("authorization")
      assert_equal ["client-1", "s3cr%t /+"], r[:form].values_at("client_id", "client_secret")
    end
  end

  def test_dropping_without_a_token_set_sends_nothing
    strategy = OmniAuth::Strategies::Rakomi.new(->(_env) { [200, {}, []] }, **@options)
    strategy.send(:drop_token_set)
    assert_empty revocations
  end

  def test_a_wrong_secret_fails_as_invalid_client
    @options[:client_secret] = "wrong"
    callback_with(sign_in)
    assert_equal "oauth_invalid_client", failure
  end

  def test_the_issuer_is_required
    @options.delete(:issuer)
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) { post "/auth/rakomi" }
    assert_equal :missing_issuer, error.reason
  end

  def test_an_http_issuer_is_refused
    @options[:issuer] = "http://issuer.test/t/tn_test"
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) { post "/auth/rakomi" }
    assert_equal :invalid_issuer, error.reason
    assert_empty @issuer.requests
  end

  def test_the_timeout_option_bounds_discovery
    @options[:timeout] = 0.3
    @issuer.metadata_delay = 5
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    post "/auth/rakomi"
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
    assert_equal "discovery_failed", failure
    @issuer.metadata_delay = nil
    sign_in
  end

  def test_a_bad_timeout_is_refused
    @options[:timeout] = 0
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) { post "/auth/rakomi" }
    assert_equal :invalid_option, error.reason
  end

  def test_an_issuer_from_the_setup_phase_is_checked
    @options = @options.merge(issuer: nil, setup: ->(env) { env["omniauth.strategy"].options.issuer = "http://bad.test" })
    post "/auth/rakomi"
    assert_equal "invalid_issuer", failure
  end

  def test_logout_redirects_to_end_session_with_the_kept_id_token
    callback_with(sign_in)
    @session["omniauth.rakomi.id_token"] = "id-token-1"
    post "/auth/rakomi/logout"
    assert_equal 302, last_response.status
    location = URI.parse(last_response.location)
    query = URI.decode_www_form(location.query).to_h
    assert_equal "#{FakeIssuer::ISSUER}/oauth/logout", "#{location.scheme}://#{location.host}#{location.path}"
    assert_equal "client-1", query["client_id"]
    assert_equal "https://app.test/bye", query["post_logout_redirect_uri"]
    assert_match(/\A[A-Za-z0-9_-]{43}\z/, query["state"])
    assert_equal "id-token-1", query["id_token_hint"]
    assert_equal query["state"], @session["omniauth.rakomi.logout_state"]
    refute @session.key?("omniauth.rakomi.id_token")
  end

  def test_logout_on_get_goes_to_the_app
    get "/auth/rakomi/logout"
    assert_equal 200, last_response.status
    assert_equal "app", last_response.body
  end

  def test_logout_without_end_session_endpoint_goes_to_the_app
    @issuer.end_session = false
    post "/auth/rakomi/logout"
    assert_equal "app", last_response.body
  end

  def test_logout_fails_a_request_that_fails_the_csrf_check
    OmniAuth.config.request_validation_phase = ->(_env) { raise OmniAuth::AuthenticityError, "bad token" }
    post "/auth/rakomi/logout"
    assert_equal "authenticity_error", failure
  ensure
    OmniAuth.config.request_validation_phase = nil
  end

  def test_the_strategy_reads_the_id_token_hint_from_the_session
    strategy = OmniAuth::Strategies::Rakomi.new(->(_env) { [200, {}, []] }, **@options)
    session = { strategy.id_token_session_key => "id-token-1" }
    env = Rack::MockRequest.env_for("/auth/rakomi/logout", method: "POST", "rack.session" => session)
    status, headers, = strategy.call(env)
    assert_equal 302, status
    assert_equal "id-token-1", URI.decode_www_form(URI.parse(headers["location"] || headers["Location"]).query).to_h["id_token_hint"]
    refute session.key?(strategy.id_token_session_key)
    assert session[strategy.logout_state_session_key]
  end
end
