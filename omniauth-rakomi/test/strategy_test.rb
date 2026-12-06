# frozen_string_literal: true

require "minitest/autorun"
require "rack/test"
require "socket"
require "delegate"
require "omniauth-rakomi"

# A plain-http server on 127.0.0.1 that answers every request with the block's raw response and records what it
# received, for tests of the real HTTP stack of rack-oauth2 and openid_connect.
class RecordingServer
  attr_reader :port, :received

  def initialize(&answer)
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @received = Queue.new
    @thread = Thread.new do
      Thread.current.report_on_exception = false
      loop do
        socket = @server.accept
        begin
          data = +""
          data << socket.readpartial(65_536) until (head_end = data.index("\r\n\r\n"))
          length = data[/^content-length: *(\d+)/i, 1].to_i
          data << socket.readpartial(65_536) while data.bytesize < head_end + 4 + length
          @received << data
          socket.write(answer.call(data))
        rescue IOError, SystemCallError
          nil
        ensure
          socket.close
        end
      end
    end
  end

  def url(path)
    "http://127.0.0.1:#{@port}#{path}"
  end

  def close
    @thread.kill
    @server.close
  end
end

OmniAuth.config.logger = Logger.new(IO::NULL)
OmniAuth.config.request_validation_phase = nil

class StrategyTest < Minitest::Test
  include Rack::Test::Methods

  ISSUER = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef"

  def discovery_for(issuer)
    Rakomi::Discovery.new(
      configuration: {
        "issuer" => issuer,
        "authorization_endpoint" => "https://accounts.rakomi.com/authorize",
        "token_endpoint" => "#{ISSUER}/oauth/token",
        "userinfo_endpoint" => "#{ISSUER}/oauth/userinfo",
        "jwks_uri" => "#{ISSUER}/.well-known/jwks.json"
      },
      jwks: { "keys" => [{ "kty" => "RSA", "kid" => "k1", "n" => "AQAB", "e" => "AQAB" }] }
    )
  end

  def setup
    OmniAuth::Rakomi::DiscoveryCache.clear
    @discovered_issuers = []
    discovered = @discovered_issuers
    test = self
    @original_discover = Rakomi.method(:discover)
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |issuer, **|
      discovered << issuer
      test.discovery_for(issuer)
    end
    # The strategy must never use omniauth_openid_connect's own discovery.
    @config_class = ::OpenIDConnect::Discovery::Provider::Config
    @original_config_discover = @config_class.method(:discover!)
    @config_class.singleton_class.send(:remove_method, :discover!)
    @config_class.define_singleton_method(:discover!) { |*| raise "omniauth_openid_connect discovery was used" }
    @strategy_options = { issuer: ISSUER }
  end

  def teardown
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover, @original_discover)
    @config_class.singleton_class.send(:remove_method, :discover!)
    @config_class.define_singleton_method(:discover!, @original_config_discover)
  end

  CLIENT_OPTIONS = { identifier: "client-123", redirect_uri: "https://app.example.com/auth/rakomi/callback" }.freeze

  def app
    @app_override || build_app(@strategy_options)
  end

  def build_app(strategy_options)
    options = { client_options: CLIENT_OPTIONS.dup }.merge(strategy_options)
    Rack::Builder.new do
      use OmniAuth::Builder do
        provider :rakomi, options
      end
      run ->(_env) { [404, {}, ["not found"]] }
    end
  end

  # OmniAuth::Builder builds its strategies on the first request through it, so any request raises.
  def assert_issuer_refused(strategy_options, pattern)
    request = Rack::MockRequest.new(build_app(strategy_options))
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) { request.get("/") }
    assert_match pattern, error.message
    assert_empty @discovered_issuers
  end

  def test_refuses_a_missing_issuer_when_the_strategy_is_built
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) do
      OmniAuth::Strategies::Rakomi.new(->(_env) { [404, {}, []] }, client_options: CLIENT_OPTIONS.dup)
    end
    assert_match(/issuer is required/, error.message)
    assert_empty @discovered_issuers
  end

  def authorize_redirect
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_equal 302, last_response.status
    location = URI(last_response.headers["Location"])
    [location, URI.decode_www_form(location.query).to_h]
  end

  def test_strategy_is_registered_as_rakomi
    assert_equal "rakomi", OmniAuth::Strategies::Rakomi.default_options[:name]
    assert_operator OmniAuth::Strategies::Rakomi, :<, OmniAuth::Strategies::OpenIDConnect
  end

  def test_defaults
    options = OmniAuth::Strategies::Rakomi.default_options
    assert_nil options[:issuer]
    assert_nil options[:client_options][:host]
    assert_equal true, options[:discovery]
    assert_equal true, options[:pkce]
    assert_equal "code", options[:response_type]
    assert_equal %i[openid email profile], options[:scope]
  end

  def test_has_no_default_issuer
    refute OmniAuth::Strategies::Rakomi.const_defined?(:DEFAULT_ISSUER)
    assert_issuer_refused({}, /issuer is required and has no default/)
  end

  def test_refuses_nil_and_blank_issuers
    assert_issuer_refused({ issuer: nil }, /issuer is required/)
    assert_issuer_refused({ issuer: "" }, /issuer is required/)
    assert_issuer_refused({ issuer: "   " }, /issuer is required/)
  end

  def test_refuses_a_non_string_issuer
    assert_issuer_refused({ issuer: URI(ISSUER) }, /issuer must be a string/)
  end

  def test_refuses_an_invalid_issuer_url
    assert_issuer_refused({ issuer: "https://api.rakomi.com/t/tn_ x" }, /issuer is not a valid URL/)
  end

  def test_refuses_an_issuer_that_is_not_valid_utf8_with_the_bytes_escaped
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) do
      Rack::MockRequest.new(build_app(issuer: "#{ISSUER}\xFF\u202E".dup.force_encoding(Encoding::UTF_8))).get("/")
    end
    assert_match(/issuer is not a valid URL/, error.message)
    assert_includes error.message, '\xFF\u202E'
    assert_empty @discovered_issuers
  end

  def test_refuses_an_http_issuer_other_than_localhost
    assert_issuer_refused({ issuer: ISSUER.sub("https:", "http:") }, /issuer must be an https URL/)
    assert_issuer_refused({ issuer: "api.rakomi.com/t/tn_x" }, /issuer must be an https URL/)
  end

  def test_refuses_an_http_issuer_on_a_loopback_lookalike
    %w[http://127.0.0.1.evil.com http://127.0.0.1.evil.com:3001/t/tn_x http://[::ffff:127.0.0.1]
       http://[::ffff:127.0.0.1]:3001/t/tn_x].each do |issuer|
      assert_issuer_refused({ issuer: issuer }, /issuer must be an https URL/)
    end
  end

  def test_refuses_an_issuer_with_query_fragment_or_userinfo
    assert_issuer_refused({ issuer: "#{ISSUER}?x=1" }, /query or fragment/)
    assert_issuer_refused({ issuer: "#{ISSUER}#x" }, /query or fragment/)
    assert_issuer_refused({ issuer: ISSUER.sub("https://", "https://u:p@") }, /user information/)
  end

  def test_accepts_an_http_issuer_on_localhost
    issuer = "http://localhost:3001/t/tn_0123456789abcdef0123456789abcdef"
    @strategy_options = { issuer: issuer }
    authorize_redirect
    assert_equal [issuer], @discovered_issuers
  end

  def assert_failed_with(key)
    assert_equal 302, last_response.status
    assert_equal "/auth/failure", URI(last_response.headers["Location"]).path
    assert_equal key, URI.decode_www_form(URI(last_response.headers["Location"]).query).to_h["message"]
    assert_kind_of OmniAuth::Rakomi::ConfigurationError, last_request.env["omniauth.error"]
  end

  def test_a_setup_phase_without_an_issuer_fails_before_discovery
    @strategy_options = { setup: ->(_env) {} }
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_failed_with "missing_issuer"
    get "/auth/rakomi/callback", { "code" => "c", "state" => "s" }, "rack.session" => { "omniauth.state" => "s" }
    assert_failed_with "missing_issuer"
    post "/auth/rakomi/logout", {}, "rack.session" => {}
    assert_failed_with "missing_issuer"
    assert_empty @discovered_issuers
  end

  def test_a_setup_phase_with_an_invalid_issuer_fails_before_discovery
    @strategy_options = { setup: ->(env) { env["omniauth.strategy"].options[:issuer] = "http://api.rakomi.com" } }
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_failed_with "invalid_issuer"
    assert_empty @discovered_issuers
  end

  def test_other_paths_pass_through_with_a_setup_phase
    @strategy_options = { setup: ->(_env) {} }
    get "/somewhere", {}, "rack.session" => {}
    assert_equal 404, last_response.status
  end

  def test_a_setup_phase_can_set_the_issuer
    @strategy_options = { setup: ->(env) { env["omniauth.strategy"].options[:issuer] = ISSUER } }
    authorize_redirect
    assert_equal [ISSUER], @discovered_issuers
  end

  def test_request_phase_discovers_the_configured_issuer_and_redirects_with_pkce
    location, query = authorize_redirect

    assert_equal [ISSUER], @discovered_issuers
    assert_equal "accounts.rakomi.com", location.host
    assert_equal "/authorize", location.path
    assert_equal "client-123", query["client_id"]
    assert_equal "code", query["response_type"]
    assert_equal "openid email profile", query["scope"]
    assert_equal "https://app.example.com/auth/rakomi/callback", query["redirect_uri"]
    assert_equal "S256", query["code_challenge_method"]
    refute_empty query["code_challenge"].to_s
    refute_empty query["state"].to_s
    refute_empty query["nonce"].to_s
  end

  def test_a_document_failing_the_checks_fails_the_sign_in
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover, @original_discover)
    http = Object.new
    def http.get(uri)
      as_url = "https://api.rakomi.com/.well-known/oauth-authorization-server/t/tn_0123456789abcdef0123456789abcdef"
      return [404, ""] unless uri.to_s == as_url

      [200, JSON.generate("issuer" => StrategyTest::ISSUER,
                          "authorization_endpoint" => "https://accounts.rakomi.com/authorize",
                          "token_endpoint" => "http://api.rakomi.com/oauth/token",
                          "jwks_uri" => "https://api.rakomi.com/jwks.json", "response_types_supported" => ["code"])]
    end
    Rakomi::HTTPClient.singleton_class.send(:alias_method, :original_new, :new)
    Rakomi::HTTPClient.define_singleton_method(:new) { |**| http }
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_equal 302, last_response.status
    location = URI(last_response.headers["Location"])
    assert_equal "/auth/failure", location.path
    assert_equal "discovery_failed", URI.decode_www_form(location.query).to_h["message"]
    assert_match(/token_endpoint must be an https URL/, last_request.env["omniauth.error"].message)
  ensure
    Rakomi::HTTPClient.singleton_class.send(:alias_method, :new, :original_new)
    Rakomi::HTTPClient.singleton_class.send(:remove_method, :original_new)
  end

  def failing_discovery
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |_issuer, **|
      raise Rakomi::DiscoveryError, "openid-configuration answered HTTP 503"
    end
  end

  def assert_discovery_failed
    assert_equal 302, last_response.status
    location = URI(last_response.headers["Location"])
    assert_equal "/auth/failure", location.path
    assert_equal "discovery_failed", URI.decode_www_form(location.query).to_h["message"]
    assert_kind_of Rakomi::DiscoveryError, last_request.env["omniauth.error"]
  end

  def test_a_failed_discovery_fails_the_callback
    failing_discovery
    get "/auth/rakomi/callback", { "code" => "c", "state" => "s" },
        "rack.session" => { "omniauth.state" => "s", "omniauth.pkce.verifier" => "v" }
    assert_discovery_failed
  end

  def test_a_failed_discovery_fails_the_logout
    failing_discovery
    post "/auth/rakomi/logout", {}, "rack.session" => {}
    assert_discovery_failed
  end

  def redirect_answer(status, location)
    "HTTP/1.1 #{status} Redirect\r\nLocation: #{location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
  end

  # rack-oauth2 and openid_connect build their Faraday clients without the follow_redirects middleware, so a
  # redirect from the token endpoint ends the callback with a failure: the code, the code_verifier and the client
  # credentials never reach the Location host.
  def test_a_redirect_from_the_token_endpoint_is_not_followed
    elsewhere = RecordingServer.new { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" }
    [302, 307, 308].each do |status|
      token = RecordingServer.new { redirect_answer(status, elsewhere.url("/steal")) }
      token_endpoint = token.url("/oauth/token")
      test = self
      Rakomi.singleton_class.send(:remove_method, :discover)
      Rakomi.define_singleton_method(:discover) do |issuer, **|
        discovery = test.discovery_for(issuer)
        Rakomi::Discovery.new(configuration: discovery.configuration.merge("token_endpoint" => token_endpoint),
                              jwks: discovery.jwks)
      end
      OmniAuth::Rakomi::DiscoveryCache.clear
      @strategy_options = { issuer: ISSUER, client_options: CLIENT_OPTIONS.merge(secret: "client-secret") }
      get "/auth/rakomi/callback", { "code" => "the-code", "state" => "s" },
          "rack.session" => { "omniauth.state" => "s", "omniauth.pkce.verifier" => "the-verifier" }

      assert_equal 302, last_response.status, status
      assert_equal "/auth/failure", URI(last_response.headers["Location"]).path, status
      assert_equal 1, token.received.size, status
      sent = token.received.pop
      assert_match(/code=the-code/, sent, status)
      assert_match(/code_verifier=the-verifier/, sent, status)
      assert_match(/^Authorization: Basic /i, sent, status)
      assert_equal 0, elsewhere.received.size, status
    ensure
      token&.close
    end
  ensure
    elsewhere&.close
  end

  def test_a_redirect_from_the_userinfo_endpoint_is_not_followed
    elsewhere = RecordingServer.new { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" }
    [302, 307, 308].each do |status|
      userinfo = RecordingServer.new { redirect_answer(status, elsewhere.url("/steal")) }
      client = OpenIDConnect::Client.new(identifier: "client-123", userinfo_endpoint: userinfo.url("/oauth/userinfo"))
      access_token = OpenIDConnect::AccessToken.new(access_token: "the-access-token", client: client)
      assert_raises(OpenIDConnect::HttpError, status.to_s) { access_token.userinfo! }
      assert_match(/^Authorization: Bearer the-access-token\r$/i, userinfo.received.pop, status)
      assert_equal 0, elsewhere.received.size, status
    ensure
      userinfo&.close
    end
  ensure
    elsewhere&.close
  end

  def test_the_token_request_form_encodes_the_client_credentials
    seen = []
    stubs = Faraday::Adapter::Test::Stubs.new do |stub|
      stub.post("#{ISSUER}/oauth/token") do |env|
        seen << env.request_headers["Authorization"]
        [400, { "Content-Type" => "application/json" }, '{"error":"invalid_grant"}']
      end
    end
    original_client = Rack::OAuth2.method(:http_client)
    Rack::OAuth2.singleton_class.send(:remove_method, :http_client)
    Rack::OAuth2.define_singleton_method(:http_client) do |*|
      Faraday.new do |faraday|
        faraday.request :url_encoded
        faraday.response :json
        faraday.adapter :test, stubs
      end
    end
    @strategy_options = { issuer: ISSUER, client_options: CLIENT_OPTIONS.merge(identifier: "client:1 é",
                                                                               secret: "s3cr%t/+&=") }
    get "/auth/rakomi/callback", { "code" => "c", "state" => "s" },
        "rack.session" => { "omniauth.state" => "s", "omniauth.pkce.verifier" => "v" }
    expected = Base64.strict_encode64("#{URI.encode_www_form_component("client:1 é")}:" \
                                      "#{URI.encode_www_form_component("s3cr%t/+&=")}")
    assert_equal ["Basic #{expected}"], seen
    assert_equal "client%3A1+%C3%A9:s3cr%25t%2F%2B%26%3D", Base64.strict_decode64(expected)
  ensure
    Rack::OAuth2.singleton_class.send(:remove_method, :http_client)
    Rack::OAuth2.define_singleton_method(:http_client, original_client)
  end

  def with_clock(clock)
    cache = OmniAuth::Rakomi::DiscoveryCache.singleton_class
    cache.send(:alias_method, :original_now, :now)
    cache.define_method(:now) { clock.call }
    yield
  ensure
    cache.send(:alias_method, :now, :original_now)
    cache.send(:remove_method, :original_now)
  end

  def sign_in_with(issuer)
    response = Rack::MockRequest.new(build_app(issuer: issuer)).post("/auth/rakomi", "rack.session" => {})
    assert_equal 302, response.status
    refute_match(%r{/auth/failure}, response.headers["Location"])
  end

  # Each request runs on a fresh copy of the strategy, so without the cache every request discovered again.
  def test_discovery_is_kept_per_issuer_for_a_bounded_time
    time = 1000.0
    other = "https://id.example.com"
    with_clock(-> { time }) do
      sign_in_with(ISSUER)
      sign_in_with(ISSUER)
      assert_equal [ISSUER], @discovered_issuers

      sign_in_with(other)
      assert_equal [ISSUER, other], @discovered_issuers

      time += OmniAuth::Rakomi::DiscoveryCache::TTL - 1
      sign_in_with(ISSUER)
      assert_equal [ISSUER, other], @discovered_issuers

      time += 2
      sign_in_with(ISSUER)
      assert_equal [ISSUER, other, ISSUER], @discovered_issuers
    end
  end

  def test_the_cache_holds_a_bounded_number_of_issuers
    limit = OmniAuth::Rakomi::DiscoveryCache::MAX_ENTRIES
    issuers = (0..limit).map { |i| "https://id#{i}.example.com" }
    issuers.each { |issuer| OmniAuth::Rakomi::DiscoveryCache.fetch(issuer) }
    OmniAuth::Rakomi::DiscoveryCache.fetch(issuers.last)
    OmniAuth::Rakomi::DiscoveryCache.fetch(issuers.first)
    assert_equal issuers + [issuers.first], @discovered_issuers
  end

  def test_a_failed_discovery_is_not_kept
    calls = 0
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |_issuer, **|
      calls += 1
      raise Rakomi::DiscoveryError, "down"
    end
    2.times do
      post "/auth/rakomi", {}, "rack.session" => {}
      assert_equal "discovery_failed", URI.decode_www_form(URI(last_response.headers["Location"]).query).to_h["message"]
    end
    assert_equal 2, calls
  end

  # The JWK::Set built from the shared Discovery is frozen through and through, and an id_token still verifies
  # against it, with a kid and without one.
  def test_the_key_set_is_frozen_and_verifies_an_id_token
    key = OpenSSL::PKey::RSA.generate(2048)
    public_jwk = JSON::JWK.new(key.public_key).merge("kid" => "k1")
    test = self
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |issuer, **|
      discovery = test.discovery_for(issuer)
      Rakomi::Discoverer.deep_freeze(Rakomi::Discovery.new(configuration: discovery.configuration,
                                                           jwks: { "keys" => [public_jwk.to_hash] }))
    end
    strategy = OmniAuth::Strategies::Rakomi.new(->(_env) { [404, {}, []] }, issuer: ISSUER,
                                                                            client_options: CLIENT_OPTIONS.dup)
    jwks = strategy.send(:config).jwks
    assert_predicate jwks, :frozen?
    assert(jwks.all?(&:frozen?))
    assert(jwks.first.values.all?(&:frozen?))
    assert_raises(FrozenError) { jwks.first[:kid] = "k2" }

    claims = { iss: ISSUER, sub: "u1", aud: "client-123", exp: Time.now.to_i + 60, iat: Time.now.to_i }
    with_kid = JSON::JWT.new(claims).tap { |jwt| jwt.kid = "k1" }.sign(key, :RS256).to_s
    without_kid = JSON::JWT.new(claims).sign(key, :RS256).to_s
    [with_kid, without_kid].each do |id_token|
      assert_equal "u1", strategy.send(:decode_id_token, id_token).sub
    end
  end

  def with_slow_discover(&outcome)
    calls = Queue.new
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |issuer, **|
      calls << issuer
      sleep 0.2
      outcome.call(issuer)
    end
    calls
  end

  def fetch_at_once(issuers)
    threads = issuers.map do |issuer|
      Thread.new do
        Thread.current.report_on_exception = false
        OmniAuth::Rakomi::DiscoveryCache.fetch(issuer)
      end
    end
    threads.map do |thread|
      thread.value
    rescue StandardError => e
      e
    end
  end

  # Requests that miss the cache for one issuer at the same time run one discovery, not one each.
  def test_concurrent_misses_for_one_issuer_share_one_discovery
    other = "https://id.example.com"
    calls = with_slow_discover { |issuer| discovery_for(issuer) }
    results = fetch_at_once([ISSUER] * 8 + [other] * 3)
    assert_equal [ISSUER, other].sort, Array.new(calls.size) { calls.pop }.sort
    assert_equal 1, results.first(8).uniq(&:object_id).size
    assert_equal ISSUER, results.first.issuer
    assert_equal 1, results.last(3).uniq(&:object_id).size
    assert_equal other, results.last.issuer
    assert_same results.first, OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER)
    assert_equal 0, calls.size
  end

  def test_concurrent_misses_share_one_failed_discovery_and_do_not_keep_it
    calls = with_slow_discover { raise Rakomi::DiscoveryError, "down" }
    results = fetch_at_once([ISSUER] * 8)
    assert_equal 1, calls.size
    results.each do |result|
      assert_kind_of Rakomi::DiscoveryError, result
      assert_equal "down", result.message
    end
    assert_raises(Rakomi::DiscoveryError) { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    assert_equal 2, calls.size
  end

  # A discovering thread killed half-way leaves no result; the requests that waited for it discover again.
  def test_a_killed_discovery_lets_the_waiting_requests_discover_again
    started = Queue.new
    calls = Queue.new
    first = true
    test = self
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |issuer, **|
      calls << issuer
      if first
        first = false
        started << issuer
        sleep 5
      end
      test.discovery_for(issuer)
    end
    leader = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    started.pop
    waiter = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    sleep 0.01 until waiter.stop?
    leader.kill.join
    assert_equal ISSUER, waiter.value.issuer
    assert_equal 2, calls.size
  end

  # The cache's mutex, wrapped so that a test can hold the discovering thread at one of its lock points and
  # interrupt it there. `stop_at` is [n, :before | :after]: the n-th lock taken by the thread marked :leader.
  class HeldMutex < SimpleDelegator
    def initialize(mutex, stop_at, reached)
      super(mutex)
      @stop_at = stop_at
      @reached = reached
      @calls = 0
    end

    def synchronize(&block)
      hold(:before)
      result = __getobj__.synchronize(&block)
      hold(:after)
      result
    end

    private

    def hold(point)
      return unless Thread.current[:leader]

      @calls += 1 if point == :before
      return unless [@calls, point] == @stop_at

      @reached << point
      Kernel.sleep 0.2
    end
  end

  def with_held_cache_mutex(stop_at, reached)
    cache = OmniAuth::Rakomi::DiscoveryCache
    mutex = cache.instance_variable_get(:@mutex)
    cache.instance_variable_set(:@mutex, HeldMutex.new(mutex, stop_at, reached))
    yield
  ensure
    cache.instance_variable_set(:@mutex, mutex)
  end

  def cache_flights
    OmniAuth::Rakomi::DiscoveryCache.instance_variable_get(:@flights)
  end

  # A discovery whose first run waits for `release` (nil: forever) after reporting on `started`.
  def with_held_first_discover(started, release = nil)
    calls = Queue.new
    first = true
    test = self
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |issuer, **|
      calls << issuer
      if first
        first = false
        started << :discover
        release ? release.pop : sleep
      end
      test.discovery_for(issuer)
    end
    calls
  end

  class LeaderTimeout < StandardError; end

  # The discovering thread is interrupted (killed, or raised in like Rack::Timeout does) before Rakomi.discover,
  # inside it, or in its ensure before the flight lands: the waiting request does not hang, it discovers again,
  # and a later request succeeds.
  {
    "before_discover" => [1, :after],
    "during_discover" => nil,
    "in_ensure_before_landing" => [2, :before]
  }.each do |name, stop_at|
    { "killed" => ->(thread) { thread.kill }, "raised" => ->(thread) { thread.raise(LeaderTimeout) } }
      .each do |how, interrupt|
      define_method(:"test_a_leader_#{how}_#{name}_does_not_hang_the_waiting_requests") do
        reached = Queue.new
        release = Queue.new
        calls = with_held_first_discover(reached, release)
        with_held_cache_mutex(stop_at || [0, :none], reached) do
          leader = Thread.new do
            Thread.current.report_on_exception = false
            Thread.current[:leader] = true
            OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER)
          rescue LeaderTimeout
            nil
          end
          reached.pop
          waiter = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
          sleep 0.01 until waiter.stop?
          # In the ensure the lock point comes after discover, which waits for release.
          if stop_at == [2, :before]
            release << :go
            reached.pop
          end
          interrupt.call(leader)
          release << :go
          assert leader.join(5), "the interrupted leader did not end"
          assert waiter.join(5), "the waiting request hung"
          assert_equal ISSUER, waiter.value.issuer
          assert_empty cache_flights
          assert_equal ISSUER, OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER).issuer
          assert_operator calls.size, :<=, 2
        end
      end
    end
  end

  # A request that defers an interrupt around the cache (Thread.handle_interrupt(... => :never)) keeps it
  # deferred while the discovery it runs is in progress: the discovery ends, is kept, and the interrupt comes in
  # only when the request's own deferral ends.
  def test_the_discovering_request_keeps_its_own_interrupt_deferral
    started = Queue.new
    release = Queue.new
    calls = with_held_first_discover(started, release)
    inside = Queue.new
    leader = Thread.new do
      Thread.current.report_on_exception = false
      Thread.handle_interrupt(LeaderTimeout => :never) { inside << OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
      :not_interrupted
    rescue LeaderTimeout
      :interrupted_after_its_deferral
    end
    started.pop
    leader.raise(LeaderTimeout)
    release << :go
    assert leader.join(5), "the discovering request did not end"
    assert_equal :interrupted_after_its_deferral, leader.value
    assert_equal 1, inside.size, "the discovery did not end inside the deferral"
    discovery = inside.pop
    assert_equal ISSUER, discovery.issuer
    assert_same discovery, OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER)
    assert_equal 1, calls.size
    assert_empty cache_flights
  end

  # A discovery that does not land within the wait limit is given up: the waiting request discovers in its place.
  def test_a_request_waits_a_bounded_time_and_then_discovers_itself
    cache = OmniAuth::Rakomi::DiscoveryCache.singleton_class
    cache.send(:alias_method, :original_wait_limit, :wait_limit)
    cache.define_method(:wait_limit) { 0.2 }
    assert_equal OmniAuth::Rakomi::DiscoveryCache::WAIT_LIMIT, Rakomi::HTTPClient::DEFAULT_TIMEOUT + 5
    started = Queue.new
    calls = with_held_first_discover(started)
    stuck = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    started.pop
    waiter = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    assert waiter.join(5), "the waiting request hung"
    assert_equal ISSUER, waiter.value.issuer
    assert_equal 2, calls.size
    assert_same waiter.value, OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER)
    assert_empty cache_flights
  ensure
    stuck&.kill&.join
    cache.send(:alias_method, :wait_limit, :original_wait_limit)
    cache.send(:remove_method, :original_wait_limit)
  end

  # A discovery that lands after a waiting request gave it up does not replace the newer one kept in its place.
  def test_a_discovery_landing_after_it_was_given_up_is_not_kept
    cache = OmniAuth::Rakomi::DiscoveryCache.singleton_class
    cache.send(:alias_method, :original_wait_limit, :wait_limit)
    cache.define_method(:wait_limit) { 0.2 }
    started = Queue.new
    release = Queue.new
    calls = with_held_first_discover(started, release)
    stale = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    started.pop
    waiter = Thread.new { OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER) }
    assert waiter.join(5), "the waiting request hung"
    release << :go
    assert stale.join(5), "the given-up discovery did not end"
    refute_same waiter.value, stale.value
    assert_same waiter.value, OmniAuth::Rakomi::DiscoveryCache.fetch(ISSUER)
    assert_equal 2, calls.size
    assert_empty cache_flights
  ensure
    stale&.kill&.join
    cache.send(:alias_method, :wait_limit, :original_wait_limit)
    cache.send(:remove_method, :original_wait_limit)
  end

  def test_issuer_can_be_overridden
    @strategy_options = { issuer: "https://id.example.com" }
    authorize_redirect
    assert_equal ["https://id.example.com"], @discovered_issuers
  end

  END_SESSION = "#{ISSUER}/oauth/logout".freeze
  REVOCATION = "#{ISSUER}/oauth/revoke".freeze
  POST_LOGOUT = "https://app.example.com/signed-out"

  # Discovery of ISSUER with these fields added to the document (and the given keys, if any).
  def discover_with(extra, keys: nil)
    test = self
    Rakomi.singleton_class.send(:remove_method, :discover)
    Rakomi.define_singleton_method(:discover) do |issuer, **|
      discovery = test.discovery_for(issuer)
      Rakomi::Discovery.new(configuration: discovery.configuration.merge(extra).compact,
                            jwks: keys ? { "keys" => keys } : discovery.jwks)
    end
    OmniAuth::Rakomi::DiscoveryCache.clear
  end

  def logout(session, params = {})
    post "/auth/rakomi/logout", params, "rack.session" => session
    assert_equal 302, last_response.status
    location = URI(last_response.headers["Location"])
    assert_equal END_SESSION, "#{location.scheme}://#{location.host}#{location.path}"
    URI.decode_www_form(location.query.to_s).to_h
  end

  # OpenID Connect RP-Initiated Logout 1.0, section 2: without an ID token the request names the client with
  # client_id, so the issuer can end the session and honour post_logout_redirect_uri.
  def test_the_logout_names_the_client_and_carries_a_state_without_an_id_token
    discover_with({ "end_session_endpoint" => END_SESSION })
    @strategy_options = { issuer: ISSUER, post_logout_redirect_uri: POST_LOGOUT }
    session = {}
    query = logout(session)

    assert_equal %w[client_id post_logout_redirect_uri state], query.keys.sort
    assert_equal "client-123", query["client_id"]
    assert_equal POST_LOGOUT, query["post_logout_redirect_uri"]
    assert_match(/\A\h{32}\z/, query["state"])
    assert_equal query["state"], session["omniauth.rakomi.logout_state"]
  end

  def test_the_logout_adds_the_id_token_hint_the_app_kept_in_the_session
    discover_with({ "end_session_endpoint" => END_SESSION })
    @strategy_options = { issuer: ISSUER, post_logout_redirect_uri: POST_LOGOUT }
    session = { "omniauth.rakomi.id_token" => "the.id.token" }
    query = logout(session)

    assert_equal %w[client_id id_token_hint post_logout_redirect_uri state], query.keys.sort
    assert_equal "the.id.token", query["id_token_hint"]
    assert_equal "client-123", query["client_id"]
    refute session.key?("omniauth.rakomi.id_token")
  end

  def test_each_logout_carries_a_new_state
    discover_with({ "end_session_endpoint" => END_SESSION })
    @strategy_options = { issuer: ISSUER, post_logout_redirect_uri: POST_LOGOUT }
    refute_equal logout({})["state"], logout({})["state"]
  end

  def test_the_logout_without_a_post_logout_redirect_uri_still_names_the_client
    discover_with({ "end_session_endpoint" => END_SESSION })
    query = logout({})
    assert_equal %w[client_id state], query.keys.sort
  end

  def test_the_logout_passes_through_when_the_issuer_has_no_end_session_endpoint
    post "/auth/rakomi/logout", {}, "rack.session" => {}
    assert_equal 404, last_response.status
  end

  # OmniAuth's default validation phase: the authenticity token of rack-protection, kept in the session.
  def with_authenticity_token_check
    original = OmniAuth.config.request_validation_phase
    OmniAuth.config.request_validation_phase = OmniAuth::AuthenticityTokenProtection
    yield
  ensure
    OmniAuth.config.request_validation_phase = original
  end

  # A cross-site page can make the browser send a GET; the logout never acts on one.
  def test_a_get_to_the_logout_goes_on_to_the_app_and_leaves_the_session_alone
    discover_with({ "end_session_endpoint" => END_SESSION })
    session = { "omniauth.rakomi.id_token" => "the.id.token" }
    get "/auth/rakomi/logout", {}, "rack.session" => session

    assert_equal 404, last_response.status
    assert_nil last_response.headers["Location"]
    assert_equal({ "omniauth.rakomi.id_token" => "the.id.token" }, session)
    assert_empty @discovered_issuers
  end

  def test_a_post_to_the_logout_without_a_valid_authenticity_token_fails
    discover_with({ "end_session_endpoint" => END_SESSION })
    with_authenticity_token_check do
      [{}, { "authenticity_token" => "forged" }].each do |params|
        session = { "omniauth.rakomi.id_token" => "the.id.token" }
        post "/auth/rakomi/logout", params, "rack.session" => session

        assert_equal 302, last_response.status
        location = URI(last_response.headers["Location"])
        assert_equal "/auth/failure", location.path
        assert_equal "authenticity_error", URI.decode_www_form(location.query).to_h["message"]
        assert_kind_of OmniAuth::AuthenticityError, last_request.env["omniauth.error"]
        assert_equal "the.id.token", session["omniauth.rakomi.id_token"]
        refute session.key?("omniauth.rakomi.logout_state")
      end
    end
    assert_empty @discovered_issuers
  end

  def test_a_post_to_the_logout_with_a_valid_authenticity_token_redirects_to_the_issuer
    discover_with({ "end_session_endpoint" => END_SESSION })
    @strategy_options = { issuer: ISSUER, post_logout_redirect_uri: POST_LOGOUT }
    with_authenticity_token_check do
      session = { "omniauth.rakomi.id_token" => "the.id.token" }
      token = Rack::Protection::AuthenticityToken.token(session)
      query = logout(session, { "authenticity_token" => token })

      assert_equal %w[client_id id_token_hint post_logout_redirect_uri state], query.keys.sort
      assert_equal "client-123", query["client_id"]
      assert_equal "the.id.token", query["id_token_hint"]
      assert_equal query["state"], session["omniauth.rakomi.logout_state"]
    end
  end

  def test_a_delete_to_the_logout_redirects_to_the_issuer
    discover_with({ "end_session_endpoint" => END_SESSION })
    @strategy_options = { issuer: ISSUER, post_logout_redirect_uri: POST_LOGOUT }
    session = { "omniauth.rakomi.id_token" => "the.id.token" }
    delete "/auth/rakomi/logout", {}, "rack.session" => session

    assert_equal 302, last_response.status
    location = URI(last_response.headers["Location"])
    assert_equal END_SESSION, "#{location.scheme}://#{location.host}#{location.path}"
    query = URI.decode_www_form(location.query).to_h
    assert_equal %w[client_id id_token_hint post_logout_redirect_uri state], query.keys.sort
    assert_equal query["state"], session["omniauth.rakomi.logout_state"]
  end

  # Rails' button_to method: :delete posts _method=delete; Rack::MethodOverride, ahead of OmniAuth in a Rails
  # middleware stack, turns the POST into a DELETE. The authenticity token check applies to it as to a POST.
  def method_override_app
    options = { client_options: CLIENT_OPTIONS.dup, issuer: ISSUER, post_logout_redirect_uri: POST_LOGOUT }
    Rack::Builder.new do
      use Rack::MethodOverride
      use OmniAuth::Builder do
        provider :rakomi, options
      end
      run ->(_env) { [404, {}, ["not found"]] }
    end
  end

  def test_a_method_override_delete_with_a_valid_authenticity_token_redirects_to_the_issuer
    discover_with({ "end_session_endpoint" => END_SESSION })
    @app_override = method_override_app
    with_authenticity_token_check do
      session = { "omniauth.rakomi.id_token" => "the.id.token" }
      token = Rack::Protection::AuthenticityToken.token(session)
      post "/auth/rakomi/logout", { "_method" => "delete", "authenticity_token" => token },
           "rack.session" => session

      assert_equal "DELETE", last_request.env["REQUEST_METHOD"]
      assert_equal 302, last_response.status
      query = URI.decode_www_form(URI(last_response.headers["Location"]).query).to_h
      assert_equal "the.id.token", query["id_token_hint"]
      assert_equal query["state"], session["omniauth.rakomi.logout_state"]
    end
  end

  def test_a_method_override_delete_without_a_valid_authenticity_token_fails
    discover_with({ "end_session_endpoint" => END_SESSION })
    @app_override = method_override_app
    with_authenticity_token_check do
      session = { "omniauth.rakomi.id_token" => "the.id.token" }
      post "/auth/rakomi/logout", { "_method" => "delete", "authenticity_token" => "forged" },
           "rack.session" => session

      assert_equal "DELETE", last_request.env["REQUEST_METHOD"]
      assert_equal "authenticity_error",
                   URI.decode_www_form(URI(last_response.headers["Location"]).query).to_h["message"]
      assert_equal "the.id.token", session["omniauth.rakomi.id_token"]
      refute session.key?("omniauth.rakomi.logout_state")
    end
    assert_empty @discovered_issuers
  end

  def test_the_logout_runs_the_setup_phase
    discover_with({ "end_session_endpoint" => END_SESSION })
    @strategy_options = { setup: ->(env) { env["omniauth.strategy"].options[:issuer] = ISSUER } }
    # logout() checks the redirect goes to the end_session_endpoint of the issuer the setup phase set.
    assert_equal %w[client_id state], logout({}).keys.sort
  end

  # Faraday stubs for the token and revocation requests (rack-oauth2) and the userinfo request (openid_connect).
  def with_stubbed_http(stubs)
    clients = [Rack::OAuth2, OpenIDConnect]
    originals = clients.map { |mod| mod.method(:http_client) }
    clients.each do |mod|
      mod.singleton_class.send(:remove_method, :http_client)
      mod.define_singleton_method(:http_client) do |*|
        Faraday.new do |faraday|
          faraday.request :url_encoded
          faraday.response :json
          faraday.adapter :test, stubs
        end
      end
    end
    yield
  ensure
    clients.zip(originals).each do |mod, original|
      mod.singleton_class.send(:remove_method, :http_client)
      mod.define_singleton_method(:http_client, original)
    end
  end

  def id_token_signed_with(key, nonce)
    claims = { iss: ISSUER, sub: "u1", aud: "client-123", nonce: nonce, exp: Time.now.to_i + 60,
               iat: Time.now.to_i }
    JSON::JWT.new(claims).tap { |jwt| jwt.kid = "k1" }.sign(key, :RS256).to_s
  end

  # Runs a callback against a token endpoint that answers what `token_answer` returns ([status, JSON body]) and
  # records every revocation request. Returns the revocation requests and the error the callback failed with
  # (nil when it handed the answer to the app).
  def callback_with(token_answer, userinfo: [200, { "sub" => "u1" }], revocation: 200, discovery: {})
    key = OpenSSL::PKey::RSA.generate(2048)
    discover_with({ "revocation_endpoint" => REVOCATION }.merge(discovery),
                  keys: [JSON::JWK.new(key.public_key).merge("kid" => "k1").to_hash])
    revoked = []
    @time_limits = {}
    time_limits = @time_limits
    stubs = Faraday::Adapter::Test::Stubs.new do |stub|
      stub.post("#{ISSUER}/oauth/token") do |env|
        time_limits[:token] = [env.request.open_timeout, env.request.timeout]
        status, body = token_answer.call(key)
        [status, { "Content-Type" => "application/json" }, JSON.generate(body)]
      end
      stub.post(REVOCATION) do |env|
        time_limits[:revocation] = [env.request.open_timeout, env.request.timeout]
        revoked << URI.decode_www_form(env.body).to_h.merge("authorization" => env.request_headers["Authorization"])
        [revocation, { "Content-Type" => "application/json" }, "{}"]
      end
      stub.get("#{ISSUER}/oauth/userinfo") do
        [userinfo[0], { "Content-Type" => "application/json" }, JSON.generate(userinfo[1])]
      end
    end
    @strategy_options = { issuer: ISSUER, client_options: CLIENT_OPTIONS.merge(secret: "client-secret") }
    with_stubbed_http(stubs) do
      get "/auth/rakomi/callback", { "code" => "c", "state" => "s" },
          "rack.session" => { "omniauth.state" => "s", "omniauth.nonce" => "n", "omniauth.pkce.verifier" => "v" }
    end
    error = last_request.env["omniauth.error"]
    if error
      assert_equal 302, last_response.status
      assert_equal "/auth/failure", URI(last_response.headers["Location"]).path
      assert_nil last_request.env["omniauth.auth"]
    end
    [revoked, error]
  end

  def answer(id_token, **fields)
    { "access_token" => "the-access-token", "token_type" => "Bearer", "expires_in" => 900,
      "refresh_token" => "the-refresh-token", "id_token" => id_token }.merge(fields.transform_keys(&:to_s)).compact
  end

  def assert_refresh_token_revoked(revoked)
    assert_equal 1, revoked.size
    assert_equal "the-refresh-token", revoked.first["token"]
    assert_equal "refresh_token", revoked.first["token_type_hint"]
    assert_match(/\ABasic /, revoked.first["authorization"])
  end

  def test_an_answer_whose_id_token_fails_verification_has_its_refresh_token_revoked
    other_key = OpenSSL::PKey::RSA.generate(2048)
    revoked, error = callback_with(->(_key) { [200, answer(id_token_signed_with(other_key, "n"))] })
    refute_nil error
    assert_nil last_request.env["omniauth.auth"]
    assert_refresh_token_revoked(revoked)
  end

  def test_an_answer_with_a_wrong_nonce_has_its_refresh_token_revoked
    revoked, error = callback_with(->(key) { [200, answer(id_token_signed_with(key, "other"))] })
    refute_nil error
    assert_refresh_token_revoked(revoked)
  end

  def test_a_2xx_answer_without_an_access_token_has_its_refresh_token_revoked
    revoked, error = callback_with(->(key) { [200, answer(id_token_signed_with(key, "n"), access_token: nil)] })
    refute_nil error
    assert_refresh_token_revoked(revoked)
  end

  def test_a_2xx_answer_with_an_unusable_token_type_has_its_refresh_token_revoked
    revoked, error = callback_with(->(key) { [200, answer(id_token_signed_with(key, "n"), token_type: "N_A")] })
    refute_nil error
    assert_refresh_token_revoked(revoked)
  end

  def test_an_answer_dropped_when_the_userinfo_request_fails_has_its_refresh_token_revoked
    revoked, = callback_with(->(key) { [200, answer(id_token_signed_with(key, "n"))] }, userinfo: [500, {}])
    assert_nil last_request.env["omniauth.auth"]
    assert_refresh_token_revoked(revoked)
  end

  def test_an_answer_handed_to_the_app_is_not_revoked
    revoked, error = callback_with(->(key) { [200, answer(id_token_signed_with(key, "n"))] })
    assert_nil error
    assert_empty revoked
    credentials = last_request.env["omniauth.auth"]["credentials"]
    assert_equal "the-refresh-token", credentials["refresh_token"]
    refute_nil credentials["id_token"]
  end

  def test_a_failed_revocation_does_not_hide_why_the_answer_was_dropped
    other_key = OpenSSL::PKey::RSA.generate(2048)
    revoked, error = callback_with(->(_key) { [200, answer(id_token_signed_with(other_key, "n"))] },
                                   revocation: 503)
    assert_equal 1, revoked.size
    assert_kind_of JSON::JWS::VerificationFailed, error
  end

  def test_the_token_and_revocation_requests_have_time_limits
    other_key = OpenSSL::PKey::RSA.generate(2048)
    revoked, = callback_with(->(_key) { [200, answer(id_token_signed_with(other_key, "n"))] })
    assert_equal 1, revoked.size
    limits = [OmniAuth::Rakomi::TokenClient::OPEN_TIMEOUT, OmniAuth::Rakomi::TokenClient::TIMEOUT]
    assert_equal [5, 10], limits
    assert_equal({ token: limits, revocation: limits }, @time_limits)
  end

  def test_without_a_revocation_endpoint_nothing_is_sent
    other_key = OpenSSL::PKey::RSA.generate(2048)
    revoked, error = callback_with(->(_key) { [200, answer(id_token_signed_with(other_key, "n"))] },
                                   discovery: { "revocation_endpoint" => nil })
    refute_nil error
    assert_empty revoked
  end

  def test_an_error_answer_from_the_token_endpoint_sends_no_revocation
    revoked, = callback_with(->(_key) { [400, { "error" => "invalid_grant" }] })
    assert_empty revoked
  end

  # The token endpoint of a Rakomi issuer, as far as the sign-in needs it: it reads the client authentication the
  # way the issuer does (RFC 6749, section 2.3: HTTP Basic with each part form-encoded, or client_id and
  # client_secret in the body, never both; a client_id in the body next to Basic must name the same client) and
  # redeems the code only with the redirect_uri and the PKCE code_verifier (S256) of the authorization request.
  # Returns [status, JSON body].
  def issuer_token_answer(env, authorization, key)
    form = URI.decode_www_form(env.body).to_h
    client_id = form["client_id"]
    client_secret = form["client_secret"]
    header = env.request_headers["Authorization"].to_s
    if header.match?(/\Abasic[ \t]+/i)
      return [400, { "error" => "invalid_request" }] if client_secret || form.key?("client_assertion")

      decoded = Base64.strict_decode64(header.sub(/\Abasic[ \t]+/i, "").strip)
      basic_id, basic_secret = decoded.split(":", 2).map { |part| URI.decode_www_form_component(part) }
      return [400, { "error" => "invalid_request" }] if client_id && client_id != basic_id

      client_id = basic_id
      client_secret = basic_secret
    end
    return [401, { "error" => "invalid_client" }] unless client_id == "client-123" && client_secret == "the-secret"

    challenge = Base64.urlsafe_encode64(OpenSSL::Digest::SHA256.digest(form["code_verifier"].to_s), padding: false)
    unless form["grant_type"] == "authorization_code" && form["code"] == "the-code" &&
           form["redirect_uri"] == authorization["redirect_uri"] && challenge == authorization["code_challenge"]
      return [400, { "error" => "invalid_grant" }]
    end

    [200, answer(id_token_signed_with(key, authorization["nonce"]))]
  end

  # The README's configuration (issuer, identifier, secret, redirect_uri, nothing else), from the POST to
  # /auth/rakomi to the user in omniauth.auth. The token request authenticates with HTTP Basic.
  def test_a_sign_in_configured_as_the_readme_shows_completes
    sign_in_against_the_issuer({})
  end

  # The same sign-in with the client credentials in the body of the token request.
  def test_a_sign_in_with_client_auth_method_post_completes
    sign_in_against_the_issuer({ client_auth_method: :post })
  end

  def sign_in_against_the_issuer(extra_options)
    key = OpenSSL::PKey::RSA.generate(2048)
    discover_with({ "revocation_endpoint" => REVOCATION },
                  keys: [JSON::JWK.new(key.public_key).merge("kid" => "k1").to_hash])
    @strategy_options = { issuer: ISSUER, client_options: CLIENT_OPTIONS.merge(secret: "the-secret") }
                        .merge(extra_options)
    session = {}
    post "/auth/rakomi", {}, "rack.session" => session
    authorization = URI.decode_www_form(URI(last_response.headers["Location"]).query).to_h
    assert_equal "S256", authorization["code_challenge_method"]

    token_answers = []
    revoked = []
    test = self
    stubs = Faraday::Adapter::Test::Stubs.new do |stub|
      stub.post("#{ISSUER}/oauth/token") do |env|
        status, body = test.issuer_token_answer(env, authorization, key)
        token_answers << [status, env.request_headers.key?("Authorization")]
        [status, { "Content-Type" => "application/json" }, JSON.generate(body)]
      end
      stub.post(REVOCATION) { |env| (revoked << env.body) && [200, {}, ""] }
      stub.get("#{ISSUER}/oauth/userinfo") do
        [200, { "Content-Type" => "application/json" }, JSON.generate("sub" => "u1", "email" => "u1@example.com")]
      end
    end
    with_stubbed_http(stubs) do
      get "/auth/rakomi/callback", { "code" => "the-code", "state" => authorization["state"] },
          "rack.session" => session
    end

    assert_nil last_request.env["omniauth.error"]
    assert_equal [[200, !extra_options.key?(:client_auth_method)]], token_answers
    auth = last_request.env["omniauth.auth"]
    assert_equal "u1", auth["uid"]
    assert_equal "u1@example.com", auth["info"]["email"]
    assert_equal "the-access-token", auth["credentials"]["token"]
    assert_empty revoked
  end

  # The token answer's ID token must name exactly the configured issuer: one from another issuer of the same
  # deployment (the platform's, another environment's, the same one with a trailing slash) ends the sign-in.
  def test_an_id_token_of_another_issuer_fails_the_sign_in
    [URI(ISSUER).merge("/").to_s.chomp("/"), "#{ISSUER}/staging", "#{ISSUER}/"].each do |other_issuer|
      revoked, error = callback_with(lambda { |key|
        claims = { iss: other_issuer, sub: "u1", aud: "client-123", nonce: "n", exp: Time.now.to_i + 60,
                   iat: Time.now.to_i }
        [200, answer(JSON::JWT.new(claims).tap { |jwt| jwt.kid = "k1" }.sign(key, :RS256).to_s)]
      })
      refute_nil error, other_issuer
      assert_refresh_token_revoked(revoked)
    end
  end
end
