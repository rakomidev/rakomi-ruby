# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "socket"
require "rakomi"

# Behaviour of Rakomi::Client that the shared conformance vectors cannot express: threads, caches, randomness, the
# built-in transport. The fixtures are those of conformance/v1.
class ClientTest < Minitest::Test
  DIR = File.expand_path("../../conformance/v1", __dir__)
  ISSUER = "https://issuer.test/t/tn_test"
  TOKEN_URL = "#{ISSUER}/oauth/token".freeze
  REVOKE_URL = "#{ISSUER}/oauth/revoke".freeze
  JWKS_URL = "#{ISSUER}/.well-known/jwks.json".freeze

  def fixture(name = "full")
    JSON.parse(File.read(File.join(DIR, "discovery/fixtures/#{name}.json")))
  end

  def vector(id)
    JSON.parse(File.read(File.join(DIR, "#{id}.json")))
  end

  # Serves the discovery fixture and answers the token endpoint with `token_answer` (a block), counting requests.
  # The revocation endpoint answers `revocation_status` (none: no answer arrives) and records each request.
  class Server
    attr_reader :counts, :revocations, :delays
    attr_accessor :revocation_status

    def initialize(fixture, &token_answer)
      @fixture = fixture["exchanges"]
      @token_answer = token_answer
      @counts = Hash.new(0)
      @delays = {}
      @revocations = []
      @revocation_status = nil
      @mutex = Mutex.new
    end

    def call(method, url, headers, body)
      @mutex.synchronize { @counts[url] += 1 }
      sleep @delays[url] if @delays.key?(url)
      if url == REVOKE_URL
        @revocations << { headers: headers, form: URI.decode_www_form(body).to_h }
        raise IOError, "no answer" unless revocation_status

        return Rakomi::Response.new(revocation_status, {}, "{}")
      end
      served = @fixture.find { |e| e["request"]["method"] == method && e["request"]["url"] == url }
      if served
        r = served["response"]
        return Rakomi::Response.new(r["status"], r["headers"], JSON.generate(r["body"]))
      end
      return @token_answer.call(URI.decode_www_form(body).to_h) if url == TOKEN_URL

      raise IOError, "unexpected #{url}"
    end
  end

  def tokens(refresh_token)
    Rakomi::Response.new(200, { "content-type" => "application/json" },
                         JSON.generate(access_token: "at", token_type: "Bearer", expires_in: 900,
                                       refresh_token: refresh_token))
  end

  def client(http, **options)
    Rakomi::Client.new(issuer: ISSUER, client_id: "client-1", client_secret: "secret", http: http, **options)
  end

  def test_concurrent_refreshes_of_one_token_send_one_request
    gate = Queue.new
    server = Server.new(fixture) do |_form|
      gate.pop
      tokens("rt-2")
    end
    c = client(server)
    c.discover
    threads = Array.new(5) { Thread.new { c.refresh_token("rt-1") } }
    sleep 0.1 until server.counts[TOKEN_URL] == 1 && threads.count { |t| t.status == "sleep" } == 5
    gate << :go
    results = threads.map(&:value)
    assert_equal 1, server.counts[TOKEN_URL]
    assert_equal ["rt-2"], results.map(&:refresh_token).uniq
  end

  def test_concurrent_refreshes_share_the_error_too
    gate = Queue.new
    server = Server.new(fixture) do |_form|
      gate.pop
      Rakomi::Response.new(400, {}, JSON.generate(error: "invalid_grant"))
    end
    c = client(server)
    c.discover
    threads = Array.new(3) { Thread.new { c.refresh_token("rt-1") rescue $! } } # rubocop:disable Style/RescueModifier
    sleep 0.05 until server.counts[TOKEN_URL] == 1 && threads.count { |t| t.status == "sleep" } == 3
    gate << :go
    assert_equal ["oauth/invalid_grant"], threads.map { |t| t.value.code }.uniq
    assert_equal 1, server.counts[TOKEN_URL]
  end

  def test_concurrent_refreshes_share_an_unexpected_error
    gate = Queue.new
    server = Server.new(fixture) { |_form| tokens("rt-2") }
    c = client(server)
    c.discover
    c.define_singleton_method(:refresh_once) do |_token, _scope|
      gate.pop
      raise ArgumentError, "unexpected"
    end
    threads = Array.new(3) { Thread.new { c.refresh_token("rt-1") rescue $! } } # rubocop:disable Style/RescueModifier
    sleep 0.05 until threads.count { |t| t.status == "sleep" } == 3
    gate << :go
    assert_equal [ArgumentError], threads.map { |t| t.value.class }.uniq
  end

  def test_exchange_code_refuses_a_missing_nonce_before_any_request
    server = Server.new(fixture) { |_form| raise "the token endpoint must not be called" }
    c = client(server)
    c.discover
    [nil, "", 42].each do |nonce|
      error = assert_raises(Rakomi::ConfigurationError) do
        c.exchange_code("code-1", code_verifier: "verifier-1", redirect_uri: "https://app.test/cb", nonce: nonce)
      end
      assert_equal "config/missing_nonce", error.code
    end
    assert_equal 0, server.counts[TOKEN_URL]
  end

  def test_different_tokens_refresh_in_parallel
    arrived = Queue.new
    release = Queue.new
    server = Server.new(fixture) do |form|
      arrived << form["refresh_token"]
      release.pop
      tokens("#{form["refresh_token"]}-next")
    end
    c = client(server)
    c.discover
    threads = %w[a b].map { |token| Thread.new { c.refresh_token(token) } }
    # Both requests are in flight before either is answered.
    assert_equal %w[a b], [arrived.pop, arrived.pop].sort
    2.times { release << :go }
    assert_equal %w[a-next b-next], threads.map { |t| t.value.refresh_token }.sort
  end

  def test_a_later_refresh_of_the_same_token_sends_a_new_request
    server = Server.new(fixture) { |_form| tokens("rt-2") }
    c = client(server)
    2.times { c.refresh_token("rt-1") }
    assert_equal 2, server.counts[TOKEN_URL]
  end

  def hanging_server(release = nil)
    Server.new(fixture) do |_form|
      sleep 5
      tokens("late")
    end
  end

  def test_a_hung_token_endpoint_times_out_as_a_network_error
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = assert_raises(Rakomi::OAuthError) do
      client(hanging_server, timeout: 0.3).exchange_code("c", code_verifier: "v" * 43, redirect_uri: "https://app.test/cb",
                                                         nonce: "n")
    end
    assert_equal "oauth/network_error", error.code
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
  end

  def test_a_hung_refresh_is_retried_once_then_outcome_unknown
    server = hanging_server
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(Rakomi::RefreshOutcomeUnknownError) { client(server, timeout: 0.3).refresh_token("rt-1") }
    assert_equal 2, server.counts[TOKEN_URL]
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 3
  end

  def test_a_callers_timeout_never_lengthens_the_refresh_limit
    seen = []
    [[30, 6, 30], [3, 3, 3]].each do |timeout, refresh_limit, other_limit|
      c = client(Server.new(fixture) { tokens("x") }, timeout: timeout)
      c.define_singleton_method(:send_post) { |_url, _headers, _body, limit| seen << limit && nil }
      c.send(:token_request, { "grant_type" => "refresh_token", "refresh_token" => "rt" })
      c.send(:token_request, { "grant_type" => "authorization_code", "code" => "c" })
      assert_equal [refresh_limit, other_limit], seen.last(2)
    end
  end

  def test_the_default_timeout_is_ten_seconds_and_a_bad_timeout_is_refused
    assert_equal 10, Rakomi::HTTPClient::DEFAULT_TIMEOUT
    assert_equal 6, Rakomi::Client::REFRESH_TIMEOUT
    assert_operator Rakomi::Client::REFRESH_TIMEOUT, :<, Rakomi::Client::RETRY_DEADLINE
    [0, -1, "3"].each do |bad|
      assert_raises(Rakomi::ConfigurationError, bad.inspect) { client(Server.new(fixture) { tokens("x") }, timeout: bad) }
    end
  end

  def test_an_interrupt_of_the_caller_is_not_retried
    server = hanging_server
    c = client(server)
    c.discover
    caller_thread = Thread.new do
      c.refresh_token("rt-1")
    rescue Interrupt, IOError => e
      e
    end
    sleep 0.2 until server.counts[TOKEN_URL] == 1
    caller_thread.raise(IOError, "cancelled")
    assert_kind_of IOError, caller_thread.value
    sleep 0.2
    assert_equal 1, server.counts[TOKEN_URL]
  end

  def test_discovery_is_kept_and_shared
    server = Server.new(fixture) { |_form| tokens("x") }
    c = client(server)
    threads = Array.new(4) { Thread.new { c.discover } }
    threads.each(&:join)
    c.discover
    assert_equal 1, server.counts["https://issuer.test/.well-known/oauth-authorization-server/t/tn_test"]
    assert_equal 1, server.counts[JWKS_URL]
  end

  # A Client whose monotonic clock the test moves.
  class SteppedClient < Rakomi::Client
    attr_accessor :mono

    private

    def monotonic
      @mono ||= 0.0
    end
  end

  def stepped(server, now)
    c = SteppedClient.new(issuer: ISSUER, http: server, clock: -> { now })
    c.mono = 0.0
    c
  end

  def test_an_unknown_kid_refetches_the_key_set_at_most_once_per_30_seconds
    v = vector("verify/unknown-kid")
    server = Server.new(fixture) { |_form| raise IOError }
    c = stepped(server, v["now"])
    3.times do
      assert_raises(Rakomi::TokenError) { c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"]) }
    end
    assert_equal 1, server.counts[JWKS_URL]
    c.mono = 31.0
    assert_raises(Rakomi::TokenError) { c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"]) }
    assert_equal 2, server.counts[JWKS_URL]
  end

  METADATA_URL = "https://issuer.test/.well-known/oauth-authorization-server/t/tn_test"

  def elapsed
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
  ensure
    @elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end

  def test_the_client_timeout_bounds_discovery_and_a_read_cut_short_is_not_kept
    server = Server.new(fixture) { |_form| tokens("x") }
    server.delays[METADATA_URL] = 5
    c = client(server, timeout: 0.3)
    error = assert_raises(Rakomi::DiscoveryError) { elapsed { c.discover } }
    assert_equal "discovery/timeout", error.code
    assert_operator @elapsed, :<, 3
    server.delays.clear
    assert_equal ISSUER, c.discover.issuer
    assert_equal 2, server.counts[METADATA_URL]
  end

  def test_one_deadline_covers_the_whole_discovery_read
    server = Server.new(fixture) { |_form| tokens("x") }
    server.delays[METADATA_URL] = 1
    server.delays[JWKS_URL] = 1
    error = assert_raises(Rakomi::DiscoveryError) { elapsed { client(server, timeout: 1.4).discover } }
    assert_equal "discovery/timeout", error.code
    assert_operator @elapsed, :<, 1.9
    assert_equal ISSUER, client(server, timeout: 2.5).discover.issuer
  end

  def test_the_client_timeout_bounds_the_key_set_read_and_a_read_cut_short_is_not_kept
    v = vector("verify/rs256-mode-a")
    short = fixture
    short["exchanges"][1]["response"]["headers"]["cache-control"] = "public, max-age=60"
    server = Server.new(short) { |_form| raise IOError }
    c = SteppedClient.new(issuer: ISSUER, http: server, clock: -> { v["now"] }, timeout: 0.3)
    c.mono = 0.0
    c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"])
    c.mono = 61.0
    server.delays[JWKS_URL] = 5
    error = assert_raises(Rakomi::TokenError) do
      elapsed { c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"]) }
    end
    assert_equal "jwks/fetch_failed", error.code
    assert_operator @elapsed, :<, 3
    server.delays.clear
    c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"])
    assert_equal 3, server.counts[JWKS_URL]
  end

  def test_the_key_set_is_fetched_again_after_its_max_age
    v = vector("verify/rs256-mode-a")
    short = fixture
    short["exchanges"][1]["response"]["headers"]["cache-control"] = "public, max-age=60"
    server = Server.new(short) { |_form| raise IOError }
    c = stepped(server, v["now"])
    c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"])
    c.mono = 59.0
    c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"])
    assert_equal 1, server.counts[JWKS_URL]
    c.mono = 61.0
    c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"])
    assert_equal 2, server.counts[JWKS_URL]
  end

  def verified(id, **pins)
    v = vector(id)
    c = Rakomi::Client.new(issuer: ISSUER, http: Server.new(fixture) { |_form| raise IOError }, clock: -> { v["now"] })
    c.verify_access_token(v["input"]["token"], audience: v["input"]["audience"], **pins)
  end

  def test_a_verified_user_token_is_a_frozen_value_with_the_user_id
    t = verified("verify/user-token-shape")
    assert_kind_of Rakomi::VerifiedAccessToken, t
    assert t.frozen?
    assert t.claims.frozen?
    assert_equal "user-1", t.user_id
    assert_equal "client-1", t.client_id
    refute t.m2m?
    assert_equal "user-1", t.claims["sub"]
  end

  def test_a_verified_m2m_token_has_no_user_id_though_it_has_a_sub
    t = verified("verify/m2m-token-shape")
    assert t.m2m?
    assert_nil t.user_id
    assert_equal "client-1", t.client_id
    assert_equal "client-1", t.claims["sub"]
  end

  def test_the_client_pin_is_compared_with_the_resolved_client_id
    assert_equal "client-1", verified("verify/client-id-from-azp", required_client_id: "client-1").client_id
    err = assert_raises(Rakomi::TokenError) { verified("verify/client-id-from-azp", required_client_id: "other") }
    assert_equal "token/client_mismatch", err.code
  end

  def test_a_client_id_conflict_is_refused_whatever_the_pins
    err = assert_raises(Rakomi::TokenError) { verified("verify/client-id-conflict", required_client_id: "other") }
    assert_equal "token/client_id_conflict", err.code
    err = assert_raises(Rakomi::TokenError) { verified("verify/client-id-conflict", required_tenant_id: "nope") }
    assert_equal "token/client_id_conflict", err.code
  end

  def test_authorization_requests_are_fresh_every_time
    c = client(Server.new(fixture) { |_form| raise IOError })
    a = c.build_authorization_request(redirect_uri: "https://app.test/cb")
    b = c.build_authorization_request(redirect_uri: "https://app.test/cb")
    %i[state nonce code_verifier].each { |field| refute_equal a[field], b[field], field }
    refute_includes a.inspect, a.code_verifier
  end

  def test_a_token_set_never_shows_its_tokens
    server = Server.new(fixture) { |_form| tokens("rt-secret-2") }
    set = client(server).refresh_token("rt-1")
    refute_includes set.inspect, "rt-secret-2"
    refute_includes set.inspect, "\"at\""
  end

  def test_clock_tolerance_is_kept_within_0_and_120
    assert_equal 120, client(nil, clock_tolerance: 500).clock_tolerance
    assert_equal 0, client(nil, clock_tolerance: -5).clock_tolerance
    assert_equal 30, client(nil, clock_tolerance: Float::NAN).clock_tolerance
    assert_equal 30, client(nil, clock_tolerance: "10").clock_tolerance
  end

  def test_the_client_hides_its_secret
    c = Rakomi::Client.new(issuer: ISSUER, client_id: "client-1", client_secret: "s3cr3t-value")
    refute_includes c.inspect, "s3cr3t-value"
  end

  def test_a_failed_revocation_of_a_dropped_answer_is_logged_without_the_token
    logged = []
    logger = Object.new
    logger.define_singleton_method(:warn) { |message| logged << message }
    server = Server.new(fixture) do |_form|
      Rakomi::Response.new(200, {}, JSON.generate(token_type: "Bearer", refresh_token: "rt-dropped"))
    end
    # The revocation endpoint is not served: no answer arrives.
    error = assert_raises(Rakomi::OAuthError) { client(server, logger: logger).refresh_token("rt-1") }
    assert_equal "oauth/invalid_token_response", error.code
    assert_equal 1, logged.length
    refute_includes logged.first, "rt-dropped"
  end

  def capture_logger(logged)
    logger = Object.new
    logger.define_singleton_method(:warn) { |message| logged << message }
    logger
  end

  def exchange(c)
    c.exchange_code("code-1", code_verifier: "verifier-1", redirect_uri: "https://app.test/cb", nonce: "nonce-1")
  end

  def test_the_warnings_of_a_dropped_code_exchange_omit_both_tokens
    logged = []
    server = Server.new(fixture) do |_form|
      Rakomi::Response.new(200, {}, JSON.generate(access_token: "at-dropped", token_type: "mac",
                                                  refresh_token: "rt-dropped"))
    end
    server.revocation_status = 503
    error = assert_raises(Rakomi::OAuthError) { exchange(client(server, logger: capture_logger(logged))) }
    assert_equal "oauth/invalid_token_response", error.code
    assert_equal [%w[rt-dropped refresh_token], %w[at-dropped access_token]],
                 server.revocations.map { |r| r[:form].values_at("token", "token_type_hint") }
    assert_equal 2, logged.length
    logged.each do |message|
      refute_includes message, "rt-dropped"
      refute_includes message, "at-dropped"
    end
  end

  def test_an_unexpected_revocation_failure_is_logged_without_the_token_and_keeps_the_error
    logged = []
    server = Server.new(fixture) do |_form|
      Rakomi::Response.new(200, {}, JSON.generate(access_token: "at-dropped", token_type: "mac",
                                                  refresh_token: "rt-dropped"))
    end
    c = client(server, logger: capture_logger(logged))
    c.define_singleton_method(:revoke_token) { |token, **| raise ArgumentError, "unexpected #{token}" }
    error = assert_raises(Rakomi::OAuthError) { exchange(c) }
    assert_equal "oauth/invalid_token_response", error.code
    assert_equal 2, logged.length
    logged.each do |message|
      refute_includes message, "rt-dropped"
      refute_includes message, "at-dropped"
    end
  end

  def test_a_logger_that_raises_does_not_change_the_error
    server = Server.new(fixture) do |_form|
      Rakomi::Response.new(200, {}, JSON.generate(access_token: "at-dropped", token_type: "mac",
                                                  refresh_token: "rt-dropped"))
    end
    logger = Object.new
    logger.define_singleton_method(:warn) { |_message| raise IOError, "log sink down" }
    error = assert_raises(Rakomi::OAuthError) { exchange(client(server, logger: logger)) }
    assert_equal "oauth/invalid_token_response", error.code
    assert_equal 2, server.revocations.length
  end

  def test_a_dropped_refresh_answer_revokes_only_its_refresh_token
    server = Server.new(fixture) do |_form|
      Rakomi::Response.new(200, {}, JSON.generate(access_token: "at-dropped", token_type: "mac",
                                                  refresh_token: "rt-dropped"))
    end
    server.revocation_status = 200
    assert_raises(Rakomi::OAuthError) { client(server).refresh_token("rt-1") }
    assert_equal [%w[rt-dropped refresh_token]],
                 server.revocations.map { |r| r[:form].values_at("token", "token_type_hint") }
  end

  def test_a_dropped_answer_is_revoked_with_client_secret_post
    server = Server.new(fixture) do |_form|
      Rakomi::Response.new(200, {}, JSON.generate(access_token: "at-dropped", token_type: "mac",
                                                  refresh_token: "rt-dropped"))
    end
    server.revocation_status = 200
    c = client(server, client_auth_method: "client_secret_post")
    assert_raises(Rakomi::OAuthError) { exchange(c) }
    assert_equal 2, server.revocations.length
    server.revocations.each do |r|
      refute r[:headers].key?("authorization")
      assert_equal %w[client-1 secret], r[:form].values_at("client_id", "client_secret")
    end
  end

  def test_an_empty_or_non_string_token_of_a_dropped_answer_is_not_sent
    [["", 42], [nil, ""], [{ "a" => 1 }, nil]].each do |access_token, refresh_token|
      server = Server.new(fixture) do |_form|
        Rakomi::Response.new(200, {}, JSON.generate(access_token: access_token, token_type: "Bearer",
                                                    refresh_token: refresh_token))
      end
      server.revocation_status = 200
      assert_raises(Rakomi::OAuthError) { exchange(client(server)) }
      assert_empty server.revocations, [access_token, refresh_token].inspect
    end
  end

  def test_a_discovery_timeout_has_its_code
    slow = Object.new
    slow.define_singleton_method(:call) do |*|
      sleep 5
      raise IOError
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, timeout: 0.2, http: Rakomi::Client.const_get(:DiscoveryAdapter).new(slow)) }
    assert_equal "discovery/timeout", error.code
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 2
  end

  def test_the_issuer_codes
    assert_equal "config/missing_issuer", assert_raises(Rakomi::ConfigurationError) { Rakomi::Client.new(issuer: nil) }.code
    assert_equal "config/invalid_issuer",
                 assert_raises(Rakomi::ConfigurationError) { Rakomi::Client.new(issuer: "http://x.test") }.code
  end

  # ── the built-in transport ──────────────────────────────────────────────────────────────────────────────────────

  def serve(response)
    server = TCPServer.new("127.0.0.1", 0)
    requests = Queue.new
    thread = Thread.new do
      socket = server.accept
      head = +""
      head << socket.gets until head.end_with?("\r\n\r\n")
      length = head[/^content-length: (\d+)/i, 1].to_i
      requests << (head + socket.read(length))
      socket.write(response)
      socket.close
    rescue IOError, SystemCallError
      nil
    end
    [server, requests, thread]
  end

  def test_the_transport_posts_and_does_not_follow_redirects
    server, requests, thread = serve("HTTP/1.1 302 Found\r\nLocation: https://elsewhere.test/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    response = Rakomi::Transport.new.call("POST", "http://127.0.0.1:#{server.addr[1]}/token",
                                          { "content-type" => "application/x-www-form-urlencoded" }, "a=1")
    assert_equal 302, response.status
    assert_equal "https://elsewhere.test/", response.headers["location"]
    assert_match(/\APOST \/token HTTP/, requests.pop)
  ensure
    thread&.join(1)
    server&.close
  end

  def test_the_transport_refuses_plain_http_outside_loopback
    error = assert_raises(Rakomi::Transport::Failure) { Rakomi::Transport.new.call("GET", "http://example.test/", {}, nil) }
    refute_includes error.message, "example.test"
  end

  def test_the_transport_caps_the_body
    body = "x" * (Rakomi::Transport::MAX_BODY_BYTES + 1)
    server, _requests, thread = serve("HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
    assert_raises(Rakomi::Transport::Failure) do
      Rakomi::Transport.new.call("GET", "http://127.0.0.1:#{server.addr[1]}/", {}, nil)
    end
  ensure
    thread&.join(1)
    server&.close
  end
end
