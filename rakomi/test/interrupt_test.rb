# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "open3"
require "rbconfig"
require "socket"
require "timeout"
require "rakomi"

# An interrupt of the calling thread (Timeout.timeout, Thread#raise, Thread#kill) while a token request is out: the
# caller is released at once, a request that has left is answered in the background, and tokens nobody waits for are
# revoked.
class InterruptTest < Minitest::Test
  DIR = File.expand_path("../../conformance/v1", __dir__)
  ISSUER = "https://issuer.test/t/tn_test"
  TOKEN_URL = "#{ISSUER}/oauth/token".freeze
  REVOKE_URL = "#{ISSUER}/oauth/revoke".freeze

  class Cancelled < StandardError; end

  # Serves discovery, holds each token answer until #answer, and records the revocations.
  class LateServer
    attr_reader :revoked, :sent
    attr_accessor :revocation_failures

    def initialize
      @exchanges = JSON.parse(File.read(File.join(DIR, "discovery/fixtures/full.json")))["exchanges"]
      @answers = Queue.new
      @sent = Queue.new
      @revoked = Queue.new
      @revocation_failures = 0
    end

    def answer(status = 200, body = { access_token: "at-late", token_type: "Bearer", expires_in: 900, refresh_token: "rt-late" })
      @answers << Rakomi::Response.new(status, {}, JSON.generate(body))
    end

    def fail_with(error)
      @answers << error
    end

    def call(method, url, _headers, body)
      if url == TOKEN_URL
        @sent << URI.decode_www_form(body).to_h
        answer = @answers.pop
        raise answer if answer.is_a?(Exception)

        return answer
      end
      if url == REVOKE_URL
        @revoked << URI.decode_www_form(body).to_h.slice("token", "token_type_hint")
        raise IOError, "no answer" if (self.revocation_failures -= 1) >= 0

        return Rakomi::Response.new(200, {}, "{}")
      end
      served = @exchanges.find { |e| e["request"]["method"] == method && e["request"]["url"] == url }["response"]
      Rakomi::Response.new(served["status"], served["headers"], JSON.generate(served["body"]))
    end
  end

  Log = Struct.new(:lines) do
    def warn(line)
      lines << line
    end
  end

  def setup
    @server = LateServer.new
    @log = Log.new([])
    @client = Rakomi::Client.new(issuer: ISSUER, client_id: "client-1", client_secret: "secret", http: @server, logger: @log)
    @client.discover
  end

  def teardown
    # No test leaves a request behind for the next one.
    20.times { @server.answer(400, error: "invalid_grant") }
    wait_until { background.none?(&:alive?) }
  end

  def background
    Thread.list.select { |t| t.name == "rakomi-abandoned" }
  end

  def wait_until(seconds = 5)
    limit = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    until yield
      flunk "nothing happened within #{seconds} s" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > limit
      sleep 0.01
    end
  end

  def value(thread)
    Timeout.timeout(5) { thread.value }
  end

  def exchange
    @client.exchange_code("code-1", code_verifier: "v", redirect_uri: "https://app.test/cb", nonce: "n")
  end

  def interrupted(&call)
    thread = Thread.new(&call)
    thread.report_on_exception = false
    wait_until { !@server.sent.empty? }
    thread.raise(Cancelled, "cancelled")
    assert_raises(Cancelled) { value(thread) }
  end

  def revocations(count)
    wait_until { @server.revoked.size >= count }
    Array.new(@server.revoked.size) { @server.revoked.pop }
  end

  def test_an_interrupted_code_exchange_returns_at_once_and_its_tokens_are_revoked
    interrupted { exchange }
    assert_empty @server.revoked
    @server.answer
    assert_equal [{ "token" => "rt-late", "token_type_hint" => "refresh_token" },
                  { "token" => "at-late", "token_type_hint" => "access_token" }], revocations(2)
    assert_equal 1, @server.sent.size
  end

  def test_a_killed_thread_and_a_timeout_do_the_same
    thread = Thread.new { exchange }
    wait_until { !@server.sent.empty? }
    thread.kill
    @server.answer
    assert_equal %w[rt-late at-late], revocations(2).map { |r| r["token"] }

    assert_raises(Timeout::Error) { Timeout.timeout(0.2) { exchange } }
    @server.answer
    assert_equal %w[rt-late at-late], revocations(2).map { |r| r["token"] }
  end

  def test_an_interrupted_refresh_is_not_sent_again_and_its_new_token_is_revoked
    interrupted { @client.refresh_token("rt-1") }
    @server.answer
    assert_equal ["rt-late"], revocations(1).map { |r| r["token"] }
    assert_equal 1, @server.sent.size
  end

  def test_a_thread_waiting_for_an_interrupted_refresh_gets_its_tokens
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") }
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    # A call made after the interrupt joins the request too: the token is not sent a second time.
    later = Thread.new { @client.refresh_token("rt-1") }
    wait_until { later.status == "sleep" }
    @server.answer
    assert_equal %w[rt-late rt-late], [waiting, later].map { |t| value(t).refresh_token }
    wait_until { background.none?(&:alive?) }
    assert_empty @server.revoked
    assert_equal 1, @server.sent.size
  end

  def test_an_interrupted_waiting_thread_does_not_keep_the_tokens_of_an_interrupted_refresh
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") }
    waiting.report_on_exception = false
    wait_until { waiting.status == "sleep" }
    waiting.raise(Cancelled)
    assert_raises(Cancelled) { value(waiting) }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    @server.answer
    assert_equal ["rt-late"], revocations(1).map { |r| r["token"] }
  end

  def test_a_waiting_thread_gets_the_refusal_of_an_interrupted_refresh
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    @server.answer(400, error: "invalid_grant")
    refused = value(waiting)
    assert_kind_of Rakomi::OAuthError, refused
    refute_kind_of Rakomi::RefreshOutcomeUnknownError, refused
  end

  # The answer has arrived, but its ID token is not verified yet.
  def test_an_interrupt_after_the_answer_revokes_its_tokens_and_leaves_the_outcome_unknown
    verifying = Queue.new
    @client.define_singleton_method(:verify_id_token) do |*, **|
      verifying << true
      sleep
    end
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    @server.answer(200, access_token: "at-late", token_type: "Bearer", expires_in: 900, refresh_token: "rt-late", id_token: "x")
    Timeout.timeout(5) { verifying.pop }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    assert_kind_of Rakomi::RefreshOutcomeUnknownError, value(waiting)
    assert_equal ["rt-late"], revocations(1).map { |r| r["token"] }
  end

  # Interrupts the thread that calls `name`, right before or right after the method itself.
  def interrupt_around(name, before:)
    strike = -> { Thread.new(Thread.current) { |t| t.raise(Cancelled) }.join }
    @client.define_singleton_method(name) do |*args, **options|
      strike.call if before
      result = super(*args, **options)
      strike.call unless before
      result
    end
  end

  def test_an_interrupt_right_after_the_answer_revokes_its_tokens
    [true, false].each do |before|
      interrupt_around(:token_answer, before: before)
      [-> { exchange }, -> { @client.refresh_token("rt-1") }].zip([%w[rt-late at-late], %w[rt-late]]) do |call, revoked|
        @server.answer
        assert_raises(Cancelled) { value(Thread.new(&call).tap { |t| t.report_on_exception = false }) }
        assert_equal revoked, revocations(revoked.size).map { |r| r["token"] }
        wait_until { background.none?(&:alive?) }
        assert_empty @server.revoked
      end
    end
  end

  def test_the_last_waiting_thread_interrupted_after_the_outcome_revokes_its_tokens
    interrupt_around(:wait_for, before: false)
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Array.new(2) { Thread.new { @client.refresh_token("rt-1") } }
    waiting.each { |t| t.report_on_exception = false }
    wait_until { waiting.all? { |t| t.status == "sleep" } }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    @server.answer
    waiting.each { |t| assert_raises(Cancelled) { value(t) } }
    assert_equal ["rt-late"], revocations(1).map { |r| r["token"] }
    wait_until { background.none?(&:alive?) }
    assert_empty @server.revoked
  end

  def test_a_waiting_thread_interrupted_after_the_outcome_leaves_the_tokens_to_the_others
    interrupt_around(:wait_for, before: false)
    leader = Thread.new { @client.refresh_token("rt-1") }
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") }
    waiting.report_on_exception = false
    wait_until { waiting.status == "sleep" }
    @server.answer
    assert_equal "rt-late", value(leader).refresh_token
    assert_raises(Cancelled) { value(waiting) }
    wait_until { background.none?(&:alive?) }
    assert_empty @server.revoked
  end

  # A fork copies the refresh in flight, not the thread that sends it.
  def test_a_forked_process_does_not_send_or_wait_for_the_refresh_of_its_parent
    skip "no fork on this platform" unless Process.respond_to?(:fork)
    leader = Thread.new { @client.refresh_token("rt-1") }
    wait_until { !@server.sent.empty? }
    reader, writer = IO.pipe
    pid = fork do
      2.times do
        Timeout.timeout(5) { @client.refresh_token("rt-1") }
      rescue Exception => e # rubocop:disable Lint/RescueException -- the parent asserts on it
        writer.puts "#{e.class} #{@server.sent.size}"
      end
      writer.close
      exit!(0)
    end
    writer.close
    Process.wait(pid)
    assert_equal "Rakomi::RefreshOutcomeUnknownError 1\n" * 2, reader.read
    @server.answer
    assert_equal "rt-late", value(leader).refresh_token
  ensure
    reader&.close
  end

  # On Ruby 3.1 and 3.2 a new thread may run only later: its name must not depend on that.
  def test_a_background_thread_has_its_name_from_the_start
    abandoned = Rakomi::Client.const_get(:Abandoned, false)
    release = Queue.new
    20.times do
      started = abandoned.run { release.pop }
      named = background.size
      release << true
      assert started
      assert_equal 1, named
      wait_until { background.none?(&:alive?) }
    end
  end

  def test_a_waiting_thread_gets_an_unknown_outcome_when_the_answer_is_lost
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    @server.answer(500, error: "server_error")
    assert_kind_of Rakomi::RefreshOutcomeUnknownError, value(waiting)
    assert_equal 1, @server.sent.size
  end

  # A transport of the app's own may raise what is not a StandardError.
  def test_a_waiting_thread_is_released_when_the_transport_of_an_interrupted_refresh_raises_anything
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    wait_until { !@server.sent.empty? }
    waiting = Thread.new { @client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    @server.fail_with(NotImplementedError.new("transport"))
    assert_kind_of Rakomi::RefreshOutcomeUnknownError, value(waiting)
    @server.answer
    assert_equal "rt-late", value(Thread.new { @client.refresh_token("rt-1") }).refresh_token
  end

  # Not a byte has left: the refresh token is still good, and the waiting threads may try again.
  def test_an_interrupt_before_the_request_leaves_tells_the_waiting_threads_that_nothing_was_sent
    connecting = Queue.new
    client = Rakomi::Client.new(issuer: ISSUER, client_id: "client-1")
    document = @client.discover
    client.define_singleton_method(:discover) { document }
    client.instance_variable_get(:@transport).define_singleton_method(:call) do |*_request, **|
      connecting << true
      sleep
    end
    leader = Thread.new { client.refresh_token("rt-1") }
    leader.report_on_exception = false
    Timeout.timeout(5) { connecting.pop }
    waiting = Thread.new { client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    error = value(waiting)
    refute_kind_of Rakomi::RefreshOutcomeUnknownError, error
    assert_equal "oauth/network_error", error.code
    assert_empty background
  end

  def test_an_interrupt_during_discovery_tells_the_waiting_threads_that_nothing_was_sent
    reading = Queue.new
    @client.define_singleton_method(:discover) do
      reading << true
      sleep
    end
    leader = Thread.new { @client.refresh_token("rt-1") }
    leader.report_on_exception = false
    Timeout.timeout(5) { reading.pop }
    waiting = Thread.new { @client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    assert_equal "oauth/network_error", value(waiting).code
    assert_empty @server.sent
  end

  # The first answer was lost, so the server may have used the refresh token up, though the retry never left.
  def test_an_interrupt_before_the_retry_leaves_gives_the_waiting_threads_an_unknown_outcome
    connecting = Queue.new
    first = true
    client = Rakomi::Client.new(issuer: ISSUER, client_id: "client-1")
    document = @client.discover
    client.define_singleton_method(:discover) { document }
    client.instance_variable_get(:@transport).define_singleton_method(:call) do |*_request, attempt:|
      if first
        attempt.start!
        first = false
        next Rakomi::Response.new(500, {}, "{}")
      end
      connecting << true
      sleep
    end
    leader = Thread.new { client.refresh_token("rt-1") }
    leader.report_on_exception = false
    Timeout.timeout(5) { connecting.pop }
    waiting = Thread.new { client.refresh_token("rt-1") rescue $! } # rubocop:disable Style/RescueModifier
    wait_until { waiting.status == "sleep" }
    leader.raise(Cancelled)
    assert_raises(Cancelled) { value(leader) }
    assert_kind_of Rakomi::RefreshOutcomeUnknownError, value(waiting)
    assert_empty background
  end

  def test_a_failed_revocation_is_tried_once_more_and_logged_without_the_token
    @server.revocation_failures = 2
    interrupted { @client.refresh_token("rt-1") }
    @server.answer
    assert_equal %w[rt-late rt-late], revocations(2).map { |r| r["token"] }
    wait_until { !@log.lines.empty? }
    assert_match(/refresh token .* was not revoked \(oauth\/network_error\)/, @log.lines.join)
    refute_match(/rt-late/, @log.lines.join)
  end

  def test_nothing_is_raised_in_another_thread
    before = Thread.abort_on_exception
    Thread.abort_on_exception = true
    @client.define_singleton_method(:revoke_token) { |*| raise NotImplementedError, "broken" }
    interrupted { @client.refresh_token("rt-1") }
    @server.answer
    wait_until { background.none?(&:alive?) }
  ensure
    Thread.abort_on_exception = before
  end

  def test_a_request_nobody_waits_for_ends_at_its_own_time_limit
    short = Rakomi::Client.new(issuer: ISSUER, client_id: "client-1", http: @server, timeout: 0.5, logger: @log)
    short.discover
    interrupted { short.refresh_token("rt-1") }
    assert_equal 1, background.size
    wait_until(3) { background.none?(&:alive?) }
    wait_until { Thread.list.none? { |t| t.name == Rakomi::Deadline::WORKER_NAME } }
    assert_equal 1, @server.sent.size
  end

  def test_the_number_of_requests_nobody_waits_for_is_limited
    limit = Rakomi::Client::MAX_ABANDONED_REQUESTS
    (limit + 2).times do |i|
      interrupted { @client.refresh_token("rt-#{i}") }
      @server.sent.clear
    end
    assert_equal limit, background.size
    assert_equal 2, @log.lines.grep(/stopped/).size
  end

  # The built-in transport, connecting to a port that accepts the connection and never starts TLS: not a byte of the
  # request has left.
  def test_a_request_that_was_not_sent_ends_with_its_thread
    silent = TCPServer.new("127.0.0.1", 0)
    handed = []
    client = Rakomi::Client.new(issuer: ISSUER, client_id: "client-1")
    thread = Thread.new do
      client.send(:send_post, "https://127.0.0.1:#{silent.addr[1]}/token", {}, "a=b", 5) { |late| handed << late }
    end
    thread.report_on_exception = false
    connection = silent.accept
    sleep 0.1
    thread.raise(Cancelled)
    assert_raises(Cancelled) { value(thread) }
    wait_until { Thread.list.none? { |t| t.name == Rakomi::Deadline::WORKER_NAME } }
    assert_equal [nil], handed
    assert_empty background
  ensure
    connection&.close
    silent&.close
  end

  # A process that ends, or a forked one, does not wait for a request of the thread that was interrupted.
  SCRIPT = <<~'RUBY'
    require "json"
    require "rakomi"
    fixture = JSON.parse(File.read(ARGV.fetch(0)))["exchanges"]
    hang = Object.new
    hang.define_singleton_method(:call) do |method, url, *|
      sleep if url.end_with?("/oauth/token")
      r = fixture.find { |e| e["request"]["method"] == method && e["request"]["url"] == url }["response"]
      Rakomi::Response.new(r["status"], r["headers"], JSON.generate(r["body"]))
    end
    client = Rakomi::Client.new(issuer: "https://issuer.test/t/tn_test", client_id: "c", http: hang, timeout: 60)
    client.discover
    names = -> { Thread.list.map(&:name).compact.grep(/rakomi/).sort }
    interrupt = lambda do |token|
      t = Thread.new { client.refresh_token(token) }
      t.report_on_exception = false
      sleep 0.01 until names.call.include?("rakomi-deadline") && t.status == "sleep"
      sleep 0.05
      t.raise(IOError)
      t.join rescue nil
    end
    interrupt.call("rt-1")
    puts "parent #{names.call.join(",")}"
    $stdout.flush
    if ARGV[1] == "fork"
      pid = fork do
        puts "child #{names.call.join(",")}"
        interrupt.call("rt-2")
        puts "child #{names.call.join(",")}"
      end
      Process.wait(pid)
    end
  RUBY

  def run_script(*args)
    fixture = File.join(DIR, "discovery/fixtures/full.json")
    lib = File.expand_path("../lib", __dir__)
    Timeout.timeout(20) { Open3.capture2e(RbConfig.ruby, "-I", lib, "-e", SCRIPT, fixture, *args) }
  end

  def test_a_process_that_ends_does_not_wait
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    out, status = run_script
    assert status.success?, out
    assert_equal "parent rakomi-abandoned,rakomi-deadline\n", out
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 15
  end

  def test_a_forked_process_starts_without_them_and_ends_without_waiting
    skip "no fork on this platform" unless Process.respond_to?(:fork)
    out, status = run_script("fork")
    assert status.success?, out
    assert_equal "parent rakomi-abandoned,rakomi-deadline\nchild \nchild rakomi-abandoned,rakomi-deadline\n", out
  end
end
