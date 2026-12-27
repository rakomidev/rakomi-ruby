# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"
require "zlib"

module Rakomi
  # The time left for one discovery call. Every request runs under #run, which bounds the whole request (name
  # lookup, connect, TLS handshake, headers and body) by the time left; once it is used up, discovery stops with
  # Rakomi::DiscoveryError.
  class Deadline
    def initialize(seconds)
      unless seconds.is_a?(Numeric) && seconds.positive?
        raise ConfigurationError, "timeout must be a positive number of seconds"
      end

      @seconds = seconds
      @at = Deadline.now + seconds
    end

    def self.now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    # Seconds left, never below zero.
    def left
      [@at - Deadline.now, 0].max
    end

    def check!
      raise timeout_error, cause: nil unless left.positive?
    end

    # The name of the worker threads of #run.
    WORKER_NAME = "rakomi-deadline"

    # Runs the block in a worker thread and waits for it at most the time left. When the time is up the worker is
    # killed and Rakomi::DiscoveryError is raised at once, even if the worker is stuck in a call that cannot be
    # interrupted (a name lookup, a server sending its headers one byte at a time). Returns the block's value or
    # raises what the block raised. However #run ends (the caller's thread interrupted or killed while it waits
    # included), the worker does not outlive it, unless `interrupted` takes it over: an interrupt of the caller is let
    # in only while it waits, never between starting the worker and holding it.
    #
    # `interrupted` is called with the worker, which may have finished, when the caller is interrupted while it waits.
    # It returns true when it takes the worker over; it then has to end it once the time is up.
    def run(interrupted: nil, &block)
      check!
      Thread.handle_interrupt(Object => :never) do
        worker = Thread.new do
          Thread.current.report_on_exception = false
          Thread.current.name = WORKER_NAME
          # A new thread inherits the deferral of the thread that starts it; the block runs interruptible.
          Thread.handle_interrupt(Object => :immediate, &block)
        end
        waited = false
        begin
          finished = Thread.handle_interrupt(Object => :immediate) { worker.join(left) }
          waited = true
          raise timeout_error, cause: nil unless finished

          worker.value
        ensure
          # A worker whose status is nil ended with an exception, which #join raised here: no interrupt.
          kept = !waited && !worker.status.nil? && interrupted&.call(worker)
          worker.kill if !kept && worker.alive?
        end
      end
    end

    # The error #run raises once the time is up. Whoever raises it passes `cause: nil`: it keeps no other error
    # (a Net::OpenTimeout names host:port) as its cause.
    def timeout_error
      DeadlineExceeded.new(message)
    end

    private

    def message
      "discovery timed out after #{@seconds} s"
    end
  end

  # Minimal HTTPS GET client on Net::HTTP: certificate verification on, no redirects followed, the whole request
  # bounded by the discovery deadline (Deadline#run) and a cap on the response size, enforced while the body is
  # read. Plain http only for a loopback host.
  class HTTPClient
    DEFAULT_TIMEOUT = 10
    MAX_BODY_BYTES = 1_048_576

    # The hosts plain http is allowed for, for local development.
    LOOPBACK_HOSTS = %w[localhost 127.0.0.1 [::1]].freeze

    # True for an https URI with a host, or an http URI whose host is localhost, 127.0.0.1 or [::1].
    def self.permitted?(uri)
      return false unless uri.is_a?(URI::HTTP) && uri.host && !uri.host.empty?

      uri.is_a?(URI::HTTPS) || LOOPBACK_HOSTS.include?(uri.host.downcase)
    end

    def initialize(deadline: Deadline.new(DEFAULT_TIMEOUT), max_body_bytes: MAX_BODY_BYTES)
      @deadline = deadline
      @max_body_bytes = max_body_bytes
    end

    # True when every request of this client already runs under `deadline` (Deadline#run), so a caller holding
    # the same deadline need not run it again.
    def bound_by?(deadline)
      @deadline.equal?(deadline)
    end

    # Returns [status, body, headers] for an https URI, or an http URI on a loopback host.
    def get(uri)
      raise DiscoveryError, "refusing a non-https URL" unless self.class.permitted?(uri)

      @deadline.run { fetch(uri) }
    end

    private

    def fetch(uri)
      Net::HTTP.start(uri.hostname, uri.port, **connection_options(uri)) do |http|
        request = Net::HTTP::Get.new(uri)
        request["Accept"] = "application/json"
        # No compressed body: the 1 MiB cap counts the bytes on the wire, and nothing is inflated.
        request["Accept-Encoding"] = "identity"
        http.read_timeout = @deadline.left
        # A body shorter than its Content-Length is a failed request, not a short document.
        http.ignore_eof = false
        http.request(request) do |response|
          return [response.code.to_i, read_body(http, response), response.to_hash.transform_values { |v| v.join(", ") }]
        end
      end
    # No wrapped error is kept as the cause: its text may name the host and port.
    rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout
      @deadline.check!
      raise DiscoveryError, "request timed out", cause: nil
    rescue OpenSSL::OpenSSLError, SystemCallError, SocketError, IOError, Net::ProtocolError, Net::HTTPBadResponse,
           Net::HTTPHeaderSyntaxError, Zlib::Error => e
      raise DiscoveryError, "request failed: #{e.class}", cause: nil
    end

    def connection_options(uri)
      left = @deadline.left
      timeouts = { open_timeout: left, read_timeout: left, write_timeout: left }
      return timeouts.merge(use_ssl: false) unless uri.is_a?(URI::HTTPS)

      timeouts.merge(use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_PEER, ssl_timeout: left)
    end

    def read_body(http, response)
      body = +""
      response.read_body do |chunk|
        body << chunk
        if body.bytesize > @max_body_bytes
          raise DiscoveryError.new("response exceeds #{@max_body_bytes} bytes", code: "discovery/too_large")
        end

        @deadline.check!
        http.read_timeout = @deadline.left
      end
      body
    end
  end
end
