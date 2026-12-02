# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"

module Rakomi
  # Minimal HTTPS GET client on Net::HTTP: certificate verification on, no redirects followed,
  # timeouts on every phase and a cap on the response size. Plain http only for a loopback host.
  class HTTPClient
    DEFAULT_TIMEOUT = 5
    MAX_BODY_BYTES = 1_048_576

    # The hosts plain http is allowed for, for local development.
    LOOPBACK_HOSTS = %w[localhost 127.0.0.1 [::1]].freeze

    # True for an https URI with a host, or an http URI whose host is localhost, 127.0.0.1 or [::1].
    def self.permitted?(uri)
      return false unless uri.is_a?(URI::HTTP) && uri.host && !uri.host.empty?

      uri.is_a?(URI::HTTPS) || LOOPBACK_HOSTS.include?(uri.host.downcase)
    end

    def initialize(open_timeout: DEFAULT_TIMEOUT, read_timeout: DEFAULT_TIMEOUT, max_body_bytes: MAX_BODY_BYTES)
      @open_timeout = open_timeout
      @read_timeout = read_timeout
      @max_body_bytes = max_body_bytes
    end

    # Returns [status, body] for an https URI, or an http URI on a loopback host.
    def get(uri)
      raise DiscoveryError, "refusing a non-https URL: #{uri}" unless self.class.permitted?(uri)

      Net::HTTP.start(uri.hostname, uri.port, **connection_options(uri)) do |http|
        request = Net::HTTP::Get.new(uri)
        request["Accept"] = "application/json"
        http.request(request) do |response|
          return [response.code.to_i, read_body(response, uri)]
        end
      end
    rescue Net::OpenTimeout, Net::ReadTimeout, Net::WriteTimeout
      raise DiscoveryError, "timed out fetching #{uri}"
    rescue OpenSSL::SSL::SSLError, SystemCallError, SocketError, IOError, EOFError => e
      raise DiscoveryError, "could not fetch #{uri}: #{e.class}"
    end

    private

    def connection_options(uri)
      timeouts = { open_timeout: @open_timeout, read_timeout: @read_timeout, write_timeout: @read_timeout }
      return timeouts.merge(use_ssl: false) unless uri.is_a?(URI::HTTPS)

      timeouts.merge(use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_PEER, ssl_timeout: @open_timeout)
    end

    def read_body(response, uri)
      body = +""
      response.read_body do |chunk|
        body << chunk
        raise DiscoveryError, "response from #{uri} exceeds #{@max_body_bytes} bytes" if body.bytesize > @max_body_bytes
      end
      body
    end
  end
end
