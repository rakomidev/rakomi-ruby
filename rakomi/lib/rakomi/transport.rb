# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"

module Rakomi
  # One HTTP answer: an Integer status, the headers (names in lower case, values as strings) and the body as a String.
  Response = Struct.new(:status, :headers, :body)

  # Whether one request has begun to leave, agreed between the thread that sends it and the thread that waits for it
  # at most so long: once #give_up has returned true, #start! raises and the request is never sent.
  class Attempt
    def initialize
      @mutex = Mutex.new
      @state = :connecting
    end

    # Called when the connection is ready, before the first byte of the request.
    def start!
      @mutex.synchronize do
        raise Transport::NotSent, "the time was up before the request was sent" if @state == :given_up

        @state = :started
      end
    end

    def started?
      @mutex.synchronize { @state == :started }
    end

    # True when the request has not begun to leave; from then on it never does.
    def give_up
      @mutex.synchronize do
        @state = :given_up unless @state == :started
        @state == :given_up
      end
    end
  end
  private_constant :Attempt

  # The built-in transport of Rakomi::Client, on Net::HTTP: certificate verification on, redirects never followed,
  # https only (plain http only for localhost, 127.0.0.1 or [::1]), 5 s to connect, 10 s for each read or write, and
  # a body of at most 1 MiB.
  #
  # A transport of your own passed as `http:` to Rakomi::Client.new must respond to
  # `call(method, url, headers, body)` (method "GET" or "POST", url a String, headers a Hash, body a String or nil)
  # and return a Rakomi::Response, or raise any StandardError when no answer arrives. When the request was certainly
  # not sent (the name was not found, the connection or the TLS handshake failed) it raises
  # Rakomi::Transport::NotSent: a refresh token is then still good. It must verify TLS certificates, must not follow
  # redirects and must not send a request again on its own.
  class Transport
    OPEN_TIMEOUT = 5
    READ_TIMEOUT = 10
    WRITE_TIMEOUT = 10
    MAX_BODY_BYTES = 1_048_576

    # No answer arrived. The message is fixed: it never names the URL, a header or the body.
    class Failure < StandardError; end

    # The request was not sent: no byte of it left this process.
    class NotSent < Failure; end

    def call(method, url, headers, body, attempt: Attempt.new)
      uri = URI.parse(url)
      raise NotSent, "refusing a non-https URL" unless HTTPClient.permitted?(uri)

      # Net::HTTP.start runs the block once it is connected, the TLS handshake included.
      Net::HTTP.start(uri.hostname, uri.port, **connection_options(uri)) do |http|
        attempt.start!
        request = method == "POST" ? Net::HTTP::Post.new(uri) : Net::HTTP::Get.new(uri)
        headers.each { |name, value| request[name] = value }
        request["Accept-Encoding"] = "identity"
        request.body = body if body
        http.request(request) do |response|
          return Response.new(response.code.to_i, header_hash(response), read_body(response))
        end
      end
    rescue Failure
      raise
    rescue StandardError => e
      raise (attempt.started? ? Failure : NotSent), "request failed: #{e.class}", cause: nil
    end

    private

    def connection_options(uri)
      options = { open_timeout: OPEN_TIMEOUT, read_timeout: READ_TIMEOUT, write_timeout: WRITE_TIMEOUT }
      return options.merge(use_ssl: false) unless uri.is_a?(URI::HTTPS)

      options.merge(use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_PEER, ssl_timeout: OPEN_TIMEOUT)
    end

    def header_hash(response)
      response.to_hash.to_h { |name, values| [name.downcase, values.join(", ")] }
    end

    def read_body(response)
      body = +""
      response.read_body do |chunk|
        body << chunk
        raise Failure, "response exceeds #{MAX_BODY_BYTES} bytes" if body.bytesize > MAX_BODY_BYTES
      end
      body
    end
  end
end
