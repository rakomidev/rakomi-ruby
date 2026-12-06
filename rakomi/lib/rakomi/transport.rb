# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"

module Rakomi
  # One HTTP answer: an Integer status, the headers (names in lower case, values as strings) and the body as a String.
  Response = Struct.new(:status, :headers, :body)

  # The built-in transport of Rakomi::Client, on Net::HTTP: certificate verification on, redirects never followed,
  # https only (plain http only for localhost, 127.0.0.1 or [::1]), 5 s to connect, 10 s for each read or write, and
  # a body of at most 1 MiB.
  #
  # A transport of your own passed as `http:` to Rakomi::Client.new must respond to
  # `call(method, url, headers, body)` (method "GET" or "POST", url a String, headers a Hash, body a String or nil)
  # and return a Rakomi::Response, or raise any StandardError when no answer arrives. It must verify TLS certificates
  # and must not follow redirects.
  class Transport
    OPEN_TIMEOUT = 5
    READ_TIMEOUT = 10
    WRITE_TIMEOUT = 10
    MAX_BODY_BYTES = 1_048_576

    # No answer arrived. The message is fixed: it never names the URL, a header or the body.
    class Failure < StandardError; end

    def call(method, url, headers, body)
      uri = URI.parse(url)
      raise Failure, "refusing a non-https URL" unless HTTPClient.permitted?(uri)

      Net::HTTP.start(uri.hostname, uri.port, **connection_options(uri)) do |http|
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
      raise Failure, "request failed: #{e.class}", cause: nil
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
