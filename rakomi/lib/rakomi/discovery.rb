# frozen_string_literal: true

require "json"
require "strscan"
require "uri"

module Rakomi
  # The OpenID Provider metadata of an issuer and the JSON Web Key Set it publishes.
  Discovery = Struct.new(:configuration, :jwks, :jwks_max_age, keyword_init: true) do
    def issuer
      configuration.fetch("issuer")
    end

    def authorization_endpoint
      configuration.fetch("authorization_endpoint")
    end

    def token_endpoint
      configuration.fetch("token_endpoint")
    end

    def userinfo_endpoint
      configuration["userinfo_endpoint"]
    end

    def end_session_endpoint
      configuration["end_session_endpoint"]
    end

    def revocation_endpoint
      configuration["revocation_endpoint"]
    end

    # True when the issuer sends `iss` with every authorization response (RFC 9207).
    def authorization_response_iss_parameter_supported
      configuration["authorization_response_iss_parameter_supported"] == true
    end

    def code_challenge_methods_supported
      configuration["code_challenge_methods_supported"]
    end

    # The positive integer the issuer's key set names as `revocation_epoch`, or nil: tokens issued before it, once
    # it is in the past, are revoked.
    def revocation_epoch
      epoch = jwks["revocation_epoch"]
      epoch.is_a?(Integer) && epoch.positive? ? epoch : nil
    end

    def jwks_uri
      configuration.fetch("jwks_uri")
    end

    def keys
      jwks.fetch("keys")
    end
  end

  # Checks a URL as written, so that every Rakomi SDK reads it the same way: an absolute http or https URL whose
  # authority is not empty and carries no user information.
  module URLCheck
    LOOPBACK_HOSTS = HTTPClient::LOOPBACK_HOSTS
    SHOWN_LENGTH = 80

    module_function

    # Returns [scheme, host] (both lower case) for an acceptable http or https URL, or nil.
    def parse(value)
      return nil unless value.is_a?(String) && !value.empty?
      return nil if value.match?(/[[:space:][:cntrl:]]/)

      match = value.match(%r{\A(https?)://([^/?#]*)}i)
      return nil unless match

      authority = match[2]
      return nil if authority.empty? || authority.include?("@") || authority.include?("\\")

      host = authority.sub(/:\d+\z/, "")
      return nil if host.empty?
      return nil unless URI.parse(value).is_a?(URI::HTTP)

      [match[1].downcase, host.downcase]
    rescue URI::InvalidURIError
      nil
    end

    def userinfo?(value)
      match = value.match(%r{\A[^:/?#]*://([^/?#]*)})
      match ? match[1].include?("@") : false
    end

    def loopback?(host)
      LOOPBACK_HOSTS.include?(host)
    end

    # Characters never written as they are in an error message: controls (Cc, 0x7F and C1 included), format
    # characters (Cf, bidi controls included), line and paragraph separators (Zl, Zp), unassigned code points (Cn,
    # as of the Unicode version of the running Ruby; noncharacters included) and private use characters (Co).
    UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cn}\p{Co}]/

    # The value as it may appear in an error message: no user information, at most 80 characters, quoted and
    # escaped.
    def show(value)
      return "a #{value.class}" unless value.is_a?(String)

      text = value.b.sub(%r{\A([^:/?#]*://)[^/?#]*@}n, '\1').force_encoding(Encoding::UTF_8)
      %("#{shorten(text)}")
    end

    # Text read from a document (a member name, for one) as it may appear in an error message: at most 80
    # characters ("…" appended when cut) and escaped.
    def shorten(text)
      cut = text.length > SHOWN_LENGTH
      "#{escape(cut ? text[0, SHOWN_LENGTH] : text)}#{"…" if cut}"
    end

    # Text read from a document or passed in as the issuer, safe to put in a message: a backslash and a double
    # quote are escaped, a character of UNSAFE is written as \uXXXX (\u{XXXXX} above U+FFFF) and a byte that is
    # not valid UTF-8 (a lone surrogate included) as \xXX.
    def escape(value)
      value.to_s.dup.force_encoding(Encoding::UTF_8).each_char.map do |char|
        if !char.valid_encoding?
          char.bytes.map { |byte| format("\\x%02X", byte) }.join
        elsif char == "\\" || char == '"'
          "\\#{char}"
        elsif char.match?(UNSAFE)
          format(char.ord > 0xFFFF ? "\\u{%X}" : "\\u%04X", char.ord)
        else
          char
        end
      end.join
    end
  end
  private_constant :URLCheck

  # Fetches and checks the metadata of an issuer: OAuth 2.0 Authorization Server Metadata (RFC 8414) first,
  # then OpenID Connect Discovery 1.0.
  module Discoverer
    WELL_KNOWN_PATH = "/.well-known/openid-configuration"
    AUTHORIZATION_SERVER_WELL_KNOWN_PATH = "/.well-known/oauth-authorization-server"

    # Fields RFC 8414 metadata must carry for this client.
    REQUIRED_AUTHORIZATION_SERVER_FIELDS = %w[
      issuer
      authorization_endpoint
      token_endpoint
      jwks_uri
      response_types_supported
    ].freeze

    # Fields an OpenID Connect discovery document must carry.
    REQUIRED_FIELDS = (REQUIRED_AUTHORIZATION_SERVER_FIELDS + %w[
      subject_types_supported
      id_token_signing_alg_values_supported
    ]).freeze

    # JWK members that hold private key material: d, p, q, dp, dq, qi, oth (RSA and EC private keys), k (symmetric key).
    PRIVATE_KEY_MEMBERS = %w[d p q dp dq qi oth k].freeze

    # Fields that, when present, must be arrays of strings.
    STRING_ARRAY_FIELDS = %w[
      response_types_supported
      subject_types_supported
      id_token_signing_alg_values_supported
      scopes_supported
      grant_types_supported
      response_modes_supported
      token_endpoint_auth_methods_supported
      code_challenge_methods_supported
      claims_supported
    ].freeze

    # The document does not exist (HTTP 404): the next discovery URL is tried.
    class NotFound < DiscoveryError; end
    private_constant :NotFound

    # A JSON object was received but cannot be read (nested too deep, or a string with an unpaired surrogate
    # escape): like a document that fails a check, it stops discovery.
    class Unreadable < DiscoveryError
      DEFAULT_CODE = "discovery/invalid_document"
    end
    private_constant :Unreadable

    # JSON whitespace (RFC 8259, section 2) before the first value.
    OBJECT_START = /\A[ \t\n\r]*\{/

    # The deepest nesting of arrays and objects a document may have: the default max_nesting of Ruby's JSON
    # parser, which is also passed to it explicitly.
    MAX_DEPTH = 100

    # Inside a string: a \u escape of a high surrogate followed by one of a low surrogate (a pair), or of any
    # surrogate (unpaired when the pair did not match first).
    SURROGATE_PAIR = /\\u[dD][89abAB]\h\h\\u[dD][c-fC-F]\h\h/
    SURROGATE = /\\u[dD][89a-fA-F]\h\h/

    MISSING_ISSUER = "issuer is required and has no default: pass the issuer of the environment whose tokens " \
                     "you accept, the exact iss value they carry (e.g. https://api.rakomi.com/t/tn_...)"

    NOT_HTTPS = "must be an https URL (http only for localhost, 127.0.0.1 or [::1])"

    module_function

    # Checks the issuer passed in by the caller and returns it parsed. Raises Rakomi::ConfigurationError.
    def issuer_uri(issuer)
      raise ConfigurationError.new(MISSING_ISSUER, code: "config/missing_issuer") if issuer.nil?
      raise ConfigurationError.new("issuer must be a string", code: "config/invalid_issuer") unless issuer.is_a?(String)
      # Every check below reads the same text: the issuer as UTF-8, whatever encoding it was passed in.
      text = issuer.dup.force_encoding(Encoding::UTF_8)
      unless issuer.encoding.ascii_compatible? && text.valid_encoding?
        raise ConfigurationError.new("issuer is not a valid URL: #{URLCheck.show(issuer)}", code: "config/invalid_issuer")
      end
      raise ConfigurationError.new(MISSING_ISSUER, code: "config/missing_issuer") if text.strip.empty?
      if text.match?(/[[:space:][:cntrl:]]/)
        raise ConfigurationError.new("issuer is not a valid URL: #{URLCheck.show(text)}", code: "config/invalid_issuer")
      end
      raise ConfigurationError.new("issuer must not carry user information", code: "config/invalid_issuer") if URLCheck.userinfo?(text)
      raise ConfigurationError.new("issuer must not carry a query or fragment", code: "config/invalid_issuer") if text.match?(/[?#]/)

      scheme, host = URLCheck.parse(text)
      raise ConfigurationError.new("issuer #{NOT_HTTPS}: #{URLCheck.show(text)}", code: "config/invalid_issuer") unless scheme
      if scheme == "http" && !URLCheck.loopback?(host)
        raise ConfigurationError.new("issuer #{NOT_HTTPS}: #{URLCheck.show(text)}", code: "config/invalid_issuer")
      end

      URI.parse(text)
    end

    # Reads the metadata from the first discovery URL that answers HTTP 200 with a JSON object; that document
    # must pass every check, or discovery stops without trying the next URL. Running out of time stops discovery.
    def call(issuer, issuer_uri, http:, deadline:)
      loopback_issuer = URLCheck.loopback?(URLCheck.parse(issuer)[1])
      configuration = nil
      last_error = nil
      discovery_uris(issuer_uri).zip(%w[oauth-authorization-server openid-configuration],
                                     [REQUIRED_AUTHORIZATION_SERVER_FIELDS, REQUIRED_FIELDS]) do |uri, what, required|
        deadline.check!
        begin
          configuration = fetch_json(http, deadline, uri, "#{what} at #{URLCheck.show(uri.to_s)}")
        rescue DeadlineExceeded, Unreadable
          raise
        rescue NotFound
          next
        rescue DiscoveryError => e
          last_error = e
          next
        end
        check_configuration(configuration, issuer, required, what, loopback_issuer, uri)
        break
      end
      # Once the time is up, a failed last request is not reported: the time running out is (as before every URL).
      deadline.check!
      raise last_error || DiscoveryError.new("no discovery document found for #{URLCheck.show(issuer)}") unless configuration

      jwks, max_age = fetch_jwks(http, deadline, configuration["jwks_uri"])

      Discovery.new(configuration: deep_freeze(configuration), jwks: deep_freeze(jwks), jwks_max_age: max_age).freeze
    end

    # Fetches and checks the JWKS. A JWKS failure stops discovery; once the time is up, the failure is not
    # reported: the time running out is. Returns the key set and the max-age of its Cache-Control header (nil when
    # it has none).
    def fetch_jwks(http, deadline, jwks_uri)
      headers = {}
      jwks = fetch_json(http, deadline, URI.parse(jwks_uri), "jwks", headers)
      check_jwks(jwks)
      [jwks, max_age(headers["cache-control"])]
    rescue DeadlineExceeded
      raise
    rescue DiscoveryError
      deadline.check!
      raise
    end

    # Freezes a parsed JSON value and everything in it, so that a Discovery shared between threads (a cache of
    # them, for one) cannot be changed through any of its parts.
    # The max-age directive of a Cache-Control value, in seconds, or nil.
    def max_age(cache_control)
      return nil unless cache_control.is_a?(String)

      match = cache_control.match(/(?:\A|[,\s])max-age=(\d{1,10})(?:\z|[,\s;])/i)
      match && match[1].to_i
    end

    def deep_freeze(value)
      case value
      when Hash then value.each { |key, member| deep_freeze(key) && deep_freeze(member) }
      when Array then value.each { |item| deep_freeze(item) }
      end
      value.freeze
    end

    # The discovery URLs of an issuer, in the order they are tried: RFC 8414 (section 3.1) inserts the well-known
    # segment between the host and the issuer's path, OpenID Connect Discovery 1.0 (section 4) appends it.
    def discovery_uris(issuer_uri)
      path = issuer_uri.path
      path = path.delete_suffix("/") while path.end_with?("/")
      [AUTHORIZATION_SERVER_WELL_KNOWN_PATH + path, path + WELL_KNOWN_PATH].map do |well_known|
        uri = issuer_uri.dup
        uri.path = well_known
        uri
      end
    end

    # Fetches a JSON object of at most 1 MiB. Failures name `what`, never a URL read from a document. A body that
    # is not valid UTF-8, not valid JSON or not a JSON object is a DiscoveryError (the next URL is tried). A body
    # that starts as an object ("{" after whitespace) and, scanned before it is parsed (valid JSON or not), nests
    # deeper than MAX_DEPTH or holds an unpaired surrogate escape is Unreadable (discovery stops). A comment is
    # not valid JSON. An object with any member name, "\u0000" included, is read like any other.
    # The response headers are merged into `headers` (names in lower case) when it is given.
    def fetch_json(http, deadline, uri, what, headers = nil)
      status, body, received = request(http, deadline, uri, what)
      headers&.merge!(received)
      raise NotFound, "#{what} answered HTTP 404" if status == 404
      raise DiscoveryError, "#{what} answered HTTP #{status}" unless status == 200
      if body.bytesize > HTTPClient::MAX_BODY_BYTES
        raise DiscoveryError.new("#{what} exceeds #{HTTPClient::MAX_BODY_BYTES} bytes", code: "discovery/too_large")
      end

      text = body.dup.force_encoding(Encoding::UTF_8)
      raise DiscoveryError.new("#{what} is not valid UTF-8", code: "discovery/invalid_document") unless text.valid_encoding?

      case prescan(text, object: text.match?(OBJECT_START))
      when :too_deep then raise Unreadable, "#{what} is nested too deep"
      when :unpaired_surrogate then raise Unreadable, "#{what} holds an unpaired surrogate escape"
      when :comment then raise DiscoveryError.new("#{what} is not valid JSON", code: "discovery/invalid_document")
      end

      document = begin
        JSON.parse(text, max_nesting: MAX_DEPTH)
      rescue JSON::ParserError, EncodingError
        raise DiscoveryError.new("#{what} is not valid JSON", code: "discovery/invalid_document")
      end
      raise DiscoveryError.new("#{what} is not a JSON object", code: "discovery/invalid_document") unless document.is_a?(Hash)

      document
    end

    # Every transport, the caller's own included, runs under the deadline and must answer [Integer, String] or
    # [Integer, String, Hash of headers]. The built-in transport already runs each request under this deadline, so it
    # is not wrapped a second time. Returns [status, body, headers], header names in lower case.
    def request(http, deadline, uri, what)
      status, body, headers = transport_get(http, deadline, uri, what)
      raise DiscoveryError, "the transport did not return [Integer, String]" unless status.is_a?(Integer) && body.is_a?(String)

      received = {}
      headers.each { |name, value| received[name.to_s.downcase] = value.to_s } if headers.is_a?(Hash)
      [status, body, received]
    end

    # The built-in transport fails with fixed texts only. An error of the caller's transport (a
    # Rakomi::DiscoveryError, or any other StandardError) may quote the URL, its authority or its host, so its
    # text never reaches the message, even escaped: the message names only its class, as the built-in transport
    # does, and no error keeps it as its cause. A Rakomi::DeadlineExceeded it raises while time is left is such an
    # error too; once the time is up, discovery stops with its own timeout error.
    def transport_get(http, deadline, uri, what)
      built_in = http.instance_of?(HTTPClient)
      return http.get(uri) if built_in && http.bound_by?(deadline)

      deadline.run { http.get(uri) }
    rescue DeadlineExceeded
      raise if built_in
      raise deadline.timeout_error, cause: nil unless deadline.left.positive?

      raise DiscoveryError, "#{what}: request failed: #{DeadlineExceeded}", cause: nil
    rescue DiscoveryError => e
      raise DiscoveryError.new("#{what}: #{URLCheck.escape(e.message)}", code: e.code), cause: nil if built_in

      raise DiscoveryError, "#{what}: request failed: #{error_class_name(e)}", cause: nil
    rescue StandardError => e
      raise if built_in

      raise DiscoveryError, "#{what}: request failed: #{error_class_name(e)}", cause: nil
    end

    # The name of an error's class, cut to 80 characters and escaped like any other text (an anonymous class has
    # no name; a caller's class may name itself anything).
    def error_class_name(error)
      URLCheck.shorten(error.class.name || "an error of an anonymous class")
    end

    # Scans a body before it is parsed, as strict JSON (RFC 8259) is tokenized: strings are skipped whole, and a
    # "/" outside a string, which only a comment can start, is :comment (Ruby's JSON parser reads /* */ and //
    # comments, and no option turns that off in every json version, so they are refused here). For a body that
    # starts as an object (`object`): :too_deep when its arrays and objects nest deeper than MAX_DEPTH (brackets
    # counted outside strings; the count never goes below zero, so extra closing brackets cannot hide depth) and
    # :unpaired_surrogate when a string holds a \u escape of a surrogate that is not half of a pair; both win over
    # :comment, wherever they are. Otherwise nil. The rest of the body need not be valid JSON.
    def prescan(text, object:)
      scanner = StringScanner.new(text)
      depth = 0
      comment = false
      until scanner.eos?
        next if scanner.skip(%r{[^"\[\]{}/]+})

        case scanner.getch
        when "{", "["
          depth += 1
          return :too_deep if object && depth > MAX_DEPTH
        when "}", "]"
          depth -= 1 if depth.positive?
        when "/"
          return :comment unless object

          comment = true
        else
          return :unpaired_surrogate if unpaired_surrogate_in_string?(scanner) && object
        end
      end
      :comment if comment
    end

    # Reads one string up to its closing quote (or the end of the body), whole; true when it holds a \u escape of
    # an unpaired surrogate.
    def unpaired_surrogate_in_string?(scanner)
      unpaired = false
      until scanner.eos?
        scanner.skip(/[^"\\]+/)
        break if scanner.skip(/"/)
        next if scanner.skip(SURROGATE_PAIR)

        unpaired = true if scanner.check(SURROGATE)
        scanner.skip(/\\.?/m)
      end
      unpaired
    end

    # Checks a document that is a JSON object: issuer first, then the required fields, then the types of the
    # fields this client knows. Any failure stops discovery.
    def check_configuration(configuration, issuer, required, what, loopback_issuer, source)
      raise DiscoveryError.new("#{what} lacks issuer", code: "discovery/invalid_document") unless configuration.key?("issuer")

      named = configuration["issuer"]
      raise DiscoveryError.new("#{what} issuer must be a string", code: "discovery/invalid_document") unless named.is_a?(String)
      unless named == issuer
        raise DiscoveryError.new("#{what} names issuer #{URLCheck.show(named)}, expected #{URLCheck.show(issuer)}", code: "discovery/issuer_mismatch")
      end

      missing = required.reject { |field| present?(configuration, field) }
      raise DiscoveryError.new("#{what} lacks #{missing.join(", ")}", code: "discovery/invalid_document") unless missing.empty?

      STRING_ARRAY_FIELDS.each do |field|
        next unless configuration.key?(field)

        value = configuration[field]
        raise DiscoveryError.new("#{what} #{field} must be an array of strings", code: "discovery/invalid_document") unless value.is_a?(Array) && value.all?(String)
      end

      configuration.each do |field, value|
        next unless field == "jwks_uri" || field.end_with?("_endpoint")

        check_url(value, URLCheck.shorten(field), what, loopback_issuer)
        check_origin(value, URLCheck.shorten(field), what, source) unless BROWSER_ENDPOINTS.include?(field)
      end
    end

    # Endpoints the browser is sent to: they receive no credential, code or token from this client.
    BROWSER_ENDPOINTS = %w[authorization_endpoint end_session_endpoint].freeze

    # jwks_uri and every endpoint this client may send a credential, a code or a token to (token, revocation,
    # introspection, userinfo, device authorization, pushed authorization requests, ...) stay on the origin
    # (scheme, host, port) the discovery document was read from. A caller's own configuration is not checked here.
    def check_origin(value, field, what, source)
      url = URI.parse(value)
      return if [url.scheme, url.host&.downcase, url.port] == [source.scheme, source.host&.downcase, source.port]

      raise DiscoveryError.new("#{what} #{field} is not on the origin the document was read from", code: "discovery/invalid_document")
    end

    def present?(configuration, field)
      value = configuration[field]
      configuration.key?(field) && value != "" && value != []
    end

    # A URL from the document: https, or http when both the issuer and the URL are on a loopback host. The value
    # itself never appears in the error message; `field` comes cut and escaped.
    def check_url(value, field, what, loopback_issuer)
      raise DiscoveryError.new("#{what} #{field} must be a string", code: "discovery/invalid_document") unless value.is_a?(String)
      raise DiscoveryError.new("#{what} #{field} must not carry user information", code: "discovery/invalid_document") if URLCheck.userinfo?(value)

      scheme, host = URLCheck.parse(value)
      raise DiscoveryError.new("#{what} #{field} is not a valid URL", code: "discovery/invalid_document") unless scheme
      return if scheme == "https" || (loopback_issuer && URLCheck.loopback?(host))

      raise DiscoveryError.new("#{what} #{field} #{NOT_HTTPS}, and http only when the issuer is on one", code: "discovery/invalid_document")
    end

    def check_jwks(jwks)
      keys = jwks["keys"]
      raise DiscoveryError.new("jwks has no keys array", code: "discovery/invalid_document") unless keys.is_a?(Array)
      raise DiscoveryError.new("jwks has no keys", code: "discovery/invalid_document") if keys.empty?
      raise DiscoveryError.new("jwks holds an entry that is not an object", code: "discovery/invalid_document") unless keys.all?(Hash)

      # A public key set never holds private key material (RFC 7517 section 9.2; RFC 7518 sections 6.2.2, 6.3.2, 6.4):
      # one that does is refused as a whole.
      keys.each do |key|
        member = PRIVATE_KEY_MEMBERS.find { |name| key.key?(name) }
        raise DiscoveryError.new("a key of jwks carries the private member #{member.inspect}", code: "discovery/invalid_document") if member
      end
    end
  end
end
