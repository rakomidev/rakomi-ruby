# frozen_string_literal: true

require "json"
require "uri"

module Rakomi
  # The OpenID Provider metadata of an issuer and the JSON Web Key Set it publishes.
  Discovery = Struct.new(:configuration, :jwks, keyword_init: true) do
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

    def jwks_uri
      configuration.fetch("jwks_uri")
    end

    def keys
      jwks.fetch("keys")
    end
  end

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

    # The document does not exist (HTTP 404): the next discovery URL is tried.
    class NotFound < DiscoveryError; end
    private_constant :NotFound

    URL_FIELDS = %w[
      authorization_endpoint
      token_endpoint
      userinfo_endpoint
      jwks_uri
      registration_endpoint
      end_session_endpoint
      revocation_endpoint
      introspection_endpoint
    ].freeze

    MISSING_ISSUER = "issuer is required and has no default: pass the issuer of the environment whose tokens " \
                     "you accept, the exact iss value they carry (e.g. https://api.rakomi.com/t/tn_...)"

    module_function

    # Checks the issuer passed in by the caller and returns it parsed. Raises Rakomi::ConfigurationError.
    def issuer_uri(issuer)
      raise ConfigurationError, MISSING_ISSUER if issuer.nil? || (issuer.is_a?(String) && issuer.strip.empty?)
      raise ConfigurationError, "issuer must be a string" unless issuer.is_a?(String)

      uri = begin
        URI.parse(issuer)
      rescue URI::InvalidURIError
        raise ConfigurationError, "issuer is not a valid URL: #{issuer.inspect}"
      end
      unless HTTPClient.permitted?(uri)
        raise ConfigurationError,
              "issuer must be an https URL (http only for localhost, 127.0.0.1 or [::1]): #{issuer.inspect}"
      end
      raise ConfigurationError, "issuer must not carry user information" if uri.userinfo
      raise ConfigurationError, "issuer must not carry a query or fragment" if uri.query || uri.fragment

      uri
    end

    # Reads the metadata from the first discovery URL that can be fetched and read; a document that is read
    # must pass the checks, or discovery stops without trying the next URL.
    def call(issuer, issuer_uri, http:)
      configuration = nil
      last_error = nil
      discovery_uris(issuer_uri).zip(%w[oauth-authorization-server openid-configuration],
                                     [REQUIRED_AUTHORIZATION_SERVER_FIELDS, REQUIRED_FIELDS]) do |uri, what, required|
        begin
          configuration = fetch_json(http, uri, what)
        rescue NotFound
          next
        rescue DiscoveryError => e
          last_error = e
          next
        end
        check_configuration(configuration, issuer, required, what)
        break
      end
      raise last_error || DiscoveryError.new("no discovery document found for #{issuer}") unless configuration

      jwks = fetch_json(http, parse_https(configuration["jwks_uri"], "jwks_uri"), "jwks")
      check_jwks(jwks)

      Discovery.new(configuration: configuration.freeze, jwks: jwks.freeze)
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

    def parse_https(value, name)
      raise DiscoveryError, "#{name} must be a string" unless value.is_a?(String)

      uri = URI.parse(value)
      unless HTTPClient.permitted?(uri)
        raise DiscoveryError, "#{name} must be an https URL (http only for localhost, 127.0.0.1 or [::1]): " \
                              "#{value.inspect}"
      end
      raise DiscoveryError, "#{name} must not carry user information" if uri.userinfo

      uri
    rescue URI::InvalidURIError
      raise DiscoveryError, "#{name} is not a valid URL: #{value.inspect}"
    end

    def fetch_json(http, uri, what)
      status, body = http.get(uri)
      raise NotFound, "#{what} at #{uri} answered HTTP 404" if status == 404
      raise DiscoveryError, "#{what} at #{uri} answered HTTP #{status}" unless status == 200

      document = JSON.parse(body)
      raise DiscoveryError, "#{what} at #{uri} is not a JSON object" unless document.is_a?(Hash)

      document
    rescue JSON::ParserError
      raise DiscoveryError, "#{what} at #{uri} is not valid JSON"
    end

    def check_configuration(configuration, issuer, required = REQUIRED_FIELDS, what = "openid-configuration")
      missing = required.reject { |field| configuration.key?(field) }
      raise DiscoveryError, "#{what} lacks #{missing.join(", ")}" unless missing.empty?

      unless configuration["issuer"] == issuer
        raise DiscoveryError,
              "#{what} names issuer #{configuration["issuer"].inspect}, expected #{issuer.inspect}"
      end

      URL_FIELDS.each do |field|
        parse_https(configuration[field], field) if configuration.key?(field)
      end
    end

    def check_jwks(jwks)
      keys = jwks["keys"]
      raise DiscoveryError, "jwks has no keys array" unless keys.is_a?(Array)
      raise DiscoveryError, "jwks has no keys" if keys.empty?
      raise DiscoveryError, "jwks holds an entry that is not an object" unless keys.all?(Hash)
    end
  end
end
