# frozen_string_literal: true

require_relative "rakomi/version"

# Ruby client for Rakomi.
module Rakomi
  class Error < StandardError; end

  # The issuer passed in is missing or is not a valid issuer identifier. Raised before any network call.
  class ConfigurationError < Error; end

  # The discovery document or the JWKS the issuer serves failed a check, or could not be fetched.
  class DiscoveryError < Error; end

  # Fetches the issuer's RFC 8414 metadata (or, when that cannot be fetched or read, its OpenID Connect discovery
  # document) and the JWKS at its jwks_uri.
  #
  # The issuer is required and has no default: it is the issuer of the environment whose tokens you
  # accept, the exact `iss` value they carry. It must be an https URL (plain http only for localhost, 127.0.0.1
  # or [::1]) without user information, query or fragment, or Rakomi::ConfigurationError is raised before any
  # request is made.
  #
  # The document must name exactly the issuer given here and carry the fields OpenID Connect Discovery 1.0
  # requires. Raises Rakomi::DiscoveryError otherwise.
  #
  #   discovery = Rakomi.discover(ENV.fetch("RAKOMI_ISSUER")) # e.g. "https://api.rakomi.com/t/tn_..."
  #   discovery.jwks_uri # => the issuer's own key set
  #   discovery.keys     # => [{ "kty" => "RSA", "kid" => "...", ... }]
  def self.discover(issuer, open_timeout: HTTPClient::DEFAULT_TIMEOUT, read_timeout: HTTPClient::DEFAULT_TIMEOUT,
                    http: nil)
    issuer_uri = Discoverer.issuer_uri(issuer)
    http ||= HTTPClient.new(open_timeout: open_timeout, read_timeout: read_timeout)
    Discoverer.call(issuer, issuer_uri, http: http)
  end
end

require_relative "rakomi/http_client"
require_relative "rakomi/discovery"
