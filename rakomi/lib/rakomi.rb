# frozen_string_literal: true

require_relative "rakomi/version"

# Ruby client for Rakomi.
module Rakomi
  class Error < StandardError; end

  # The issuer passed in is missing or is not a valid issuer identifier. Raised before any network call.
  class ConfigurationError < Error; end

  # The discovery document or the JWKS the issuer serves failed a check, could not be fetched, or discovery ran
  # out of time.
  class DiscoveryError < Error; end

  # Discovery used up its time. Raised as Rakomi::DiscoveryError; never moves on to the next discovery URL.
  class DeadlineExceeded < DiscoveryError; end
  private_constant :DeadlineExceeded

  # Fetches the issuer's RFC 8414 metadata (or, when that cannot be fetched or is not a JSON object, its OpenID
  # Connect discovery document) and the JWKS at its jwks_uri.
  #
  # The issuer is required and has no default: it is the issuer of the environment whose tokens you
  # accept, the exact `iss` value they carry. It must be an https URL (plain http only for localhost, 127.0.0.1
  # or [::1]) without user information, query or fragment, or Rakomi::ConfigurationError is raised before any
  # request is made.
  #
  # A document that is a JSON object must name exactly the issuer given here, carry the required fields with the
  # right types and publish only https URLs, or discovery stops with Rakomi::DiscoveryError without trying the
  # next URL. `timeout` (seconds, default 10) bounds the whole call, every request included.
  #
  # `http` replaces the built-in transport (Rakomi::HTTPClient). It must respond to `get(uri)` with a URI and
  # return `[status, body]`, an Integer HTTP status and a String body, and it must:
  # - not follow redirects: a 3xx is returned as it is (discovery treats any status other than 200 as a failure);
  # - verify TLS certificates;
  # - raise Rakomi::DiscoveryError when the request fails, so discovery can try the next URL (any other
  #   StandardError counts as a failed request too); the error's text is never shown, only its class, and it
  #   is not kept as the cause, since it may quote the URL;
  # - stop reading a body larger than 1 MiB (discovery refuses such a body anyway, but only after it is read).
  # Each `get` runs in its own thread under the deadline of the call: when the time is up, discovery kills that
  # thread and raises Rakomi::DiscoveryError, so `get` must hold nothing a killed thread would leave behind.
  #
  # @param issuer [String] the issuer of the environment whose tokens you accept
  # @param timeout [Numeric] seconds the whole call may take
  # @param http [#get, nil] a transport with the contract above; nil for the built-in one
  # @return [Rakomi::Discovery]
  # @raise [Rakomi::ConfigurationError] a missing or invalid issuer or timeout, before any request
  # @raise [Rakomi::DiscoveryError] discovery failed or ran out of time
  #
  # The result is frozen through and through (the Discovery, its configuration, its JWKS and every value in
  # them), so it can be shared between threads.
  #
  #   discovery = Rakomi.discover(ENV.fetch("RAKOMI_ISSUER")) # e.g. "https://api.rakomi.com/t/tn_..."
  #   discovery.jwks_uri # => the issuer's own key set
  #   discovery.keys     # => [{ "kty" => "RSA", "kid" => "...", ... }]
  def self.discover(issuer, timeout: HTTPClient::DEFAULT_TIMEOUT, http: nil)
    issuer_uri = Discoverer.issuer_uri(issuer)
    deadline = Deadline.new(timeout)
    http ||= HTTPClient.new(deadline: deadline)
    Discoverer.call(issuer, issuer_uri, http: http, deadline: deadline)
  end
end

require_relative "rakomi/http_client"
require_relative "rakomi/discovery"
