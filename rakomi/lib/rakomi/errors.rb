# frozen_string_literal: true

module Rakomi
  # Every failure of this gem. #code is stable and is what callers compare: "namespace/name", for example
  # "config/missing_issuer", "oauth/invalid_grant" or "token/expired". The message never holds a client secret, an
  # authorization code, a PKCE verifier or a token.
  #
  # When the authorization server answered, the error also carries #status (the HTTP status), #error and
  # #error_description (RFC 6749, section 5.2), #request_id (the X-Request-Id header, or request_id in the body) and
  # #retry_after_seconds (the Retry-After header, at most 120).
  class Error < StandardError
    DEFAULT_CODE = "rakomi/error"

    attr_reader :code, :status, :error, :error_description, :request_id, :retry_after_seconds

    def initialize(message = nil, code: nil, status: nil, error: nil, error_description: nil, request_id: nil,
                   retry_after_seconds: nil)
      super(message)
      @code = code || self.class::DEFAULT_CODE
      @status = status
      @error = error
      @error_description = error_description
      @request_id = request_id
      @retry_after_seconds = retry_after_seconds
    end
  end

  # A missing or invalid option ("config/…"): raised before any network call.
  class ConfigurationError < Error
    DEFAULT_CODE = "config/invalid_option"
  end

  # Discovery failed ("discovery/…"): the metadata or the key set could not be fetched, or failed a check.
  class DiscoveryError < Error
    DEFAULT_CODE = "discovery/failed"
  end

  # The state returned to the redirect URI is not the one stored for this sign-in ("state/mismatch").
  class StateMismatchError < Error
    DEFAULT_CODE = "state/mismatch"
  end

  # The authorization server refused a request or sent an answer that cannot be used ("oauth/…").
  class OAuthError < Error
    DEFAULT_CODE = "oauth/server_error"
  end

  # The outcome of a refresh is unknown ("auth/refresh_outcome_unknown"): the server may have rotated the refresh token
  # and its answer was lost. End the session and sign the user in again; never present that refresh token again.
  class RefreshOutcomeUnknownError < Error
    DEFAULT_CODE = "auth/refresh_outcome_unknown"
  end

  # A token failed verification ("token/…", "jwks/…" or "auth/environment_mismatch").
  class TokenError < Error
    DEFAULT_CODE = "token/malformed"
  end
end
