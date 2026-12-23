# frozen_string_literal: true

require "digest"
require "json"
require "openssl"
require "securerandom"
require "time"
require "uri"

module Rakomi
  # The result of Client#build_authorization_request. Store state, nonce and code_verifier on the server side (the
  # user's session) until the callback; redirect the browser to url.
  AuthorizationRequest = Struct.new(:url, :state, :nonce, :code_verifier, keyword_init: true) do
    def inspect
      "#<struct Rakomi::AuthorizationRequest url=#{url.inspect}>"
    end
    alias_method :to_s, :inspect
  end

  # The result of Client#build_end_session_url: redirect the browser to url; compare state with the one returned to
  # post_logout_redirect_uri.
  EndSessionRequest = Struct.new(:url, :state, keyword_init: true)

  # The tokens of a code exchange or a refresh. id_token_claims holds the claims of the verified ID token, when the
  # answer had one. #inspect shows no token.
  TokenSet = Struct.new(:access_token, :token_type, :expires_in, :refresh_token, :id_token, :scope, :id_token_claims,
                        keyword_init: true) do
    def inspect
      "#<struct Rakomi::TokenSet token_type=#{token_type.inspect} expires_in=#{expires_in.inspect} " \
        "scope=#{scope.inspect} refresh_token=#{refresh_token ? "[present]" : "nil"}>"
    end
    alias_method :to_s, :inspect
  end

  # A verified access token (Client#verify_access_token). claims is the token's payload (a frozen Hash); client_id is
  # the client the token was issued to (`client_id`, RFC 9068 section 2.2, else `azp`, OpenID Connect Core section 2);
  # user_id is `sub` for a user token and nil for a machine-to-machine token (`m2m` true), whose `sub` names the
  # client, not a user.
  VerifiedAccessToken = Struct.new(:claims, :client_id, :user_id, :m2m, keyword_init: true) do
    def initialize(**)
      super
      freeze
    end

    def m2m?
      m2m
    end
    alias_method :is_m2m, :m2m?

    def inspect
      "#<struct Rakomi::VerifiedAccessToken client_id=#{client_id.inspect} user_id=#{user_id.inspect} m2m=#{m2m.inspect}>"
    end
    alias_method :to_s, :inspect
  end

  # A client of one Rakomi issuer: the authorization code flow with PKCE, the callback check, the code exchange,
  # refresh with rotation, revocation, RP-initiated logout and access-token verification for a resource server.
  # Safe to share between threads.
  #
  #   client = Rakomi::Client.new(
  #     issuer: ENV.fetch("RAKOMI_ISSUER"), # e.g. "https://api.rakomi.com/t/tn_..."
  #     client_id: ENV.fetch("RAKOMI_CLIENT_ID"),
  #     client_secret: ENV.fetch("RAKOMI_CLIENT_SECRET")
  #   )
  #
  # Options:
  # - issuer: required, no default. The exact `iss` of the environment: an https URL (plain http only for
  #   localhost, 127.0.0.1 or [::1]) without user information, query or fragment. Never normalised.
  # - client_id: needed by every operation but discover and verify_access_token.
  # - client_secret: for a confidential client; without one the client is public (client_id in the body).
  # - client_auth_method: "client_secret_basic" (default with a secret) or "client_secret_post".
  # - http: a transport with the contract of Rakomi::Transport (it must not follow redirects).
  # - timeout: seconds one request to the token or revocation endpoint may take in all (name lookup, connect, TLS,
  #   headers and body). Default 10, and at most 6 for a refresh-token grant (a larger value does not lengthen it) so that the one retry of a lost refresh answer
  #   (within 8 s of the first send) still fits the 10 s the server keeps a lost rotation. A request that runs out
  #   of time is a lost answer: oauth/network_error (a refresh is retried once like any lost answer). To cancel a call, interrupt the calling thread (Timeout.timeout,
  #   Thread#raise): the request stops and nothing is retried.
  #   The same value (default 10) bounds each discovery read as a whole (the metadata document and its key set:
  #   discovery/timeout from #discover) and each later read of the key set (jwks/fetch_failed from
  #   verify_access_token). A read that fails or runs out of time is never kept: the next call reads again.
  # - clock: a callable returning the current time in seconds (default: the system clock).
  # - clock_tolerance: seconds of skew accepted on exp, nbf and iat; default 30, kept within 0..120.
  # - logger: receives #warn when a token of a dropped token answer could not be revoked (default: Kernel#warn).
  class Client
    DEFAULT_SCOPE = "openid profile email"
    DEFAULT_CLOCK_TOLERANCE = 30
    MAX_CLOCK_TOLERANCE = 120
    DISCOVERY_TTL = 300
    JWKS_MAX_AGE = 3600
    JWKS_REFRESH_INTERVAL = 30
    MAX_ACCESS_TOKEN_AGE = 3660
    RETRY_DEADLINE = 8
    REFRESH_TIMEOUT = 6
    MAX_RETRY_AFTER = 120
    PLATFORM_AUDIENCE = "https://api.rakomi.com"

    AUTH_METHODS = %w[client_secret_basic client_secret_post].freeze
    EXTRA_PARAMETERS = %w[prompt login_hint resource ui_locales max_age acr_values].freeze
    TRANSIENT_STATUSES = [503, 521, 522, 523, 429, 408].freeze
    DEFINITIVE_REFRESH_ERRORS = %w[invalid_grant invalid_client unauthorized_client access_denied].freeze
    ACCESS_TOKEN_TYPES = %w[at+jwt application/at+jwt].freeze

    # RFC 6749 section 5.2, RFC 7009, OpenID Connect Core 3.1.2.6, RFC 8707 and RFC 9449 error codes, kept as
    # oauth/<error>; any other value becomes oauth/server_error with the value in #error.
    OAUTH_ERRORS = %w[
      invalid_request invalid_client invalid_grant unauthorized_client unsupported_grant_type invalid_scope
      access_denied unsupported_response_type server_error temporarily_unavailable unsupported_token_type
      invalid_token insufficient_scope interaction_required login_required account_selection_required
      consent_required invalid_request_uri invalid_request_object request_not_supported request_uri_not_supported
      registration_not_supported invalid_target invalid_dpop_proof use_dpop_nonce
    ].freeze

    # One refresh in progress, shared by the threads that ask to refresh the same token at the same time.
    Flight = Struct.new(:done, :value, :error)
    private_constant :Flight

    attr_reader :issuer, :client_id, :clock_tolerance

    def initialize(issuer:, client_id: nil, client_secret: nil, client_auth_method: nil, http: nil, timeout: nil,
                   clock: nil, clock_tolerance: DEFAULT_CLOCK_TOLERANCE, logger: nil)
      if issuer.nil? || (issuer.is_a?(String) && issuer.valid_encoding? && issuer.strip.empty?)
        raise ConfigurationError.new(Discoverer::MISSING_ISSUER, code: "config/missing_issuer")
      end

      Discoverer.issuer_uri(issuer)
      @issuer = issuer.dup.freeze
      @client_id = optional_string(client_id, "client_id")
      @client_secret = optional_string(client_secret, "client_secret")
      @auth_method = auth_method(client_auth_method)
      Deadline.new(timeout) unless timeout.nil?
      @timeout = timeout
      @http = http
      @transport = http || Transport.new
      @clock = clock || -> { Process.clock_gettime(Process::CLOCK_REALTIME) }
      @clock_tolerance = tolerance(clock_tolerance)
      @logger = logger
      @discovery_mutex = Mutex.new
      @jwks_mutex = Mutex.new
      @refresh_mutex = Mutex.new
      @refresh_landed = ConditionVariable.new
      @flights = {}
      @discovery = nil
      @jwks = nil
    end

    def inspect
      "#<Rakomi::Client issuer=#{@issuer.inspect} client_id=#{@client_id.inspect} auth=#{@auth_method}>"
    end
    alias to_s inspect

    # The issuer's metadata (RFC 8414, then OpenID Connect discovery) and key set, kept for 300 s. Concurrent calls
    # that miss share one discovery. The client's timeout bounds the whole read. A read that fails or runs out of
    # time is not kept. Raises Rakomi::DiscoveryError (discovery/timeout when the time is up).
    def discover
      @discovery_mutex.synchronize do
        cached, expires_at = @discovery
        return cached if cached && expires_at > monotonic

        discovery = run_discovery
        @discovery = [discovery, monotonic + DISCOVERY_TTL]
        @jwks_mutex.synchronize { @jwks = jwks_entry(discovery.jwks, discovery.jwks_max_age) }
        discovery
      end
    end

    # A new authorization request: the URL to redirect the browser to, with PKCE S256, a fresh state and nonce. The
    # caller keeps state, nonce and code_verifier on the server side; this client keeps none of them.
    #
    # extra may name prompt, login_hint, resource, ui_locales, max_age and acr_values only.
    def build_authorization_request(redirect_uri:, scope: DEFAULT_SCOPE, extra: {})
      require_client_id!
      extra = extra_parameters(extra)
      check_redirect_uri!(redirect_uri, "redirect_uri")
      raise ConfigurationError, "scope must be a non-empty string" unless scope.is_a?(String) && !scope.strip.empty?

      code_verifier = random_value
      state = random_value
      nonce = random_value
      params = [
        ["response_type", "code"], ["client_id", @client_id], ["redirect_uri", redirect_uri], ["scope", scope],
        ["state", state], ["nonce", nonce], ["code_challenge", challenge(code_verifier)],
        ["code_challenge_method", "S256"]
      ] + extra
      url = with_query(discover.authorization_endpoint, params)
      AuthorizationRequest.new(url: url, state: state, nonce: nonce, code_verifier: code_verifier)
    end

    # Checks the parameters the authorization server sent to the redirect URI (a Hash, or the query string) and
    # returns the authorization code. The state must equal expected_state (compared in constant time). When the
    # issuer advertises RFC 9207, `iss` must be present and equal the issuer exactly; when it is present it is
    # always compared. An `error` parameter raises Rakomi::OAuthError with its code.
    def validate_callback(query, expected_state:)
      params = callback_params(query)
      state = params["state"]
      unless state.is_a?(String) && expected_state.is_a?(String) && !expected_state.empty? &&
             OpenSSL.secure_compare(state, expected_state)
        raise StateMismatchError, "the state of the callback is not the one stored for this sign-in"
      end

      iss = params["iss"]
      if iss.nil? ? discover.authorization_response_iss_parameter_supported : iss != @issuer
        raise OAuthError.new("the callback does not name the configured issuer in iss", code: "oauth/issuer_mismatch")
      end

      if params.key?("error")
        raise oauth_error("the authorization server answered with an error", error: params["error"],
                                                                             description: params["error_description"])
      end

      code = params["code"]
      unless code.is_a?(String) && !code.empty?
        raise OAuthError.new("the callback carries no authorization code", code: "oauth/invalid_request")
      end

      code
    end

    # Exchanges an authorization code at the token endpoint and verifies the ID token of the answer with the nonce
    # stored for this sign-in. Returns a Rakomi::TokenSet. A nonce that is not a non-empty String is refused before
    # any request (Rakomi::ConfigurationError config/missing_nonce): without it the ID token's nonce goes unchecked.
    def exchange_code(code, code_verifier:, redirect_uri:, nonce:)
      require_client_id!
      unless nonce.is_a?(String) && !nonce.empty?
        raise ConfigurationError.new("exchange_code needs the nonce stored for this sign-in", code: "config/missing_nonce")
      end
      form = { "grant_type" => "authorization_code", "code" => code, "redirect_uri" => redirect_uri,
               "code_verifier" => code_verifier }
      response = token_request(form)
      raise network_error if response.nil?

      token_answer(response, nonce: nonce, refresh: false)
    end

    # Refreshes tokens. Rakomi rotates the refresh token on every use: store the new refresh token BEFORE you use the
    # new access token. Concurrent calls with the same token share one request. After a lost answer (no response, or
    # a 5xx other than 503 and 521 to 523, within 8 s) the request is sent once more at once; if that does not settle
    # it, Rakomi::RefreshOutcomeUnknownError: end the session and never present that refresh token again.
    def refresh_token(refresh_token, scope: nil)
      require_client_id!
      key = [refresh_token, scope]
      flight, leader = join_flight(key)
      return wait_for(flight) unless leader

      begin
        flight.value = refresh_once(refresh_token, scope)
      rescue StandardError => e
        flight.error = e
        raise
      ensure
        land(key, flight)
      end
    end

    # Revokes a token (RFC 7009) with the client's authentication. 200 is success, for an unknown token too.
    def revoke_token(token, token_type_hint: "refresh_token")
      require_client_id!
      endpoint = discover.revocation_endpoint
      unless endpoint
        raise ConfigurationError.new("the issuer publishes no revocation_endpoint", code: "config/unsupported_operation")
      end

      form = { "token" => token }
      form["token_type_hint"] = token_type_hint if token_type_hint
      response = post_form(endpoint, form)
      raise network_error if response.nil?
      return true if response.status.between?(200, 299)

      raise endpoint_error(response, "revocation_endpoint")
    end

    # The RP-initiated logout URL (OpenID Connect RP-Initiated Logout 1.0): end_session_endpoint with client_id,
    # id_token_hint and post_logout_redirect_uri when given, ui_locales when given, and a state (a fresh one unless
    # given). No request is sent.
    def build_end_session_url(id_token_hint: nil, post_logout_redirect_uri: nil, state: nil, ui_locales: nil)
      require_client_id!
      check_redirect_uri!(post_logout_redirect_uri, "post_logout_redirect_uri") if post_logout_redirect_uri
      endpoint = discover.end_session_endpoint
      unless endpoint
        raise ConfigurationError.new("the issuer publishes no end_session_endpoint", code: "config/unsupported_operation")
      end

      state ||= random_value
      params = [["client_id", @client_id]]
      params << ["id_token_hint", id_token_hint] if id_token_hint
      params << ["post_logout_redirect_uri", post_logout_redirect_uri] if post_logout_redirect_uri
      params << ["ui_locales", ui_locales] if ui_locales
      params << ["state", state]
      EndSessionRequest.new(url: with_query(endpoint, params), state: state)
    end

    # Verifies an access token for a resource server and returns a Rakomi::VerifiedAccessToken (claims, client_id,
    # user_id, m2m?). The client is the `client_id` claim, else `azp`; a claim that is there must be a non-empty
    # string and two different ones are refused (token/client_id_conflict) before any pin is read. A machine-to-machine
    # token (`m2m` true) must name its client. With `audience`, `aud` must
    # equal it exactly (the resource your API is registered as). Without it, `aud` must be the Rakomi platform
    # audience and required_tenant_id is mandatory. required_client_id pins the client the token was issued to.
    # Raises Rakomi::TokenError or Rakomi::ConfigurationError.
    def verify_access_token(token, audience: nil, required_tenant_id: nil, required_client_id: nil)
      if audience.nil? && required_tenant_id.nil?
        raise ConfigurationError.new("without an audience, required_tenant_id is mandatory", code: "config/missing_pin")
      end

      decoded = verified_jws(token, access_token: true)
      claims = decoded.payload
      # iss and aud first: a token without one is a wrong issuer or audience (conformance verify/missing-iss, missing-aud).
      check_issuer!(claims)
      aud = claims["aud"]
      unless aud.is_a?(String) && aud == (audience || PLATFORM_AUDIENCE)
        raise token_error("the token is not for this audience", "token/invalid_audience")
      end
      token_client_id = resolve_token_client_id(claims)
      m2m = claims["m2m"] == true
      raise token_error("a machine-to-machine token names no client", "token/missing_claims") if m2m && token_client_id.nil?

      required = %w[sub tenant_id exp iat jti]
      required << "sid" unless claims["m2m"] == true
      # A guest token (anonymous sign-in, is_anonymous the JSON boolean true) has no email until the account is claimed.
      required << "email" unless claims["m2m"] == true || claims["is_anonymous"] == true
      require_claims!(claims, required)
      if required.include?("email") && !(claims["email"].is_a?(String) && !claims["email"].empty?)
        # An email that is there must be a usable one: "" or a non-string is no email.
        raise token_error("the token's email is empty or not a string", "token/missing_claims")
      end

      check_times!(claims)
      check_access_token_age!(claims)
      env = claims["rkm_env"]
      unless env.is_a?(String) && !env.empty?
        raise token_error("the token names no environment", "auth/environment_mismatch")
      end

      check_revocation_epoch!(claims)
      cnf = claims["cnf"]
      if cnf.is_a?(Hash) && cnf.key?("jkt")
        raise token_error("DPoP-bound tokens are not verified by this method", "token/invalid_dpop_proof")
      end
      if required_tenant_id && claims["tenant_id"] != required_tenant_id
        raise token_error("the token is for another tenant", "token/tenant_mismatch")
      end
      if required_client_id && token_client_id != required_client_id
        raise token_error("the token was issued to another client", "token/client_mismatch")
      end

      VerifiedAccessToken.new(claims: claims.freeze, client_id: token_client_id, user_id: m2m ? nil : claims["sub"], m2m: m2m)
    end

    private

    # ── configuration ────────────────────────────────────────────────────────────────────────────────────────────

    def optional_string(value, name)
      return nil if value.nil?
      raise ConfigurationError, "#{name} must be a non-empty string" unless value.is_a?(String) && !value.empty?

      value.dup.freeze
    end

    def auth_method(value)
      if value.nil?
        return @client_secret ? "client_secret_basic" : "none"
      end
      unless AUTH_METHODS.include?(value)
        raise ConfigurationError, "client_auth_method must be client_secret_basic or client_secret_post"
      end
      raise ConfigurationError, "#{value} needs a client_secret" unless @client_secret

      value
    end

    def tolerance(value)
      return DEFAULT_CLOCK_TOLERANCE unless value.is_a?(Numeric) && value.finite?

      value.clamp(0, MAX_CLOCK_TOLERANCE)
    end

    def require_client_id!
      return if @client_id

      raise ConfigurationError.new("this operation needs a client_id", code: "config/missing_client_id")
    end

    def extra_parameters(extra)
      raise ConfigurationError, "extra must be a Hash" unless extra.is_a?(Hash)

      extra.map do |name, value|
        name = name.to_s
        raise ConfigurationError, "extra may not set #{name}" unless EXTRA_PARAMETERS.include?(name)
        raise ConfigurationError, "extra #{name} must be a string" unless value.is_a?(String) || value.is_a?(Integer)

        [name, value.to_s]
      end
    end

    def check_redirect_uri!(uri, name)
      reason = RedirectURI.shape_error(uri)
      raise OAuthError.new("#{name} #{reason}", code: "oauth/invalid_request") if reason
    end

    # ── discovery and keys ───────────────────────────────────────────────────────────────────────────────────────

    # One discovery read (the metadata document and its key set) under one deadline: the client's timeout, else
    # HTTPClient::DEFAULT_TIMEOUT. A read that fails or runs out of time raises and is never kept.
    def run_discovery
      return Rakomi.discover(@issuer, timeout: client_timeout) unless @http

      Rakomi.discover(@issuer, timeout: client_timeout, http: DiscoveryAdapter.new(@http))
    end

    # The client's timeout, else HTTPClient::DEFAULT_TIMEOUT.
    def client_timeout
      @timeout || HTTPClient::DEFAULT_TIMEOUT
    end

    # The discovery transport contract (#get) over a Rakomi::Transport-shaped one.
    class DiscoveryAdapter
      def initialize(transport)
        @transport = transport
      end

      def get(uri)
        response = @transport.call("GET", uri.to_s, { "accept" => "application/json" }, nil)
        [response.status, response.body, response.headers]
      end
    end
    private_constant :DiscoveryAdapter

    def jwks_entry(jwks, max_age)
      age = max_age.nil? ? JWKS_MAX_AGE : max_age.clamp(0, JWKS_MAX_AGE)
      { keys: jwks["keys"], epoch: Discovery.new(configuration: {}, jwks: jwks).revocation_epoch, parsed: {},
        fetched_at: monotonic, expires_at: monotonic + age }
    end

    # The usable key with this kid and its alg: from the key set kept with the discovery, fetched again when it is
    # older than its max-age, or once per 30 s when the kid is unknown.
    def key_for(kid)
      discovery = discover
      @jwks_mutex.synchronize do
        @jwks = fetch_jwks(discovery) if @jwks.nil? || @jwks[:expires_at] <= monotonic
        found = find_key(kid)
        if found.nil? && monotonic - @jwks[:fetched_at] >= JWKS_REFRESH_INTERVAL
          @jwks = fetch_jwks(discovery)
          found = find_key(kid)
        end
        raise token_error("no key of the issuer has kid #{kid.inspect[0, 80]}", "jwks/no_matching_key") unless found

        found
      end
    end

    def find_key(kid)
      @jwks[:parsed].fetch(kid) do
        jwk = @jwks[:keys].find { |candidate| candidate.is_a?(Hash) && candidate["kid"] == kid }
        key = jwk && JWT.signing_key(jwk)
        @jwks[:parsed][kid] = key && [key, jwk["alg"]]
      end
    end

    def fetch_jwks(discovery)
      deadline = Deadline.new(client_timeout)
      http = @http ? DiscoveryAdapter.new(@http) : HTTPClient.new(deadline: deadline)
      jwks, max_age = Discoverer.fetch_jwks(http, deadline, discovery.jwks_uri)
      jwks_entry(jwks, max_age)
    rescue DiscoveryError => e
      raise token_error("the issuer's key set could not be fetched (#{e.code})", "jwks/fetch_failed")
    end

    def revocation_epoch
      discover
      @jwks_mutex.synchronize { @jwks && @jwks[:epoch] }
    end

    # ── verification ─────────────────────────────────────────────────────────────────────────────────────────────

    def verified_jws(token, access_token:)
      decoded = JWT.decode(token)
      alg = decoded.header["alg"]
      raise token_error("alg must be RS256, PS256 or ES256", "token/invalid_algorithm") unless JWT::ALGORITHMS.include?(alg)

      kid = decoded.header["kid"]
      raise JWT.malformed("the token names no kid") unless kid.is_a?(String) && !kid.empty?
      if access_token && !ACCESS_TOKEN_TYPES.include?(decoded.header["typ"].to_s.downcase)
        raise token_error("typ must be at+jwt", "token/invalid_type")
      end

      key, key_alg = key_for(kid)
      raise token_error("alg differs from the algorithm of the key", "token/invalid_algorithm") unless key_alg == alg
      unless JWT.verify?(key_alg, key, decoded.signing_input, decoded.signature)
        raise token_error("the signature does not verify", "token/invalid_signature")
      end

      decoded
    end

    def verify_id_token(id_token, nonce:)
      claims = verified_jws(id_token, access_token: false).payload
      check_issuer!(claims)
      aud = claims["aud"]
      audience_ok = if aud.is_a?(Array)
                      aud.include?(@client_id) && claims["azp"] == @client_id
                    else
                      aud == @client_id
                    end
      raise token_error("the ID token is not for this client", "token/invalid_audience") unless audience_ok
      require_claims!(claims, %w[sub exp iat])

      check_times!(claims)
      if nonce
        stored = claims["nonce"]
        unless stored.is_a?(String) && nonce.is_a?(String) && OpenSSL.secure_compare(stored, nonce)
          raise token_error("the ID token's nonce is not the one stored for this sign-in", "token/invalid_nonce")
        end
      end
      claims
    end

    # The client the token was issued to: `client_id`, else `azp`. A claim that is there (even null) is a non-empty
    # string; two different ones conflict. nil when the token names no client.
    def resolve_token_client_id(claims)
      values = %w[client_id azp].select { |name| claims.key?(name) }.map { |name| claims[name] }
      unless values.all? { |value| value.is_a?(String) && !value.empty? }
        raise token_error("client_id and azp, when present, must be non-empty strings", "token/missing_claims")
      end
      raise token_error("client_id and azp name different clients", "token/client_id_conflict") if values.uniq.size > 1

      values.first
    end

    def require_claims!(claims, names)
      missing = names.reject { |name| claims.key?(name) && !claims[name].nil? }
      raise token_error("the token lacks #{missing.join(", ")}", "token/missing_claims") unless missing.empty?
    end

    def check_issuer!(claims)
      raise token_error("the token's iss is not the configured issuer", "token/invalid_issuer") unless claims["iss"] == @issuer
    end

    def check_times!(claims)
      now = @clock.call
      %w[exp iat].each do |name|
        raise JWT.malformed("#{name} must be a number") unless claims[name].is_a?(Numeric)
      end
      raise token_error("the token has expired", "token/expired") if now > claims["exp"] + @clock_tolerance

      nbf = claims["nbf"]
      raise JWT.malformed("nbf must be a number") unless nbf.nil? || nbf.is_a?(Numeric)
      if (nbf && nbf > now + @clock_tolerance) || claims["iat"] > now + @clock_tolerance
        raise token_error("the token is not valid yet", "token/not_yet_valid")
      end
    end

    def check_access_token_age!(claims)
      return unless @clock.call - claims["iat"] > MAX_ACCESS_TOKEN_AGE + @clock_tolerance

      raise token_error("the token was issued too long ago", "token/expired")
    end

    def check_revocation_epoch!(claims)
      epoch = revocation_epoch
      return unless epoch && epoch <= @clock.call && claims["iat"] < epoch

      raise token_error("the token was issued before the issuer's revocation epoch", "token/revoked")
    end

    def token_error(message, code)
      TokenError.new(message, code: code)
    end

    # ── token endpoint ───────────────────────────────────────────────────────────────────────────────────────────

    def token_request(form)
      refresh = form["grant_type"] == "refresh_token"
      post_form(discover.token_endpoint, form, limit(refresh))
    end

    # A refresh never runs longer than REFRESH_TIMEOUT, whatever the caller's timeout: the retry of a lost answer
    # must still fit the server's rotation window.
    def limit(refresh)
      base = client_timeout
      refresh ? [base, REFRESH_TIMEOUT].min : base
    end

    # POSTs a form with the client's authentication (RFC 6749, section 2.3). Returns the Rakomi::Response, or nil when
    # no answer arrived.
    def post_form(url, form, timeout = client_timeout)
      headers = { "content-type" => "application/x-www-form-urlencoded", "accept" => "application/json" }
      form = form.dup
      case @auth_method
      when "client_secret_basic"
        credentials = "#{URI.encode_www_form_component(@client_id)}:#{URI.encode_www_form_component(@client_secret)}"
        headers["authorization"] = "Basic #{[credentials].pack("m0")}"
      when "client_secret_post"
        form["client_id"] = @client_id
        form["client_secret"] = @client_secret
      else
        form["client_id"] = @client_id
      end
      send_post(url, headers, URI.encode_www_form(form), timeout)
    end

    # One request under the client's total timeout, in a worker thread (Deadline#run). A failure of the transport
    # and the time running out are a lost answer (nil); an interrupt of the calling thread is not caught here.
    def send_post(url, headers, body, timeout)
      Deadline.new(timeout).run do
        response = @transport.call("POST", url, headers, body)
        response.respond_to?(:status) && response.status.is_a?(Integer) ? response : nil
      rescue StandardError
        nil
      end
    rescue DeadlineExceeded
      nil
    end

    def refresh_once(refresh_token, scope)
      form = { "grant_type" => "refresh_token", "refresh_token" => refresh_token }
      form["scope"] = scope if scope
      started = @clock.call
      first = token_request(form)
      return token_answer(first, nonce: nil, refresh: true) unless lost?(first)
      raise outcome_unknown if @clock.call - started > RETRY_DEADLINE

      second = token_request(form)
      raise outcome_unknown unless settled?(second)

      token_answer(second, nonce: nil, refresh: true)
    end

    # No answer, or a 5xx after which the server may have rotated the token.
    def lost?(response)
      return true if response.nil?

      status = response.status
      status.between?(500, 599) && status != 503 && !status.between?(521, 523)
    end

    # A success or a rejection that ends the session.
    def settled?(response)
      return false if response.nil?
      return true if response.status.between?(200, 299)
      return false if response.status >= 500 || TRANSIENT_STATUSES.include?(response.status)

      error = json_body(response)["error"]
      DEFINITIVE_REFRESH_ERRORS.include?(error) || (response.status == 401 && error.nil?)
    end

    def token_answer(response, nonce:, refresh:)
      raise endpoint_error(response, "token_endpoint") unless response.status.between?(200, 299)

      body = json_body(response)
      successor = body["refresh_token"]
      successor = nil unless successor.is_a?(String) && !successor.empty?
      begin
        reason = unusable_reason(body, refresh)
        raise OAuthError.new("the token answer #{reason}", code: "oauth/invalid_token_response") if reason

        claims = body["id_token"] && verify_id_token(body["id_token"], nonce: refresh ? nil : nonce)
      rescue Error
        revoke_dropped(successor, "refresh_token") if successor
        access_token = body["access_token"]
        revoke_dropped(access_token, "access_token") if !refresh && access_token.is_a?(String) && !access_token.empty?
        raise
      end
      TokenSet.new(access_token: body["access_token"], token_type: body["token_type"], expires_in: body["expires_in"],
                   refresh_token: successor, id_token: body["id_token"], scope: body["scope"],
                   id_token_claims: claims)
    end

    def unusable_reason(body, refresh)
      access_token = body["access_token"]
      return "has no access_token" unless access_token.is_a?(String) && !access_token.empty?
      return "has no usable token_type" unless body["token_type"].is_a?(String) &&
                                                %w[bearer dpop].include?(body["token_type"].downcase)
      return "has an expires_in that is not an integer" unless body["expires_in"].nil? || body["expires_in"].is_a?(Integer)
      return "has an id_token that is not a string" unless body["id_token"].nil? || body["id_token"].is_a?(String)

      "has no new refresh_token" if refresh && !(body["refresh_token"].is_a?(String) && !body["refresh_token"].empty?)
    end

    # The tokens of an answer this client drops are revoked (RFC 7009), so the session it started does not outlive
    # the error: its refresh token first, then, on a code exchange, its access token, whether or not the first
    # revocation succeeded. A failed revocation, whatever it raises, is logged without the token (only the error
    # code, or the class of an unexpected error) and does not change the error; nor does a logger that raises.
    def revoke_dropped(token, token_type_hint)
      revoke_token(token, token_type_hint: token_type_hint)
    rescue StandardError => e
      reason = e.is_a?(Error) ? e.code : e.class.name
      message = "rakomi: the #{token_type_hint.tr("_", " ")} of a dropped token answer was not revoked (#{reason})"
      begin
        @logger ? @logger.warn(message) : warn(message)
      rescue StandardError
        nil
      end
    end

    def endpoint_error(response, endpoint)
      body = json_body(response)
      status = response.status
      details = { status: status, request_id: request_id(response, body) }
      if TRANSIENT_STATUSES.include?(status)
        return OAuthError.new("the #{endpoint} is temporarily unavailable (HTTP #{status})",
                              code: "oauth/temporarily_unavailable", error: body["error"].is_a?(String) ? body["error"] : nil,
                              retry_after_seconds: retry_after(response), **details)
      end

      error = body["error"]
      error = "invalid_client" if error.nil? && status == 401
      oauth_error("the #{endpoint} answered HTTP #{status}", error: error, description: body["error_description"],
                                                             **details)
    end

    def oauth_error(message, error:, description:, **details)
      error = error.is_a?(String) && !error.empty? ? error : nil
      code = error && OAUTH_ERRORS.include?(error) ? "oauth/#{error}" : "oauth/server_error"
      message = "#{message} (#{error})" if error && OAUTH_ERRORS.include?(error)
      OAuthError.new(message, code: code, error: error, error_description: description.is_a?(String) ? description : nil,
                              **details)
    end

    def json_body(response)
      body = JSON.parse(response.body.to_s)
      body.is_a?(Hash) ? body : {}
    rescue JSON::ParserError
      {}
    end

    def request_id(response, body)
      header = response.headers && response.headers["x-request-id"]
      return header if header.is_a?(String) && !header.empty?

      body["request_id"] if body["request_id"].is_a?(String)
    end

    def retry_after(response)
      value = response.headers && response.headers["retry-after"]
      return nil unless value.is_a?(String)

      seconds = if value.match?(/\A\d{1,10}\z/)
                  value.to_i
                else
                  (Time.httpdate(value).to_f - @clock.call).ceil
                end
      seconds.clamp(0, MAX_RETRY_AFTER)
    rescue ArgumentError
      nil
    end

    def network_error
      OAuthError.new("no answer arrived from the authorization server", code: "oauth/network_error")
    end

    def outcome_unknown
      RefreshOutcomeUnknownError.new(
        "the outcome of the refresh is unknown: end the session and never present this refresh token again"
      )
    end

    # ── single flight ────────────────────────────────────────────────────────────────────────────────────────────

    def join_flight(key)
      @refresh_mutex.synchronize do
        flight = @flights[key]
        return [flight, false] if flight

        @flights[key] = Flight.new(false)
        [@flights[key], true]
      end
    end

    def wait_for(flight)
      @refresh_mutex.synchronize { @refresh_landed.wait(@refresh_mutex) until flight.done }
      raise flight.error.dup if flight.error

      flight.value
    end

    def land(key, flight)
      @refresh_mutex.synchronize do
        flight.done = true
        @flights.delete(key)
        @refresh_landed.broadcast
      end
    end

    # ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────

    def callback_params(query)
      pairs = query.is_a?(String) ? URI.decode_www_form(query.delete_prefix("?")) : query
      raise ConfigurationError, "query must be a Hash or a query string" unless pairs.respond_to?(:each)

      pairs.each_with_object({}) { |(name, value), params| params[name.to_s] = value unless params.key?(name.to_s) }
    end

    def random_value
      SecureRandom.urlsafe_base64(32, false)
    end

    def challenge(code_verifier)
      JWT.b64_encode(Digest::SHA256.digest(code_verifier))
    end

    # The URL with its own query kept and `params` appended.
    def with_query(url, params)
      uri = URI.parse(url)
      uri.query = URI.encode_www_form(URI.decode_www_form(uri.query.to_s) + params)
      uri.to_s
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
