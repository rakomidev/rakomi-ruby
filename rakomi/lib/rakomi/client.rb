# frozen_string_literal: true

require "digest"
require "json"
require "openssl"
require "securerandom"
require "time"
require "uri"

module Rakomi
  # The result of Client#build_authorization_request. Store state, nonce and code_verifier in the user's
  # session until the callback; redirect the browser to url.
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

    # True for a guest (anonymous sign-in), who has no email until the account is claimed.
    def anonymous?
      claims["is_anonymous"] == true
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
  #   of time once it has begun to leave is a lost answer: oauth/network_error (a refresh is retried once like any lost
  #   answer). To cancel a call, interrupt the calling thread (Timeout.timeout, Thread#raise): it is released at once
  #   and nothing is retried. A code exchange or refresh that has begun to leave is answered in the background, within
  #   the same time, and the tokens it brings are revoked, unless another thread waits for the same refresh. After an
  #   interrupted refresh the outcome is unknown: do not present that refresh token again; the user may have to sign in
  #   again. The process does not wait for such a request when it ends, and a forked process does not have it; the
  #   tokens then stay valid until they expire.
  #   The same value (default 10) bounds each discovery read as a whole (the metadata document and its key set:
  #   discovery/timeout from #discover) and each later read of the key set (jwks/fetch_failed from
  #   verify_access_token). A read that fails or runs out of time answers the calls of the next 5 s, then the issuer
  #   is asked again.
  # - clock: a callable returning the current time in seconds (default: the system clock).
  # - clock_tolerance: seconds of skew accepted on exp, nbf and iat; default 30, kept within 0..120.
  # - logger: receives #warn when a token of a dropped token answer could not be revoked, and when the key set could not
  #   be read again and the keys kept are used (default: Kernel#warn).
  class Client
    DEFAULT_SCOPE = "openid profile email"
    DEFAULT_CLOCK_TOLERANCE = 30
    MAX_CLOCK_TOLERANCE = 120
    DISCOVERY_TTL = 300
    JWKS_MAX_AGE = 3600
    # Age at which a key set that is still usable is read again, and the shortest time between two such reads.
    JWKS_REFRESH_AGE = 300
    JWKS_REFRESH_INTERVAL = 30
    # Seconds a failed read answers every call that needs its document, before the issuer is asked again.
    FAILURE_PAUSE = 5
    MAX_ACCESS_TOKEN_AGE = 3660
    RETRY_DEADLINE = 8
    REFRESH_TIMEOUT = 6
    MAX_RETRY_AFTER = 120
    PLATFORM_AUDIENCE = "https://api.rakomi.com"
    # Requests of interrupted threads that may be answered in the background at the same time, in the whole process.
    # One more is stopped, and tokens it was issued stay valid until they expire.
    MAX_ABANDONED_REQUESTS = 10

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

    # One refresh in progress, shared by the threads that ask to refresh the same token at the same time: the process
    # that sends it, how many threads want its tokens (the one that sends it included), whether that one was
    # interrupted and the background lands it, and whether the request certainly never left.
    Flight = Struct.new(:pid, :wanted, :done, :value, :error, :handed_over, :unsent, keyword_init: true)
    private_constant :Flight

    # The threads that finish the requests of interrupted threads. Each catches whatever is raised in it, and none
    # keeps the process from ending.
    module Abandoned
      NAME = "rakomi-abandoned"
      @mutex = Mutex.new
      @threads = []

      # Runs the block in a thread of its own. False, and nothing run, when MAX_ABANDONED_REQUESTS run already or no
      # thread can be started. After a fork the threads of the parent count as ended.
      def self.run(&work)
        @mutex.synchronize do
          @threads.select!(&:alive?)
          return false if @threads.size >= MAX_ABANDONED_REQUESTS

          thread = Thread.new { quietly(&work) }
          thread.name = NAME # set here, so that the thread has its name as soon as it is listed
          @threads << thread
        end
        true
      rescue ThreadError
        false
      end

      def self.quietly(&work)
        Thread.current.report_on_exception = false
        @mutex.synchronize {} # until #run has named this thread: it must not have ended by then
        # The thread inherits the deferral of the interrupted one; without this it would hold up the end of the process.
        Thread.handle_interrupt(Object => :immediate, &work)
      rescue Exception # rubocop:disable Lint/RescueException -- with Thread.abort_on_exception it would end the app's main thread
        nil
      end
      private_class_method :quietly
    end
    private_constant :Abandoned

    # A document of the issuer and the last failure to read it, each with its time. Both are replaced whole, under the
    # mutex of the reader, and read without it.
    class Kept
      attr_reader :value

      def keep(document, at)
        @value = [document, at].freeze
        @failure = nil
        document
      end

      def failed(error, at)
        @failure = [error, at].freeze
        error
      end

      # Raises the failure of a read that ended less than FAILURE_PAUSE ago.
      def raise_recent_failure(now)
        error, at = @failure
        raise error.dup, cause: nil if error && now < at + FAILURE_PAUSE
      end

      # Raises the failure of the last read, however long ago; returns when it did not fail.
      def raise_last_failure
        error, = @failure
        raise error.dup, cause: nil if error
      end

      # When the document was last asked for, whether or not it could be read; nil for never.
      def last_read
        [@value, @failure].compact.map(&:last).max
      end
    end
    private_constant :Kept

    # A key set of the issuer, the seconds it may be used for and the URL it is from.
    class KeySet
      attr_reader :epoch, :max_age, :uri

      def initialize(jwks, max_age, uri)
        @keys = jwks["keys"]
        @epoch = Discovery.new(configuration: {}, jwks: jwks).revocation_epoch
        @max_age = max_age.nil? ? JWKS_MAX_AGE : max_age.clamp(0, JWKS_MAX_AGE)
        @uri = uri
        @parsed = {}
      end

      # [OpenSSL key, alg] of the usable key with this kid, or nil. A kid the set does not have is not remembered: it
      # is the token's, so remembering it would let tokens fill the memory.
      def find(kid)
        return @parsed[kid] if @parsed.key?(kid)

        jwk = @keys.find { |candidate| candidate.is_a?(Hash) && candidate["kid"] == kid }
        return nil unless jwk

        key = JWT.signing_key(jwk)
        @parsed[kid] = key && [key, jwk["alg"]].freeze
      end
    end
    private_constant :KeySet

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
      @jwks_mutex = Mutex.new # taken before @discovery_mutex, never after it
      @refresh_mutex = Mutex.new
      @refresh_landed = ConditionVariable.new
      @flights = {}
      @discovery = Kept.new
      @jwks = Kept.new
    end

    def inspect
      "#<Rakomi::Client issuer=#{@issuer.inspect} client_id=#{@client_id.inspect} auth=#{@auth_method}>"
    end
    alias to_s inspect

    # The issuer's metadata (RFC 8414, then OpenID Connect discovery) and key set, kept for 300 s. Concurrent calls
    # that miss share one discovery, and its failure when it fails; the issuer is asked again 5 s later at the
    # earliest. The client's timeout bounds the whole read. Raises Rakomi::DiscoveryError (discovery/timeout when the
    # time is up).
    def discover
      discovered.first
    end

    # A new authorization request: the URL to redirect the browser to, with PKCE S256, a fresh state and nonce. The
    # caller keeps state, nonce and code_verifier in the user's session; this client keeps none of them.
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
    # always compared. An `error` parameter raises Rakomi::OAuthError with its code. A `code`, `state` or `iss`
    # repeated in a query string is refused (RFC 6749, section 3.1).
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
      tokens = nil
      returned = false
      deferring_interrupts do
        response = token_request(form) { |late| late && finish_later { end_tokens(late.call, refresh: false) } }
        tokens = token_answer(response || raise(network_error), nonce: nonce, refresh: false)
      end
      returned = true
      tokens
    ensure
      finish_later { end_token_set(tokens, refresh: false) } if tokens && !returned
    end

    # Refreshes tokens. Rakomi rotates the refresh token on every use: store the new refresh token BEFORE you use the
    # new access token. Concurrent calls of one client with the same token share one request, also when their scopes
    # differ: the first one's scope is asked for. After a lost answer (no response, or a 5xx other than 503 and 521 to
    # 523, within 8 s) the request is sent once more at once; if that does not settle it,
    # Rakomi::RefreshOutcomeUnknownError: end the session and never present that refresh token again. The same holds
    # when the calling thread is interrupted during the call, and in a forked process for a refresh its parent had in
    # flight. A request that was never sent (the issuer's name not found, no connection) is Rakomi::OAuthError
    # oauth/network_error: the refresh token is still good, try again later. So it is after a Rakomi::DiscoveryError:
    # nothing was sent.
    def refresh_token(refresh_token, scope: nil)
      require_client_id!
      flight = nil
      returned = false
      tokens = deferring_interrupts do
        flight, leader = join_flight(refresh_token)
        leader ? send_refresh(refresh_token, scope, flight) : wait_for(flight)
      end
      returned = true
      tokens
    ensure
      leave(flight) if flight && !returned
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

      claims, epoch = verified_claims(token, access_token: true)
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

      check_revocation_epoch!(claims, epoch)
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

    # The discovery kept, or a new one, and when it was read. One thread asks the issuer; the ones that waited for it
    # get what it got, its failure included.
    def discovered
      kept_discovery || @discovery_mutex.synchronize do
        found = kept_discovery
        next found if found

        @discovery.raise_recent_failure(monotonic)
        begin
          @discovery.keep(run_discovery, monotonic)
        rescue DiscoveryError => e
          @discovery.failed(e, monotonic)
          raise
        end
        @discovery.value
      end
    end

    def kept_discovery
      found = @discovery.value
      found if found && monotonic < found.last + DISCOVERY_TTL
    end

    # One discovery read (the metadata document and its key set) under one deadline: the client's timeout, else
    # HTTPClient::DEFAULT_TIMEOUT.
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

    # The usable key with this kid, its alg and the key set it is from. For an unknown kid the key set is read again,
    # at most once per 30 s; while the last read is a failed one, the kid may be a new key's, and that failure is
    # raised.
    def key_for(kid)
      keys = key_set
      found = keys.find(kid)
      unless found
        unless keys_read_lately?
          @jwks_mutex.synchronize { read_keys(keys.uri) unless keys_read_lately? }
        end
        keys = usable_keys || keys # another thread may have read a newer set meanwhile
        found = keys.find(kid)
      end
      unless found
        @jwks.raise_last_failure
        raise token_error("no key of the issuer has kid #{kid.inspect[0, 80]}", "jwks/no_matching_key")
      end

      [*found, keys]
    end

    # The key set kept while its max-age has not passed, or nil.
    def usable_keys
      keys, read_at = @jwks.value
      keys if keys && monotonic < read_at + keys.max_age
    end

    def keys_read_lately?
      last = @jwks.last_read
      !last.nil? && monotonic < last + JWKS_REFRESH_INTERVAL
    end

    def key_set
      keys = usable_keys
      return refreshed(keys) if keys

      @jwks_mutex.synchronize do
        # Another thread may have read them, or failed to, while this one waited.
        keys = usable_keys
        next keys if keys

        @jwks.raise_recent_failure(monotonic)
        discovery, read_at = discovered
        last = @jwks.last_read
        if last.nil? || last < read_at
          keys = KeySet.new(discovery.jwks, discovery.jwks_max_age, discovery.jwks_uri)
          @jwks.keep(keys, read_at)
          next keys if monotonic < read_at + keys.max_age
        end
        read_keys(discovery.jwks_uri)
      end
    end

    # Usable keys older than 5 minutes are read again by one thread at a time; the others, and that one when the read
    # fails, use the keys kept.
    def refreshed(keys)
      _, read_at = @jwks.value
      return keys if monotonic < read_at + JWKS_REFRESH_AGE || !@jwks_mutex.try_lock

      begin
        keys_read_lately? ? keys : read_keys(keys.uri)
      rescue TokenError => e
        log_warning("rakomi: #{e.message}; the keys kept are used until their max-age has passed")
        keys
      ensure
        @jwks_mutex.unlock
      end
    end

    # Reads the key set. The caller holds @jwks_mutex.
    def read_keys(uri)
      deadline = Deadline.new(client_timeout)
      http = @http ? DiscoveryAdapter.new(@http) : HTTPClient.new(deadline: deadline)
      jwks, max_age = Discoverer.fetch_jwks(http, deadline, uri)
      @jwks.keep(KeySet.new(jwks, max_age, uri), monotonic)
    rescue DiscoveryError => e
      raise @jwks.failed(token_error("the issuer's key set could not be fetched (#{e.code})", "jwks/fetch_failed"),
                         monotonic), cause: nil
    end

    # ── verification ─────────────────────────────────────────────────────────────────────────────────────────────

    # The payload of a token whose signature verifies with a key of the issuer, and the revocation epoch of the key set.
    def verified_claims(token, access_token:)
      decoded = JWT.decode(token)
      alg = decoded.header["alg"]
      raise token_error("alg must be RS256, PS256 or ES256", "token/invalid_algorithm") unless JWT::ALGORITHMS.include?(alg)

      # RFC 7515, section 4.1.11: a critical extension this gem does not know must be refused.
      raise JWT.malformed("the token has a critical header extension (crit)") if decoded.header.key?("crit")

      kid = decoded.header["kid"]
      raise JWT.malformed("the token names no kid") unless kid.is_a?(String) && !kid.empty?
      if access_token && !ACCESS_TOKEN_TYPES.include?(decoded.header["typ"].to_s.downcase)
        raise token_error("typ must be at+jwt", "token/invalid_type")
      end

      key, key_alg, keys = key_for(kid)
      raise token_error("alg differs from the algorithm of the key", "token/invalid_algorithm") unless key_alg == alg
      unless JWT.verify?(key_alg, key, decoded.signing_input, decoded.signature)
        raise token_error("the signature does not verify", "token/invalid_signature")
      end

      [decoded.payload, keys.epoch]
    end

    def verify_id_token(id_token, nonce:)
      claims, = verified_claims(id_token, access_token: false)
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

    def check_revocation_epoch!(claims, epoch)
      return unless epoch && epoch <= @clock.call && claims["iat"] < epoch

      raise token_error("the token was issued before the issuer's revocation epoch", "token/revoked")
    end

    def token_error(message, code)
      TokenError.new(message, code: code)
    end

    # ── token endpoint ───────────────────────────────────────────────────────────────────────────────────────────

    # `issued` takes over the request when the calling thread is interrupted while it is out (see #send_post).
    def token_request(form, &issued)
      refresh = form["grant_type"] == "refresh_token"
      endpoint = letting_interrupts_in { discover }.token_endpoint
      post_form(endpoint, form, limit(refresh), &issued)
    end

    # Holds interrupts of the calling thread back until the block ends, so that none falls between an answer and what is
    # done with its tokens. They are let in where the block waits: Deadline#run and #letting_interrupts_in.
    def deferring_interrupts(&block)
      Thread.handle_interrupt(Object => :never, &block)
    end

    def letting_interrupts_in(&block)
      Thread.handle_interrupt(Object => :immediate, &block)
    end

    # A refresh never runs longer than REFRESH_TIMEOUT, whatever the caller's timeout: the retry of a lost answer
    # must still fit the server's rotation window.
    def limit(refresh)
      base = client_timeout
      refresh ? [base, REFRESH_TIMEOUT].min : base
    end

    # POSTs a form with the client's authentication (RFC 6749, section 2.3). Returns the Rakomi::Response, or nil when
    # no answer arrived. Raises Rakomi::OAuthError oauth/network_error when the request was certainly not sent.
    def post_form(url, form, timeout = client_timeout, &issued)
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
      send_post(url, headers, URI.encode_www_form(form), timeout, &issued)
    end

    # One request under the client's total timeout, in a worker thread (Deadline#run). A failure of the transport
    # and the time running out are a lost answer (nil), unless the request had not begun to leave; an interrupt of the
    # calling thread is not caught here.
    #
    # `issued` is called when the calling thread is interrupted and the request may have left. It gets a callable that
    # waits for the answer, for the time left, and returns it, or nil; it returns true when it takes the request over.
    # Without it the request ends with the interrupt. So does a request that has not begun to leave and now never
    # does: `issued` then gets nil.
    def send_post(url, headers, body, timeout, &issued)
      attempt = Attempt.new
      options = @http ? {} : { attempt: attempt }
      deadline = Deadline.new(timeout)
      interrupted = issued && lambda do |worker|
        if !@http && attempt.give_up
          issued.call(nil)
          next false
        end
        issued.call(-> { late_answer(worker, deadline) })
      end
      answer = begin
        deadline.run(interrupted: interrupted) do
          response = @transport.call("POST", url, headers, body, **options)
          response.respond_to?(:status) && response.status.is_a?(Integer) ? response : nil
        rescue Transport::NotSent
          :not_sent
        rescue StandardError
          nil
        end
      rescue DeadlineExceeded
        :not_sent if !@http && attempt.give_up
      end
      raise network_error("the request was not sent to the authorization server") if answer == :not_sent

      answer
    end

    # The answer of a request whose thread was interrupted, or nil. The worker is ended when the time is up.
    def late_answer(worker, deadline)
      answer = worker.join(deadline.left) && worker.value
      answer == :not_sent ? nil : answer
    ensure
      worker.kill
    end

    # Hands the rest of an interrupted request to the background. False when that is not possible.
    def finish_later(&work)
      return true if Abandoned.run(&work)

      log_warning("rakomi: a token request of an interrupted thread was stopped; tokens it was issued stay valid until they expire")
      false
    end

    # Lands the refresh of an interrupted thread: the threads that wait for it get its outcome. When none does, its
    # tokens are revoked. It is never sent again.
    def finish_refresh(refresh_token, flight, late, retried:)
      response = late.call # may raise anything a transport raises; the waiting threads are released all the same
      answered = retried ? settled?(response) : !lost?(response)
      flight.value = token_answer(response, nonce: nil, refresh: true) if answered
    rescue Error => e
      flight.error = e
    ensure
      wanted = land(refresh_token, flight)
      end_tokens(response, refresh: true) if flight.value && wanted.zero?
    end

    # Sends the refresh and lands it, unless its thread is interrupted while the request is out: then the background does.
    def send_refresh(refresh_token, scope, flight)
      flight.unsent = true
      letting_interrupts_in { discover } # its failure is not one of the refresh request
      flight.unsent = false # from here on an interrupt may find the request sent
      flight.value = refresh_once(refresh_token, scope) do |late, retried|
        flight.unsent = !retried if late.nil?
        flight.handed_over = !late.nil? && finish_later { finish_refresh(refresh_token, flight, late, retried: retried) }
      end
    rescue Error => e
      # Any other error, an interrupt above all, says nothing about the refresh token: see #wait_for.
      flight.error = e unless flight.handed_over
      raise
    ensure
      land(refresh_token, flight) unless flight.handed_over
    end

    # The block takes over a request whose thread is interrupted while it is out: it gets what #send_post passes on and
    # whether the request was the retry, and returns true when it took the request over.
    def refresh_once(refresh_token, scope)
      form = { "grant_type" => "refresh_token", "refresh_token" => refresh_token }
      form["scope"] = scope if scope
      started = [monotonic, @clock.call]
      first = token_request(form) { |late| yield late, false } # raises when it was not sent: the token is still good
      return token_answer(first, nonce: nil, refresh: true) unless lost?(first)
      raise outcome_unknown if elapsed_since(started) > RETRY_DEADLINE

      second = begin
        token_request(form) { |late| yield late, true }
      rescue Error # not sent, but the first one may have rotated the token
        nil
      end
      raise outcome_unknown, cause: nil unless settled?(second)

      token_answer(second, nonce: nil, refresh: true)
    end

    # Seconds since `started`: the larger of the monotonic clock's and `clock:`'s answer. The first can stop while the
    # machine sleeps, the second can be set back; either alone could allow a retry the server treats as reuse.
    def elapsed_since(started)
      [monotonic - started.first, @clock.call - started.last].max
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
      settled = false
      begin
        reason = unusable_reason(body, refresh)
        raise OAuthError.new("the token answer #{reason}", code: "oauth/invalid_token_response") if reason

        claims = body["id_token"] && letting_interrupts_in do
          verify_new_id_token(body["id_token"], nonce: refresh ? nil : nonce)
        end
        settled = true
      rescue Error
        letting_interrupts_in { dropped_tokens(body, refresh).each { |token, hint| revoke_dropped(token, hint) } }
        settled = true
        raise
      ensure
        # Interrupted while the ID token was verified or the tokens were revoked.
        finish_later { end_tokens(response, refresh: refresh) } unless settled
      end
      TokenSet.new(access_token: body["access_token"], token_type: body["token_type"], expires_in: body["expires_in"],
                   refresh_token: successor, id_token: body["id_token"], scope: body["scope"],
                   id_token_claims: claims)
    end

    # Verifies the ID token of a token answer. A DiscoveryError would say that nothing was sent, so keys that cannot be
    # read are a TokenError here.
    def verify_new_id_token(id_token, nonce:)
      verify_id_token(id_token, nonce: nonce)
    rescue DiscoveryError => e
      raise token_error("the issuer's key set could not be fetched (#{e.code})", "jwks/fetch_failed"), cause: nil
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
    def revoke_dropped(token, token_type_hint, tries: 1)
      revoke_token(token, token_type_hint: token_type_hint)
    rescue StandardError => e
      retry if (tries -= 1).positive?

      reason = e.is_a?(Error) ? e.code : e.class.name
      log_warning("rakomi: the #{token_type_hint.tr("_", " ")} of a dropped token answer was not revoked (#{reason})")
    end

    # The tokens of an answer that end the session it started: the refresh token and, on a code exchange, the access
    # token, each with its hint.
    def dropped_tokens(body, refresh)
      kinds = refresh ? %w[refresh_token] : %w[refresh_token access_token]
      kinds.map { |kind| [body[kind], kind] }.select { |token, _| token.is_a?(String) && !token.empty? }
    end

    # Revokes the tokens of an answer that came after its thread was interrupted, each tried twice at most.
    def end_tokens(response, refresh:)
      return unless response && response.status.between?(200, 299)

      dropped_tokens(json_body(response), refresh).each { |token, hint| revoke_dropped(token, hint, tries: 2) }
    end

    # The same for a Rakomi::TokenSet that no thread returned.
    def end_token_set(tokens, refresh:)
      body = { "refresh_token" => tokens.refresh_token, "access_token" => tokens.access_token }
      dropped_tokens(body, refresh).each { |token, hint| revoke_dropped(token, hint, tries: 2) }
    end

    def log_warning(message)
      @logger ? @logger.warn(message) : warn(message)
    rescue StandardError
      nil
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

    def network_error(message = "no answer arrived from the authorization server")
      OAuthError.new(message, code: "oauth/network_error")
    end

    def outcome_unknown
      RefreshOutcomeUnknownError.new(
        "the outcome of the refresh is unknown: end the session and never present this refresh token again"
      )
    end

    # ── single flight ────────────────────────────────────────────────────────────────────────────────────────────

    # By the token alone: it is good for one request, whatever scope that request asks for.
    def join_flight(refresh_token)
      @refresh_mutex.synchronize do
        flight = @flights[refresh_token]
        # Copied by a fork: the thread that sends it is in the parent, and nothing here ever lands it.
        raise outcome_unknown if flight && flight.pid != Process.pid

        if flight
          flight.wanted += 1
          return [flight, false]
        end

        @flights[refresh_token] = Flight.new(pid: Process.pid, wanted: 1)
        [@flights[refresh_token], true]
      end
    end

    def wait_for(flight)
      @refresh_mutex.synchronize do
        letting_interrupts_in { @refresh_landed.wait(@refresh_mutex) } until flight.done
      end
      raise flight.error.dup if flight.error
      return flight.value if flight.value

      # The thread that sent the request was interrupted: before the request left, or what became of it is unknown.
      raise flight.unsent ? network_error("the request was not sent to the authorization server") : outcome_unknown
    end

    # A thread ends without the tokens of the flight. When they have landed and no other thread wants them, they are
    # revoked; before that, whoever lands them sees that nobody does.
    def leave(flight)
      last = @refresh_mutex.synchronize do
        flight.wanted -= 1
        flight.done && flight.wanted.zero?
      end
      finish_later { end_token_set(flight.value, refresh: true) } if last && flight.value
    end

    # Returns how many threads want the outcome.
    def land(refresh_token, flight)
      @refresh_mutex.synchronize do
        flight.done = true
        @flights.delete(refresh_token)
        @refresh_landed.broadcast
        flight.wanted
      end
    end

    # ── helpers ──────────────────────────────────────────────────────────────────────────────────────────────────

    def callback_params(query)
      pairs = query.is_a?(String) ? decode_query(query.delete_prefix("?")) : query
      raise ConfigurationError, "query must be a Hash or a query string" unless pairs.respond_to?(:each)

      pairs.each_with_object({}) do |(name, value), params|
        name = name.to_s
        if params.key?(name)
          next unless %w[code state iss].include?(name)

          raise OAuthError.new("the callback repeats #{name}", code: "oauth/invalid_request")
        end
        params[name] = value
      end
    end

    def random_value
      SecureRandom.urlsafe_base64(32, false)
    end

    def challenge(code_verifier)
      JWT.b64_encode(Digest::SHA256.digest(code_verifier))
    end

    def decode_query(query)
      URI.decode_www_form(query)
    rescue ArgumentError # not ASCII only
      raise OAuthError.new("the callback's query string is malformed", code: "oauth/invalid_request"), cause: nil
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
