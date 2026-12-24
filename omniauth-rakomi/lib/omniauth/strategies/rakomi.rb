# frozen_string_literal: true

require "digest"
require "omniauth"
require "rakomi"
require_relative "../rakomi/version"

module OmniAuth
  module Rakomi
    # The issuer option is missing or is not a valid issuer identifier, or another option is invalid. Raised before
    # any network call. #reason is the OmniAuth failure message key: :missing_issuer, :invalid_issuer or
    # :invalid_option.
    class ConfigurationError < ArgumentError
      attr_reader :reason

      def initialize(message, reason = :invalid_issuer)
        super(message)
        @reason = reason
      end
    end

    # One Rakomi::Client per configuration, shared by every request (it keeps the issuer's discovery and keys for
    # their lifetime). At most MAX_ENTRIES configurations are kept; the oldest goes first.
    module Clients
      MAX_ENTRIES = 32

      @clients = {}
      @mutex = Mutex.new

      class << self
        def fetch(options)
          key = Digest::SHA256.hexdigest(Marshal.dump(options.reject { |name, _| name == :http }.to_a)) +
                ":#{options[:http].object_id}"
          @mutex.synchronize do
            client = @clients.delete(key) || build(options)
            @clients.shift while @clients.size >= MAX_ENTRIES
            @clients[key] = client
          end
        end

        def clear
          @mutex.synchronize { @clients.clear }
        end

        private

        def build(options)
          ::Rakomi::Client.new(**options)
        rescue ::Rakomi::ConfigurationError => e
          reason = %w[config/missing_issuer config/invalid_issuer].include?(e.code) ? e.code.split("/").last : "invalid_option"
          raise ConfigurationError.new(e.message, reason.to_sym)
        end
      end
    end
  end

  module Strategies
    # Signs users in with a Rakomi issuer through Rakomi::Client (the rakomi gem): the authorization code flow with
    # PKCE S256, state and nonce, the RFC 9207 issuer check of the callback, the code exchange with client
    # authentication and ID token verification, and RP-initiated logout.
    #
    # The issuer option is required: the issuer of the environment whose users sign in. Without a valid one the
    # strategy raises OmniAuth::Rakomi::ConfigurationError when it is built. When the options come from a setup
    # phase, a sign-in, callback or logout request without a valid issuer fails with the OmniAuth failure message
    # missing_issuer or invalid_issuer. Either way before any network call.
    class Rakomi
      include OmniAuth::Strategy

      # Parameters of the sign-in request passed on to the authorization request when present.
      AUTHORIZE_OPTIONS = %w[prompt login_hint ui_locales max_age acr_values].freeze

      option :name, "rakomi"
      option :issuer, nil
      option :client_id, nil
      option :client_secret, nil
      option :client_auth_method, nil
      option :scope, ::Rakomi::Client::DEFAULT_SCOPE
      option :redirect_uri, nil
      option :post_logout_redirect_uri, nil
      option :logout_path, nil
      # Extra parameters of every authorization request (prompt, login_hint, resource, ui_locales, max_age,
      # acr_values).
      option :authorize_params, {}
      option :clock_tolerance, ::Rakomi::Client::DEFAULT_CLOCK_TOLERANCE
      # Seconds, as Rakomi::Client.new(timeout:): each request to the token or revocation endpoint and each
      # discovery or key set read. nil for the client's default (10, at most 6 for a refresh).
      option :timeout, nil
      # A transport with the contract of Rakomi::Transport; nil for the built-in one.
      option :http, nil

      def initialize(app, *args, &block)
        super
        rakomi_client unless options.setup
      end

      uid { id_token_claims["sub"] }

      info do
        claims = id_token_claims
        {
          name: claims["name"],
          email: claims["email"],
          email_verified: claims["email_verified"],
          nickname: claims["preferred_username"],
          first_name: claims["given_name"],
          last_name: claims["family_name"],
          image: claims["picture"]
        }.compact
      end

      credentials do
        expires_in = @token_set.expires_in
        {
          token: @token_set.access_token,
          token_type: @token_set.token_type,
          refresh_token: @token_set.refresh_token,
          id_token: @token_set.id_token,
          scope: @token_set.scope,
          expires: !expires_in.nil?,
          expires_at: expires_in && (Time.now.to_i + expires_in)
        }.compact
      end

      extra { { raw_info: id_token_claims } }

      def request_phase
        with_rakomi_errors do
          authorization = rakomi_client.build_authorization_request(redirect_uri: redirect_uri, scope: options.scope,
                                                                    extra: authorize_extra)
          session[authorize_session_key] = {
            "state" => authorization.state,
            "nonce" => authorization.nonce,
            "code_verifier" => authorization.code_verifier,
            "redirect_uri" => redirect_uri
          }
          redirect authorization.url
        end
      end

      # Checks state and iss, exchanges the code, verifies the ID token with the nonce of the sign-in request. The
      # values of the sign-in request are taken out of the session, so a callback is used once.
      def callback_phase
        stored = session.delete(authorize_session_key)
        unless stored.is_a?(Hash) && stored["state"].is_a?(String) && stored["nonce"].is_a?(String) && !stored["nonce"].empty?
          return fail!(:csrf_detected, CallbackError.new(:csrf_detected, "no sign-in request is stored in the session"))
        end

        with_rakomi_errors do
          client = rakomi_client
          # The query string, not the parsed parameters: only there a repeated parameter shows.
          query = request.get? ? request.query_string : request.params
          code = client.validate_callback(query, expected_state: stored["state"])
          @token_set = client.exchange_code(code, code_verifier: stored["code_verifier"],
                                                  redirect_uri: stored["redirect_uri"], nonce: stored["nonce"])
          unless @token_set.id_token_claims
            drop_token_set
            next fail!(:missing_id_token, CallbackError.new(:missing_id_token, "the token answer has no id_token"))
          end
          super
        end
      end

      # The logout acts only on a POST or a DELETE (Rails' button_to method: :delete, a POST that Rack::MethodOverride
      # turns into a DELETE), checked like the request phase of OmniAuth 2: the setup phase, then
      # OmniAuth.config.request_validation_phase (OmniAuth's authenticity token check by default, Rails' CSRF token
      # check with omniauth-rails_csrf_protection). A failed check ends with the OmniAuth failure message
      # authenticity_error. A request with any other method goes on to the app.
      def other_phase
        return call_app! unless current_path == logout_path
        return call_app! unless request.post? || request.delete?

        env["omniauth.strategy"] = self
        setup_phase
        validation = OmniAuth.config.request_validation_phase
        validation&.call(env)
        with_rakomi_errors do
          logout = end_session
          logout ? redirect(logout) : call_app!
        end
      rescue OmniAuth::AuthenticityError => e
        fail!(:authenticity_error, e)
      end

      # The session key under which the app keeps the ID token of the sign-in for the logout,
      # "omniauth.rakomi.id_token" for a strategy named :rakomi.
      def id_token_session_key
        "omniauth.#{name}.id_token"
      end

      # The session key under which the logout keeps the state it sent, "omniauth.rakomi.logout_state" for a
      # strategy named :rakomi.
      def logout_state_session_key
        "omniauth.#{name}.logout_state"
      end

      # The session key of the sign-in request's state, nonce and PKCE verifier until the callback.
      def authorize_session_key
        "omniauth.#{name}.authorize"
      end

      def logout_path
        options.logout_path || "#{path_prefix}/#{name}/logout"
      end

      def redirect_uri
        options.redirect_uri || (full_host + callback_path)
      end

      # A failure of the callback that is not an error of the rakomi gem.
      class CallbackError < StandardError
        attr_reader :code

        def initialize(code, message)
          super(message)
          @code = code.to_s
        end
      end

      private

      def rakomi_client
        OmniAuth::Rakomi::Clients.fetch(
          issuer: options.issuer, client_id: options.client_id, client_secret: options.client_secret,
          client_auth_method: options.client_auth_method&.to_s, clock_tolerance: options.clock_tolerance,
          timeout: options.timeout, http: options.http
        )
      end

      def id_token_claims
        @token_set.id_token_claims
      end

      def authorize_extra
        extra = options.authorize_params.to_h.transform_keys(&:to_s)
        AUTHORIZE_OPTIONS.each do |name|
          value = request.params[name]
          extra[name] = value if value.is_a?(String) && !value.empty?
        end
        extra
      end

      # The browser logout: end_session_endpoint with client_id, post_logout_redirect_uri when the option is set, a
      # new state, and id_token_hint when the app kept the ID token in the session under id_token_session_key. The
      # ID token is taken out of the session; the state is kept under logout_state_session_key for the app to compare
      # with the state the issuer returns. nil when the issuer has no end_session_endpoint.
      def end_session
        id_token = session.delete(id_token_session_key)
        id_token = nil unless id_token.is_a?(String) && !id_token.empty?
        logout = rakomi_client.build_end_session_url(id_token_hint: id_token,
                                                     post_logout_redirect_uri: options.post_logout_redirect_uri)
        session[logout_state_session_key] = logout.state
        logout.url
      rescue ::Rakomi::ConfigurationError => e
        raise unless e.code == "config/unsupported_operation"

        nil
      end

      # A token answer the strategy does not hand to the app has its tokens revoked (RFC 7009): its refresh token
      # first, then its access token, whether or not the first revocation succeeded.
      def drop_token_set
        token_set = @token_set
        @token_set = nil
        return unless token_set

        revoke_dropped(token_set.refresh_token, "refresh_token")
        revoke_dropped(token_set.access_token, "access_token")
      end

      # A failed revocation, whatever it raises, is logged without the token (only the error code, or the class of an
      # unexpected error) and does not change the failure of the callback; nor does a logger that raises.
      def revoke_dropped(token, token_type_hint)
        return unless token.is_a?(String) && !token.empty?

        rakomi_client.revoke_token(token, token_type_hint: token_type_hint)
      rescue StandardError => e
        reason = e.is_a?(::Rakomi::Error) ? e.code : e.class.name
        begin
          log :warn, "the #{token_type_hint.tr("_", " ")} of a dropped token answer was not revoked (#{reason})"
        rescue StandardError
          nil
        end
      end

      def with_rakomi_errors
        yield
      rescue OmniAuth::Rakomi::ConfigurationError => e
        fail!(e.reason, e)
      rescue ::Rakomi::Error => e
        fail!(failure_key(e.code), e)
      end

      # state/mismatch is OmniAuth's csrf_detected; a missing or invalid issuer keeps its name; any discovery failure
      # is discovery_failed; every other code becomes its name with "_" for "/" (oauth_access_denied,
      # token_invalid_nonce, …).
      def failure_key(code)
        case code
        when "state/mismatch" then :csrf_detected
        when "config/missing_issuer", "config/invalid_issuer" then code.split("/").last.to_sym
        when %r{\Adiscovery/} then :discovery_failed
        else code.tr("/", "_").to_sym
        end
      end
    end
  end
end
