# frozen_string_literal: true

require "omniauth_openid_connect"
require "rakomi"
require_relative "../rakomi/version"

module OmniAuth
  module Rakomi
    # The issuer option is missing or is not a valid issuer identifier. Raised before any network call.
    # #reason is :missing_issuer or :invalid_issuer, the OmniAuth failure message key.
    class ConfigurationError < ArgumentError
      attr_reader :reason

      def initialize(message, reason = :invalid_issuer)
        super(message)
        @reason = reason
      end
    end

    # Checks the issuer option. There is no default issuer and none is derived from anything else.
    module Issuer
      MISSING = "issuer is required and has no default: pass the issuer of the environment whose users sign " \
                "in, the exact iss value its tokens carry (e.g. https://api.rakomi.com/t/tn_...)"

      module_function

      # Returns the issuer parsed, or raises OmniAuth::Rakomi::ConfigurationError. The rules are those of
      # Rakomi.discover: an https URL with a host and no user information, query or fragment; http only for
      # localhost, 127.0.0.1 or [::1].
      def check!(issuer)
        if issuer.nil? || (issuer.is_a?(String) && issuer.valid_encoding? && issuer.strip.empty?)
          raise ConfigurationError.new(MISSING, :missing_issuer)
        end

        ::Rakomi::Discoverer.issuer_uri(issuer)
      rescue ::Rakomi::ConfigurationError => e
        raise ConfigurationError, e.message
      end
    end

    # Rakomi.discover results by issuer, each kept for TTL seconds, so that a sign-in does not fetch the metadata
    # and the keys on every request. A failed discovery is not kept. At most MAX_ENTRIES issuers are kept; the
    # oldest goes first. Requests that miss the cache for the same issuer at the same time share one discovery:
    # the first runs it, the others wait for its result or its error. An interrupt of the discovering thread
    # (Thread#kill, Thread#raise, Timeout, Rack::Timeout) is deferred while the flight is registered and while it
    # lands, so the shared discovery ends and wakes the others; Rakomi.discover itself runs with the caller's own
    # interrupt handling (a deferral the caller set with Thread.handle_interrupt holds there too). A request waits
    # for another one's discovery at most WAIT_LIMIT seconds and then discovers in its place.
    module DiscoveryCache
      TTL = 300
      MAX_ENTRIES = 32

      # Seconds a request waits for another one's discovery: the time limit of Rakomi.discover and a margin.
      WAIT_LIMIT = ::Rakomi::HTTPClient::DEFAULT_TIMEOUT + 5

      # One discovery in progress, shared by every request waiting for it.
      Flight = Struct.new(:done, :discovery, :error)
      private_constant :Flight

      @entries = {}
      @flights = {}
      @mutex = Mutex.new
      @landed = ConditionVariable.new

      class << self
        # The discovery of the issuer: the kept one while it is younger than TTL, otherwise a new Rakomi.discover,
        # run once for all requests that ask at the same time.
        def fetch(issuer)
          loop do
            led = nil
            begin
              # Registering a flight is not interrupted half-way; an interrupt that waited comes in at the end of
              # the block, when `led` is set, so the ensure below lands the flight.
              flight = Thread.handle_interrupt(Object => :never) do
                @mutex.synchronize do
                  discovery, expires_at = @entries[issuer]
                  return discovery if discovery && expires_at > now

                  @flights[issuer] || (led = @flights[issuer] = Flight.new(false))
                end
              end
              # Rakomi.discover runs with the caller's own interrupt handling (an outer Thread.handle_interrupt
              # deferral included), never one set here.
              return lead(issuer, led) if led
            ensure
              # An interrupt arriving before this block starts can still skip the landing; the flight is then
              # given up by the requests waiting for it after WAIT_LIMIT, as one that never lands.
              Thread.handle_interrupt(Object => :never) { land(issuer, led) } if led
            end
            discovery = wait_for(issuer, flight)
            return discovery if discovery
            # The discovering thread ended without a result or a Rakomi error (it was interrupted), or it took
            # longer than WAIT_LIMIT: try again.
          end
        end

        def clear
          @mutex.synchronize { @entries.clear }
        end

        def now
          Process.clock_gettime(Process::CLOCK_MONOTONIC)
        end

        private

        # Runs the discovery of a flight; #fetch lands it however this ends.
        def lead(issuer, flight)
          flight.discovery = ::Rakomi.discover(issuer)
        rescue ::Rakomi::Error => e
          flight.error = e
          raise
        end

        # Keeps the flight's discovery, if any, ends the flight and wakes the requests waiting for it. A flight
        # given up by a waiting request (it took longer than WAIT_LIMIT) is no longer the issuer's flight: its
        # discovery, older than the one that replaced it, is not kept.
        def land(issuer, flight)
          @mutex.synchronize do
            current = @flights[issuer].equal?(flight)
            if flight.discovery && current
              @entries.delete(issuer)
              @entries.shift while @entries.size >= MAX_ENTRIES
              @entries[issuer] = [flight.discovery, now + TTL]
            end
            flight.done = true
            @flights.delete(issuer) if current
            @landed.broadcast
          end
        end

        # The discovery the flight brought, or nil when it ended without one or did not land within wait_limit
        # seconds (then it is dropped, so the next request discovers again); raises a copy of its Rakomi error.
        def wait_for(issuer, flight)
          give_up_at = Process.clock_gettime(Process::CLOCK_MONOTONIC) + wait_limit
          @mutex.synchronize do
            until flight.done
              left = give_up_at - Process.clock_gettime(Process::CLOCK_MONOTONIC)
              if left <= 0
                @flights.delete(issuer) if @flights[issuer].equal?(flight)
                return nil
              end
              @landed.wait(@mutex, left)
            end
          end
          raise flight.error.class, flight.error.message if flight.error

          flight.discovery
        end

        def wait_limit
          WAIT_LIMIT
        end
      end
    end

    # The endpoints and keys of a Rakomi.discover result, in the shape omniauth_openid_connect reads.
    class DiscoveredConfig
      def initialize(discovery)
        @discovery = discovery
      end

      %i[issuer authorization_endpoint token_endpoint userinfo_endpoint jwks_uri end_session_endpoint
         revocation_endpoint].each do |name|
        define_method(name) { @discovery.public_send(name) }
      end

      # The keys as a JSON::JWK::Set, frozen through and through like the Discovery they come from.
      def jwks
        @jwks ||= DiscoveredConfig.deep_freeze(JSON::JWK::Set.new(@discovery.keys))
      end

      def self.deep_freeze(value)
        case value
        when Hash then value.each { |key, member| deep_freeze(key) && deep_freeze(member) }
        when Array then value.each { |item| deep_freeze(item) }
        end
        value.freeze
      end
    end

    # The client of the token request. It notes the refresh token of every 2xx token answer before the answer is
    # read, so the refresh token of an answer that is then refused (no access token, an unknown token type) is
    # still known and can be revoked.
    # The token and revocation requests have time limits: OPEN_TIMEOUT seconds to connect, TIMEOUT seconds for
    # each read or write. Faraday sets none by default.
    class TokenClient < ::OpenIDConnect::Client
      OPEN_TIMEOUT = 5
      TIMEOUT = 10

      attr_reader :issued_refresh_token

      private

      # rack-oauth2 builds a new Faraday client for each token and revocation request here.
      def authenticated_context_from(*args)
        headers, params, http_client, options = super
        http_client.options.open_timeout = OPEN_TIMEOUT
        http_client.options.timeout = TIMEOUT
        [headers, params, http_client, options]
      end

      def handle_response
        super do
          response = yield
          note_refresh_token(response.body) if response.status.between?(200, 299)
          response
        end
      end

      def note_refresh_token(body)
        token = body["refresh_token"] if body.is_a?(Hash)
        @issued_refresh_token = token if token.is_a?(String) && !token.empty?
      end
    end
  end

  module Strategies
    # Signs users in with a Rakomi issuer: authorization code flow with PKCE, endpoints and keys found by
    # Rakomi.discover (the rakomi gem), never by omniauth_openid_connect's own discovery. Every other option of
    # omniauth_openid_connect still applies.
    #
    # The issuer option is required: the issuer of the environment whose users sign in. Without a valid one
    # the strategy raises OmniAuth::Rakomi::ConfigurationError when it is built. When the options come from a
    # setup phase, a sign-in, callback or logout request without a valid issuer fails with the OmniAuth failure
    # message missing_issuer or invalid_issuer. Either way before any network call.
    class Rakomi < OmniAuth::Strategies::OpenIDConnect
      option :name, "rakomi"
      option :issuer, nil
      option :discovery, true
      option :response_type, "code"
      option :pkce, true
      option :scope, %i[openid email profile]
      option :client_options, {
        identifier: nil,
        secret: nil,
        redirect_uri: nil,
        scheme: "https",
        host: nil,
        port: 443,
        authorization_endpoint: nil,
        token_endpoint: nil,
        userinfo_endpoint: nil,
        jwks_uri: nil,
        end_session_endpoint: nil,
        revocation_endpoint: nil
      }

      def initialize(app, *args, &block)
        super
        OmniAuth::Rakomi::Issuer.check!(options.issuer) unless options.setup
      end

      def request_phase
        with_checked_issuer { super }
      end

      # A token answer the callback does not hand to the app (its ID token fails verification, it has no usable
      # access token, the userinfo request fails) has its refresh token revoked at the issuer's revocation_endpoint
      # (RFC 7009), so the session it started does not outlive the failed sign-in.
      def callback_phase
        with_checked_issuer { super }
      ensure
        revoke_dropped_refresh_token
      end

      # The logout acts only on a POST or a DELETE (Rails' button_to method: :delete, a POST that Rack::MethodOverride
      # turns into a DELETE), checked like the request phase of OmniAuth 2: the setup phase, then
      # OmniAuth.config.request_validation_phase (OmniAuth's authenticity token check by default, Rails' CSRF
      # token check with omniauth-rails_csrf_protection). A failed check ends with the OmniAuth failure message
      # authenticity_error. A request with any other method goes on to the app, as a GET to the request path does.
      def other_phase
        return super unless logout_path_pattern.match?(current_path)
        return call_app! unless request.post? || request.delete?

        # OmniAuth sets omniauth.strategy only on the request and callback paths; the setup phase reads it.
        env["omniauth.strategy"] = self
        setup_phase
        # A hook set to nil or false is skipped, as OmniAuth does.
        validation = OmniAuth.config.request_validation_phase
        validation.call(env) if validation
        # omniauth_openid_connect builds end_session_uri twice; here it is built once, as it makes a new state.
        with_checked_issuer do
          discover!
          uri = end_session_uri
          uri ? redirect(uri) : call_app!
        end
      rescue OmniAuth::AuthenticityError => e
        fail!(:authenticity_error, e)
      end

      # The browser logout (OpenID Connect RP-Initiated Logout 1.0, section 2): end_session_endpoint with
      # client_id, post_logout_redirect_uri when the option is set, a new state, and id_token_hint when the app
      # kept the ID token in the session under id_token_session_key. The ID token is taken out of the session; the
      # state is kept there under logout_state_session_key for the app to compare with the state the issuer
      # returns to post_logout_redirect_uri.
      def end_session_uri
        return unless end_session_endpoint_is_valid?

        state = SecureRandom.hex(16)
        session[logout_state_session_key] = state
        id_token = session.delete(id_token_session_key)
        query = { client_id: client_options.identifier }
        query[:id_token_hint] = id_token if id_token.is_a?(String) && !id_token.empty?
        query[:post_logout_redirect_uri] = options.post_logout_redirect_uri if options.post_logout_redirect_uri
        query[:state] = state

        uri = URI(client_options.end_session_endpoint)
        uri.query = URI.encode_www_form(URI.decode_www_form(uri.query.to_s) + query.to_a)
        uri.to_s
      end

      def client
        @client ||= OmniAuth::Rakomi::TokenClient.new(client_options)
      end

      def discover!
        super
        client_options.revocation_endpoint = config.revocation_endpoint if options.discovery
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

      private

      # A failed revocation is logged without the token and does not replace the reason the callback failed.
      def revoke_dropped_refresh_token
        return if env["omniauth.auth"] || @client.nil?

        refresh_token = @client.issued_refresh_token
        return unless refresh_token && @client.revocation_endpoint

        @client.revoke!(refresh_token: refresh_token, client_auth_method: options.client_auth_method)
      rescue StandardError => e
        log :warn, "the refresh token of a dropped token answer was not revoked: #{e.class}"
      end

      def with_checked_issuer
        OmniAuth::Rakomi::Issuer.check!(options.issuer)
        yield
      rescue OmniAuth::Rakomi::ConfigurationError => e
        fail!(e.reason, e)
      rescue ::Rakomi::DiscoveryError => e
        fail!(:discovery_failed, e)
      end

      # Discovery goes through Rakomi.discover: RFC 8414 metadata, then OpenID Connect discovery, with the
      # checks of the rakomi gem (exact issuer, https endpoints, no redirects, 1 MiB, one deadline). The result
      # is kept for OmniAuth::Rakomi::DiscoveryCache::TTL seconds per issuer.
      def config
        @config ||= OmniAuth::Rakomi::DiscoveredConfig.new(OmniAuth::Rakomi::DiscoveryCache.fetch(options.issuer))
      end

      # omniauth_openid_connect finds an issuer through WebFinger on client_options.host when none is set.
      # Here the issuer is always the configured one.
      def issuer
        OmniAuth::Rakomi::Issuer.check!(options.issuer)
        options.issuer
      end
    end
  end
end
