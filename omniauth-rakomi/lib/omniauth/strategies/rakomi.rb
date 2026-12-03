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
        if issuer.nil? || (issuer.is_a?(String) && issuer.strip.empty?)
          raise ConfigurationError.new(MISSING, :missing_issuer)
        end

        ::Rakomi::Discoverer.issuer_uri(issuer)
      rescue ::Rakomi::ConfigurationError => e
        raise ConfigurationError, e.message
      end
    end

    # The endpoints and keys of a Rakomi.discover result, in the shape omniauth_openid_connect reads.
    class DiscoveredConfig
      def initialize(discovery)
        @discovery = discovery
      end

      %i[issuer authorization_endpoint token_endpoint userinfo_endpoint jwks_uri end_session_endpoint].each do |name|
        define_method(name) { @discovery.public_send(name) }
      end

      def jwks
        @jwks ||= JSON::JWK::Set.new(@discovery.keys)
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
        end_session_endpoint: nil
      }

      def initialize(app, *args, &block)
        super
        OmniAuth::Rakomi::Issuer.check!(options.issuer) unless options.setup
      end

      def request_phase
        with_checked_issuer { super }
      end

      def callback_phase
        with_checked_issuer { super }
      end

      def other_phase
        return super unless logout_path_pattern.match?(current_path)

        with_checked_issuer { super }
      end

      private

      def with_checked_issuer
        OmniAuth::Rakomi::Issuer.check!(options.issuer)
        yield
      rescue OmniAuth::Rakomi::ConfigurationError => e
        fail!(e.reason, e)
      rescue ::Rakomi::DiscoveryError => e
        fail!(:discovery_failed, e)
      end

      # Discovery goes through Rakomi.discover: RFC 8414 metadata, then OpenID Connect discovery, with the
      # checks of the rakomi gem (exact issuer, https endpoints, no redirects, 1 MiB, one deadline).
      def config
        @config ||= OmniAuth::Rakomi::DiscoveredConfig.new(::Rakomi.discover(options.issuer))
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
