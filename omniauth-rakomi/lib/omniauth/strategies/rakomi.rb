# frozen_string_literal: true

require "omniauth_openid_connect"
require "uri"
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
      LOOPBACK_HOSTS = %w[localhost 127.0.0.1 [::1]].freeze

      MISSING = "issuer is required and has no default: pass the issuer of the environment whose users sign " \
                "in, the exact iss value its tokens carry (e.g. https://api.rakomi.com/t/tn_...)"

      module_function

      # Returns the issuer parsed, or raises OmniAuth::Rakomi::ConfigurationError. An https URL with a host and
      # no user information, query or fragment; http only for localhost.
      def check!(issuer)
        if issuer.nil? || (issuer.is_a?(String) && issuer.strip.empty?)
          raise ConfigurationError.new(MISSING, :missing_issuer)
        end
        raise ConfigurationError, "issuer must be a string" unless issuer.is_a?(String)

        uri = parse(issuer)
        raise ConfigurationError, "issuer must be an https URL: #{issuer.inspect}" unless secure?(uri)
        raise ConfigurationError, "issuer must not carry user information" if uri.userinfo
        raise ConfigurationError, "issuer must not carry a query or fragment" if uri.query || uri.fragment

        uri
      end

      def parse(issuer)
        URI.parse(issuer)
      rescue URI::InvalidURIError
        raise ConfigurationError, "issuer is not a valid URL: #{issuer.inspect}"
      end

      def secure?(uri)
        return false if uri.host.nil? || uri.host.empty?

        uri.is_a?(URI::HTTPS) || (uri.is_a?(URI::HTTP) && LOOPBACK_HOSTS.include?(uri.host.downcase))
      end
    end
  end

  module Strategies
    # Signs users in with a Rakomi issuer: authorization code flow with PKCE, endpoints and keys taken from
    # the issuer's OpenID Connect discovery document. Every option of omniauth_openid_connect still applies.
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
