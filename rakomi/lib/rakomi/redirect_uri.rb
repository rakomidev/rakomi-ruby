# frozen_string_literal: true

module Rakomi
  # The shapes of redirect_uri and post_logout_redirect_uri a Rakomi OAuth client can register, checked before a
  # value is put in a URL, so a refused value fails at the call site with its reason instead of on an error page:
  #
  # - https with a host;
  # - http only on 127.0.0.1, [::1] or localhost (RFC 8252, sections 7.3 and 8.3);
  # - a private-use scheme in reverse-DNS form (RFC 8252, section 7.1, e.g. com.example.app:/callback) with a host or
  #   a path beyond "/", outside the script and local-resource schemes and the namespaces of operating-system and
  #   browser vendors;
  # - never a fragment (RFC 6749, section 3.1.2) and never a "*".
  #
  # Whether a client registered the exact value is decided by the server.
  module RedirectURI
    LOOPBACK_HOSTS = %w[127.0.0.1 [::1] localhost].freeze
    DENIED_SCHEMES = %w[javascript data file blob about vbscript intent filesystem chrome ms-appx ms-appx-web].freeze
    VENDOR_NAMESPACES = %w[apple com.apple microsoft com.microsoft windows com.windows google com.google android
                           com.android chrome org.chromium mozilla org.mozilla].freeze
    VENDOR_LABEL_PREFIXES = %w[ms- x-apple android-].freeze

    SCHEME = /\A([A-Za-z][A-Za-z0-9+.-]*):/
    # The authority after "//": everything up to the first "/", "?" or "#".
    AUTHORITY = %r{\A//([^/?#]*)}

    module_function

    # The reason `uri` cannot be registered, or nil when its shape can.
    def shape_error(uri)
      return "must be a string" unless uri.is_a?(String) && !uri.empty?
      return "is not a valid URL" if uri.match?(/[[:space:][:cntrl:]]/) || !uri.valid_encoding?
      return "must not carry a fragment" if uri.include?("#")
      return "must not carry a wildcard" if uri.include?("*")

      match = uri.match(SCHEME)
      return "is not a valid URL" unless match

      scheme = match[1].downcase
      rest = uri[match[0].length..]
      return web_error(scheme, rest) if %w[http https].include?(scheme)

      private_use_error(scheme, rest)
    end

    def web_error(scheme, rest)
      authority = rest[AUTHORITY, 1]
      return "is not a valid URL" if authority.nil? || authority.empty? || authority.include?("@")

      host = authority.sub(/:\d*\z/, "").downcase
      return "is not a valid URL" if host.empty?
      return nil if scheme == "https"
      return nil if LOOPBACK_HOSTS.include?(host)

      "must use https (http only on 127.0.0.1, [::1] or localhost)"
    end

    def private_use_error(scheme, rest)
      return "a private-use scheme must be a reverse-DNS name, e.g. com.example.app" unless scheme.include?(".")
      return "this scheme is not allowed" if DENIED_SCHEMES.include?(scheme)
      return "this scheme belongs to an operating-system or browser vendor" if vendor_scheme?(scheme)

      authority = rest[AUTHORITY, 1]
      path = authority ? rest[(authority.length + 2)..] : rest
      path = path.sub(/[?].*\z/m, "")
      return nil if (authority && !authority.empty?) || !(path.empty? || path == "/")

      "must carry a host or a path beyond \"/\""
    end

    def vendor_scheme?(scheme)
      return true if VENDOR_NAMESPACES.any? { |ns| scheme == ns || scheme.start_with?("#{ns}.") }

      first_label = scheme.split(".").first.to_s
      VENDOR_LABEL_PREFIXES.any? { |prefix| first_label.start_with?(prefix) }
    end
  end
  private_constant :RedirectURI
end
