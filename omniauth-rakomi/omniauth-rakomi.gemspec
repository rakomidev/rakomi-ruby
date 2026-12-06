# frozen_string_literal: true

require_relative "lib/omniauth/rakomi/version"

Gem::Specification.new do |spec|
  spec.name = "omniauth-rakomi"
  spec.version = OmniAuth::Rakomi::VERSION
  spec.authors = ["CRE8EVE Sp. z o.o."]
  spec.email = ["security@rakomi.com"]
  spec.summary = "OmniAuth strategy for signing in with Rakomi over OpenID Connect."
  spec.description = "An OmniAuth strategy named :rakomi that signs users in with a Rakomi issuer through the " \
                     "rakomi gem: authorization code flow with PKCE, state, nonce, RFC 9207 issuer check and logout."
  spec.homepage = "https://rakomi.com"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1"

  spec.metadata = {
    "homepage_uri" => spec.homepage,
    "source_code_uri" => "https://github.com/rakomidev/rakomi-ruby/tree/main/omniauth-rakomi",
    "bug_tracker_uri" => "https://github.com/rakomidev/rakomi-ruby/issues",
    "changelog_uri" => "https://github.com/rakomidev/rakomi-ruby/blob/main/omniauth-rakomi/CHANGELOG.md",
    "rubygems_mfa_required" => "true"
  }

  spec.files = Dir["lib/**/*.rb"] + %w[LICENSE README.md CHANGELOG.md]
  spec.require_paths = ["lib"]

  spec.add_dependency "omniauth", ">= 2.1", "< 3"
  # Every OAuth step comes from the rakomi gem of the same release.
  spec.add_dependency "rakomi", OmniAuth::Rakomi::VERSION
end
