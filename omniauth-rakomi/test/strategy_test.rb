# frozen_string_literal: true

require "minitest/autorun"
require "rack/test"
require "omniauth-rakomi"

OmniAuth.config.logger = Logger.new(IO::NULL)
OmniAuth.config.request_validation_phase = nil

class StrategyTest < Minitest::Test
  include Rack::Test::Methods

  ISSUER = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef"

  DiscoveredConfig = Struct.new(:issuer, :authorization_endpoint, :token_endpoint, :userinfo_endpoint, :jwks_uri,
                                :end_session_endpoint, keyword_init: true)

  def setup
    @discovered_issuers = []
    discovered = @discovered_issuers
    config = DiscoveredConfig.new(
      issuer: ISSUER,
      authorization_endpoint: "https://accounts.rakomi.com/authorize",
      token_endpoint: "#{ISSUER}/oauth/token",
      userinfo_endpoint: "#{ISSUER}/oauth/userinfo",
      jwks_uri: "#{ISSUER}/.well-known/jwks.json"
    )
    @config_class = ::OpenIDConnect::Discovery::Provider::Config
    @original_discover = @config_class.method(:discover!)
    @config_class.singleton_class.send(:remove_method, :discover!)
    @config_class.define_singleton_method(:discover!) do |issuer, *|
      discovered << issuer
      config
    end
    @strategy_options = { issuer: ISSUER }
  end

  def teardown
    @config_class.singleton_class.send(:remove_method, :discover!)
    @config_class.define_singleton_method(:discover!, @original_discover)
  end

  CLIENT_OPTIONS = { identifier: "client-123", redirect_uri: "https://app.example.com/auth/rakomi/callback" }.freeze

  def app
    build_app(@strategy_options)
  end

  def build_app(strategy_options)
    options = { client_options: CLIENT_OPTIONS.dup }.merge(strategy_options)
    Rack::Builder.new do
      use OmniAuth::Builder do
        provider :rakomi, options
      end
      run ->(_env) { [404, {}, ["not found"]] }
    end
  end

  # OmniAuth::Builder builds its strategies on the first request through it, so any request raises.
  def assert_issuer_refused(strategy_options, pattern)
    request = Rack::MockRequest.new(build_app(strategy_options))
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) { request.get("/") }
    assert_match pattern, error.message
    assert_empty @discovered_issuers
  end

  def test_refuses_a_missing_issuer_when_the_strategy_is_built
    error = assert_raises(OmniAuth::Rakomi::ConfigurationError) do
      OmniAuth::Strategies::Rakomi.new(->(_env) { [404, {}, []] }, client_options: CLIENT_OPTIONS.dup)
    end
    assert_match(/issuer is required/, error.message)
    assert_empty @discovered_issuers
  end

  def authorize_redirect
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_equal 302, last_response.status
    location = URI(last_response.headers["Location"])
    [location, URI.decode_www_form(location.query).to_h]
  end

  def test_strategy_is_registered_as_rakomi
    assert_equal "rakomi", OmniAuth::Strategies::Rakomi.default_options[:name]
    assert_operator OmniAuth::Strategies::Rakomi, :<, OmniAuth::Strategies::OpenIDConnect
  end

  def test_defaults
    options = OmniAuth::Strategies::Rakomi.default_options
    assert_nil options[:issuer]
    assert_nil options[:client_options][:host]
    assert_equal true, options[:discovery]
    assert_equal true, options[:pkce]
    assert_equal "code", options[:response_type]
    assert_equal %i[openid email profile], options[:scope]
  end

  def test_has_no_default_issuer
    refute OmniAuth::Strategies::Rakomi.const_defined?(:DEFAULT_ISSUER)
    assert_issuer_refused({}, /issuer is required and has no default/)
  end

  def test_refuses_nil_and_blank_issuers
    assert_issuer_refused({ issuer: nil }, /issuer is required/)
    assert_issuer_refused({ issuer: "" }, /issuer is required/)
    assert_issuer_refused({ issuer: "   " }, /issuer is required/)
  end

  def test_refuses_a_non_string_issuer
    assert_issuer_refused({ issuer: URI(ISSUER) }, /issuer must be a string/)
  end

  def test_refuses_an_invalid_issuer_url
    assert_issuer_refused({ issuer: "https://api.rakomi.com/t/tn_ x" }, /issuer is not a valid URL/)
  end

  def test_refuses_an_http_issuer_other_than_localhost
    assert_issuer_refused({ issuer: ISSUER.sub("https:", "http:") }, /issuer must be an https URL/)
    assert_issuer_refused({ issuer: "api.rakomi.com/t/tn_x" }, /issuer must be an https URL/)
  end

  def test_refuses_an_issuer_with_query_fragment_or_userinfo
    assert_issuer_refused({ issuer: "#{ISSUER}?x=1" }, /query or fragment/)
    assert_issuer_refused({ issuer: "#{ISSUER}#x" }, /query or fragment/)
    assert_issuer_refused({ issuer: ISSUER.sub("https://", "https://u:p@") }, /user information/)
  end

  def test_accepts_an_http_issuer_on_localhost
    issuer = "http://localhost:3001/t/tn_0123456789abcdef0123456789abcdef"
    @strategy_options = { issuer: issuer }
    authorize_redirect
    assert_equal [issuer], @discovered_issuers
  end

  def assert_failed_with(key)
    assert_equal 302, last_response.status
    assert_equal "/auth/failure", URI(last_response.headers["Location"]).path
    assert_equal key, URI.decode_www_form(URI(last_response.headers["Location"]).query).to_h["message"]
    assert_kind_of OmniAuth::Rakomi::ConfigurationError, last_request.env["omniauth.error"]
  end

  def test_a_setup_phase_without_an_issuer_fails_before_discovery
    @strategy_options = { setup: ->(_env) {} }
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_failed_with "missing_issuer"
    get "/auth/rakomi/callback", { "code" => "c", "state" => "s" }, "rack.session" => { "omniauth.state" => "s" }
    assert_failed_with "missing_issuer"
    get "/auth/rakomi/logout", {}, "rack.session" => {}
    assert_failed_with "missing_issuer"
    assert_empty @discovered_issuers
  end

  def test_a_setup_phase_with_an_invalid_issuer_fails_before_discovery
    @strategy_options = { setup: ->(env) { env["omniauth.strategy"].options[:issuer] = "http://api.rakomi.com" } }
    post "/auth/rakomi", {}, "rack.session" => {}
    assert_failed_with "invalid_issuer"
    assert_empty @discovered_issuers
  end

  def test_other_paths_pass_through_with_a_setup_phase
    @strategy_options = { setup: ->(_env) {} }
    get "/somewhere", {}, "rack.session" => {}
    assert_equal 404, last_response.status
  end

  def test_a_setup_phase_can_set_the_issuer
    @strategy_options = { setup: ->(env) { env["omniauth.strategy"].options[:issuer] = ISSUER } }
    authorize_redirect
    assert_equal [ISSUER], @discovered_issuers
  end

  def test_request_phase_discovers_the_configured_issuer_and_redirects_with_pkce
    location, query = authorize_redirect

    assert_equal [ISSUER], @discovered_issuers
    assert_equal "accounts.rakomi.com", location.host
    assert_equal "/authorize", location.path
    assert_equal "client-123", query["client_id"]
    assert_equal "code", query["response_type"]
    assert_equal "openid email profile", query["scope"]
    assert_equal "https://app.example.com/auth/rakomi/callback", query["redirect_uri"]
    assert_equal "S256", query["code_challenge_method"]
    refute_empty query["code_challenge"].to_s
    refute_empty query["state"].to_s
    refute_empty query["nonce"].to_s
  end

  def test_issuer_can_be_overridden
    @strategy_options = { issuer: "https://id.example.com" }
    authorize_redirect
    assert_equal ["https://id.example.com"], @discovered_issuers
  end
end
