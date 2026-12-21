# frozen_string_literal: true

require "minitest/autorun"
require "json"
require "socket"
require "rakomi"

# A plain-http server on 127.0.0.1 that hands every connection to the block, for tests of the real transport.
class LocalServer
  attr_reader :port, :requests

  def initialize(&handler)
    @server = TCPServer.new("127.0.0.1", 0)
    @port = @server.addr[1]
    @requests = Queue.new
    @thread = Thread.new do
      Thread.current.report_on_exception = false
      loop do
        client = @server.accept
        Thread.new(client) do |socket|
          Thread.current.report_on_exception = false
          head = +""
          head << socket.readpartial(4096) until head.include?("\r\n\r\n")
          @requests << head
          handler.call(socket, head)
        rescue IOError, SystemCallError
          nil
        ensure
          socket.close unless socket.closed?
        end
      end
    end
  end

  def url(path = "/")
    "http://127.0.0.1:#{@port}#{path}"
  end

  def close
    @thread.kill
    @server.close
  end
end

class FakeHTTP
  attr_reader :requested

  def initialize(responses)
    @responses = responses
    @requested = []
  end

  def get(uri)
    @requested << uri.to_s
    @responses.fetch(uri.to_s) { [404, "{}"] }
  end
end

class DiscoverTest < Minitest::Test
  ISSUER = "https://api.rakomi.com/t/tn_0123456789abcdef0123456789abcdef"
  CONFIG_URL = "#{ISSUER}/.well-known/openid-configuration".freeze
  AS_URL = "https://api.rakomi.com/.well-known/oauth-authorization-server/t/tn_0123456789abcdef0123456789abcdef"
  JWKS_URL = "#{ISSUER}/.well-known/jwks.json".freeze

  def configuration(overrides = {})
    {
      "issuer" => ISSUER,
      "authorization_endpoint" => "https://accounts.rakomi.com/authorize",
      "token_endpoint" => "#{ISSUER}/oauth/token",
      "userinfo_endpoint" => "#{ISSUER}/oauth/userinfo",
      "jwks_uri" => JWKS_URL,
      "response_types_supported" => ["code"],
      "subject_types_supported" => ["public"],
      "id_token_signing_alg_values_supported" => ["RS256"]
    }.merge(overrides)
  end

  def jwks
    { "keys" => [{ "kty" => "RSA", "kid" => "k1", "alg" => "RS256", "use" => "sig", "n" => "AQAB", "e" => "AQAB" }] }
  end

  def http(config = configuration, keys = jwks)
    FakeHTTP.new(CONFIG_URL => [200, JSON.generate(config)], JWKS_URL => [200, JSON.generate(keys)])
  end

  def assert_refused(pattern, &block)
    error = assert_raises(Rakomi::DiscoveryError, &block)
    assert_match pattern, error.message
  end

  # A bad issuer argument is a configuration error, raised before any request.
  def assert_issuer_refused(issuer, pattern)
    fake = http
    error = assert_raises(Rakomi::ConfigurationError) { Rakomi.discover(issuer, http: fake) }
    assert_match pattern, error.message
    assert_empty fake.requested
  end

  def test_discovers_configuration_and_keys
    fake = http
    discovery = Rakomi.discover(ISSUER, http: fake)

    assert_equal ISSUER, discovery.issuer
    assert_equal "https://accounts.rakomi.com/authorize", discovery.authorization_endpoint
    assert_equal "#{ISSUER}/oauth/token", discovery.token_endpoint
    assert_equal "#{ISSUER}/oauth/userinfo", discovery.userinfo_endpoint
    assert_equal "k1", discovery.keys.first["kid"]
    assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
  end

  def as_metadata(overrides = {})
    configuration(overrides).reject { |k, _| %w[subject_types_supported id_token_signing_alg_values_supported].include?(k) }
  end

  def test_discovery_uris
    uris = ->(issuer) { Rakomi::Discoverer.discovery_uris(URI(issuer)).map(&:to_s) }
    assert_equal ["https://id.example.com/.well-known/oauth-authorization-server/t/tn_x",
                  "https://id.example.com/t/tn_x/.well-known/openid-configuration"], uris.("https://id.example.com/t/tn_x")
    assert_equal uris.("https://id.example.com/t/tn_x"), uris.("https://id.example.com/t/tn_x/")
    assert_equal ["https://id.example.com:8443/.well-known/oauth-authorization-server",
                  "https://id.example.com:8443/.well-known/openid-configuration"], uris.("https://id.example.com:8443")
  end

  def test_uses_authorization_server_metadata_first
    fake = FakeHTTP.new(AS_URL => [200, JSON.generate(as_metadata)], CONFIG_URL => [200, JSON.generate(configuration)],
                        JWKS_URL => [200, JSON.generate(jwks)])
    discovery = Rakomi.discover(ISSUER, http: fake)
    assert_equal ISSUER, discovery.issuer
    assert_equal [AS_URL, JWKS_URL], fake.requested
  end

  def test_authorization_server_metadata_needs_its_required_fields
    fake = FakeHTTP.new(AS_URL => [200, JSON.generate(as_metadata.except("response_types_supported"))],
                        CONFIG_URL => [200, JSON.generate(configuration)])
    assert_refused(/oauth-authorization-server lacks response_types_supported/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL], fake.requested
  end

  def test_falls_back_to_openid_configuration_after_a_failure
    [[500, "{}"], [200, "<html>"], [200, "[]"]].each do |failure|
      fake = FakeHTTP.new(AS_URL => failure, CONFIG_URL => [200, JSON.generate(configuration)],
                          JWKS_URL => [200, JSON.generate(jwks)])
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
    end
  end

  def test_falls_back_to_openid_configuration_after_a_transport_failure
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
    def fake.get(uri)
      raise Rakomi::DiscoveryError, "timed out fetching #{uri}" if uri.to_s == AS_URL

      super
    end
    assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
  end

  def test_metadata_of_another_issuer_stops_discovery
    ["https://api.rakomi.com", "#{ISSUER}/"].each do |other|
      fake = FakeHTTP.new(AS_URL => [200, JSON.generate(as_metadata("issuer" => other))],
                          CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
      assert_refused(/oauth-authorization-server names issuer/) { Rakomi.discover(ISSUER, http: fake) }
      assert_equal [AS_URL], fake.requested
    end
  end

  def test_reports_the_last_failure_other_than_not_found
    assert_refused(/answered HTTP 503/) { Rakomi.discover(ISSUER, http: FakeHTTP.new(AS_URL => [503, ""])) }
  end

  def test_no_discovery_document
    fake = FakeHTTP.new({})
    assert_refused(/no discovery document found/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_has_no_default_issuer
    refute Rakomi.const_defined?(:DEFAULT_ISSUER)
    fake = http
    assert_raises(ArgumentError) { Rakomi.discover(http: fake) }
    assert_empty fake.requested
  end

  def test_refuses_nil_issuer_before_any_request
    assert_issuer_refused(nil, /issuer is required and has no default/)
  end

  def test_refuses_blank_issuer_before_any_request
    assert_issuer_refused("", /issuer is required and has no default/)
    assert_issuer_refused("  ", /issuer is required and has no default/)
  end

  def test_refuses_non_string_issuer
    assert_issuer_refused(URI(ISSUER), /issuer must be a string/)
  end

  def test_refuses_invalid_issuer_url
    assert_issuer_refused("https://api.rakomi.com/t/tn_ x", /issuer is not a valid URL/)
  end

  def test_configuration_error_is_a_rakomi_error
    assert_operator Rakomi::ConfigurationError, :<, Rakomi::Error
    refute_operator Rakomi::ConfigurationError, :<, Rakomi::DiscoveryError
  end

  def test_issuer_with_path_keeps_the_path
    issuer = "https://id.example.com/tenant"
    fake = FakeHTTP.new(
      "#{issuer}/.well-known/openid-configuration" => [200, JSON.generate(configuration(
        "issuer" => issuer, "token_endpoint" => "https://id.example.com/token",
        "userinfo_endpoint" => "https://id.example.com/userinfo", "jwks_uri" => "https://id.example.com/jwks.json"
      ))],
      "https://id.example.com/jwks.json" => [200, JSON.generate(jwks)]
    )
    assert_equal issuer, Rakomi.discover(issuer, http: fake).issuer
  end

  def test_refuses_http_issuer
    assert_issuer_refused(ISSUER.sub("https:", "http:"), /issuer must be an https URL/)
  end

  def test_refuses_http_issuer_on_a_host_that_only_looks_local
    %w[http://localhost.example.com http://127.0.0.2 http://0.0.0.0 http://[::2] http://localhost@example.com
       ftp://localhost].each do |issuer|
      fake = http
      assert_raises(Rakomi::ConfigurationError, issuer) { Rakomi.discover(issuer, http: fake) }
      assert_empty fake.requested, issuer
    end
  end

  def test_accepts_http_issuer_on_a_loopback_host
    %w[http://localhost:3001 http://127.0.0.1:3001 http://[::1]:3001 http://LOCALHOST:3001].each do |base|
      issuer = "#{base}/t/tn_x"
      jwks_url = "#{base}/.well-known/jwks.json"
      fake = FakeHTTP.new(
        "#{base}/t/tn_x/.well-known/openid-configuration" =>
          [200, JSON.generate(configuration("issuer" => issuer, "jwks_uri" => jwks_url,
                                            "token_endpoint" => "#{base}/oauth/token",
                                            "userinfo_endpoint" => "#{base}/oauth/userinfo"))],
        jwks_url => [200, JSON.generate(jwks)]
      )
      assert_equal issuer, Rakomi.discover(issuer, http: fake).issuer
    end
  end

  def test_refuses_issuer_with_query
    assert_issuer_refused("#{ISSUER}?x=1", /query or fragment/)
  end

  def test_refuses_issuer_with_fragment
    assert_issuer_refused("#{ISSUER}#x", /query or fragment/)
  end

  def test_refuses_issuer_with_userinfo
    assert_issuer_refused(ISSUER.sub("https://", "https://u:p@"), /user information/)
  end

  def test_refuses_a_document_of_another_issuer_on_the_same_host
    config = configuration("issuer" => "https://api.rakomi.com")
    assert_refused(%r{names issuer "https://api\.rakomi\.com", expected}) do
      Rakomi.discover(ISSUER, http: http(config))
    end
  end

  def test_refuses_issuer_mismatch
    config = configuration("issuer" => "https://evil.example.com")
    assert_refused(/expected "#{Regexp.escape(ISSUER)}"/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_trailing_slash_is_not_the_same_issuer
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
    assert_refused(/names issuer/) { Rakomi.discover("#{ISSUER}/", http: fake) }
  end

  def test_refuses_missing_required_field
    config = configuration
    config.delete("jwks_uri")
    config.delete("subject_types_supported")
    assert_refused(/lacks jwks_uri, subject_types_supported/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_refuses_http_jwks_uri
    config = configuration("jwks_uri" => "http://api.rakomi.com/.well-known/jwks.json")
    assert_refused(/jwks_uri must be an https URL/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_refuses_http_endpoint
    config = configuration("token_endpoint" => "http://api.rakomi.com/oauth/token")
    assert_refused(/token_endpoint must be an https URL/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_refuses_non_200
    fake = FakeHTTP.new(CONFIG_URL => [302, ""])
    assert_refused(/answered HTTP 302/) { Rakomi.discover(ISSUER, http: fake) }
  end

  def test_refuses_invalid_json
    fake = FakeHTTP.new(CONFIG_URL => [200, "<html>"])
    assert_refused(/not valid JSON/) { Rakomi.discover(ISSUER, http: fake) }
  end

  def test_refuses_non_object_json
    fake = FakeHTTP.new(CONFIG_URL => [200, "[]"])
    assert_refused(/not a JSON object/) { Rakomi.discover(ISSUER, http: fake) }
  end

  def test_refuses_empty_jwks
    assert_refused(/jwks has no keys/) { Rakomi.discover(ISSUER, http: http(configuration, { "keys" => [] })) }
  end

  def test_refuses_a_key_set_where_a_key_carries_a_private_member
    %w[d p q dp dq qi oth k].each do |member|
      jwks = { "keys" => [{ "kty" => "RSA", "kid" => "a", "n" => "AQAB", "e" => "AQAB" },
                          { "kty" => "RSA", "kid" => "b", "n" => "AQAB", "e" => "AQAB", member => "AQAB" }] }
      error = assert_raises(Rakomi::DiscoveryError, member) { Rakomi.discover(ISSUER, http: http(configuration, jwks)) }
      assert_equal "discovery/invalid_document", error.code
      assert_match(/private member/, error.message)
      refute_includes error.message, "AQAB"
    end
  end

  def test_accepts_a_key_set_of_public_keys_only
    jwks = { "keys" => [{ "kty" => "RSA", "kid" => "a", "n" => "AQAB", "e" => "AQAB" }] }
    assert_equal jwks, Rakomi.discover(ISSUER, http: http(configuration, jwks)).jwks
  end

  def test_refuses_jwks_without_keys_array
    assert_refused(/no keys array/) { Rakomi.discover(ISSUER, http: http(configuration, { "keys" => "x" })) }
  end

  def as_fake(as_document, config = configuration)
    as_body = as_document.is_a?(String) ? as_document : JSON.generate(as_document)
    FakeHTTP.new(AS_URL => [200, as_body], CONFIG_URL => [200, JSON.generate(config)],
                 JWKS_URL => [200, JSON.generate(jwks)])
  end

  def assert_stops_at_authorization_server(as_document, pattern)
    fake = as_fake(as_document)
    assert_refused(pattern) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL], fake.requested
  end

  def test_a_document_that_is_not_a_json_object_moves_on
    ["[]", "\"x\"", "1", "null", "true"].each do |body|
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body
    end
  end

  def test_two_documents_that_are_not_json_objects_fail
    fake = FakeHTTP.new(AS_URL => [200, "[]"], CONFIG_URL => [200, "[1]"])
    assert_refused(/openid-configuration at .* is not a JSON object/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_two_unparseable_documents_fail
    fake = FakeHTTP.new(AS_URL => [200, "<html>"], CONFIG_URL => [200, "{"])
    assert_refused(/openid-configuration at .* is not valid JSON/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_a_deeply_nested_document_moves_on
    fake = as_fake("#{"[" * 200}#{"]" * 200}")
    assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
  end

  def nested_object(depth)
    %({"issuer":#{JSON.generate(ISSUER)},"a":#{"[" * depth}#{"]" * depth}})
  end

  # The root is a JSON object, so the document was received; the parser refusing it for its depth stops
  # discovery as any failed check does.
  def test_an_object_nested_too_deep_stops_discovery
    [nested_object(200), " \r\n\t#{nested_object(200)}", nested_object(100_000),
     %({"a":#{"[" * 200}#{"]" * 199}})].each do |body|
      assert_stops_at_authorization_server(body, /oauth-authorization-server at .* is nested too deep/)
    end
  end

  # The depth limit is 100 (JSON's max_nesting): the object itself and 99 arrays in it are read, one more stops.
  # Brackets inside strings do not count, and the scan runs before parsing, so a malformed rest still stops.
  def test_the_depth_limit_is_100_counted_outside_strings
    at_limit = JSON.generate(as_metadata).sub(/\}\z/) { %(,"a":#{"[" * 99}#{"]" * 99},"s":"#{"[{" * 300}"}) }
    fake = as_fake(at_limit)
    assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
    assert_equal [AS_URL, JWKS_URL], fake.requested

    assert_stops_at_authorization_server(at_limit.sub('"a":[', '"a":[['), /nested too deep/)
    assert_stops_at_authorization_server(%({"a":#{"{\"b\":" * 100}), /nested too deep/)
  end

  # The depth count never goes below zero: closing brackets before the opening ones cannot hide depth.
  def test_extra_closing_brackets_cannot_hide_depth
    [%({}#{"}" * 200}#{"[" * 101}), %({#{"]" * 200}#{"[" * 101}), %({"a":1#{"}]" * 300}#{"{\"b\":" * 101})].each do |body|
      assert_stops_at_authorization_server(body, /nested too deep/)
    end
  end

  def test_a_deep_object_that_is_not_valid_utf8_moves_on
    body = +"{\"x\":\"\xFF\",\"a\":#{"[" * 200}"
    fake = as_fake(body)
    assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
    assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
  end

  # The UTF-8 check runs before the scan: a body that is not valid UTF-8 moves on even when the scan alone would
  # stop discovery (too deep, unpaired surrogate escape), whichever comes first in the body.
  # Only JSON whitespace (space, tab, line feed, carriage return) may come before the "{" of an object. A body
  # starting with any other space (form feed, vertical tab, NBSP, U+2028, a byte order mark) is not JSON: it moves
  # on, however deep it nests.
  def test_only_json_whitespace_may_come_before_an_object
    ["\f", "\v", "\u00A0", "\u2028", "\u3000", "\uFEFF", "\u0085"].each do |space|
      body = "#{space}#{nested_object(200)}"
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body[0].inspect
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body[0].inspect
    end
    assert_stops_at_authorization_server(" \t\n\r#{nested_object(200)}", /nested too deep/)
  end

  def test_the_utf8_check_runs_before_the_scan
    [+"{\"a\":\"\\ud800\",\"x\":\"\xFF\"}", +"{\"x\":\"\xFF\",\"a\":\"\\udc00\"}",
     +"{\"a\":#{"[" * 200}\"\xC3\"", +"\xFF{\"a\":#{"[" * 200}"].each do |body|
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body.inspect
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body.inspect
    end
  end
  
  def test_an_object_with_an_unpaired_surrogate_escape_stops_discovery
    [%({"a":"\\ud800"}), %({"a":"\\uDBFF"}), %({"a":"\\udc00"}), %({"\\ud800":1}), %({"a":"x\\ud800y"}),
     %({"a":"\\ud800\\u0041"}), %({"a":"\\udc00\\ud800"}), %({"a":"\\ud800\\ud800"}), %({"a":"\\ud800),
     %( \n{"a":"\\ud800x"), %({"a":"\\\\\\ud800"}), %({"issuer":#{JSON.generate(ISSUER)},"a":["\\ud800"]})].each do |body|
      assert_stops_at_authorization_server(body, /oauth-authorization-server at .* holds an unpaired surrogate escape/)
    end
  end

  def test_paired_surrogates_and_an_escaped_backslash_u_are_read
    body = JSON.generate(as_metadata).sub(/\}\z/) { %(,"emoji":"\\ud83d\\ude00","\\uDBFF\\uDFFF":1,"text":"\\\\ud800"}) }
    fake = as_fake(body)
    discovery = Rakomi.discover(ISSUER, http: fake)
    assert_equal "\u{1F600}", discovery.configuration["emoji"]
    assert_equal "\\ud800", discovery.configuration["text"]
    assert_equal 1, discovery.configuration["\u{10FFFF}"]
    assert_equal [AS_URL, JWKS_URL], fake.requested
  end

  def test_an_array_with_an_unpaired_surrogate_escape_moves_on
    ['["\\ud800"]', ' [{"a":"\\udc00"}]', '"\\ud800"'].each do |body|
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body
    end
  end

  def test_a_jwks_with_an_unpaired_surrogate_escape_stops_discovery
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, '{"keys":"\\ud800"}'])
    assert_refused(/jwks holds an unpaired surrogate escape/) { Rakomi.discover(ISSUER, http: fake) }
  end

  # A lone surrogate that reaches a message as UTF-8 bytes (it cannot come from a document any more) is escaped
  # byte by byte.
  def test_escaping_covers_a_lone_surrogate
    lone = (+"\xED\xA0\x80").force_encoding(Encoding::UTF_8)
    refute_predicate lone, :valid_encoding?
    error = assert_raises(Rakomi::ConfigurationError) { Rakomi.discover("#{ISSUER}#{lone}", http: http) }
    assert_includes error.message, '\xED\xA0\x80'
    assert_predicate error.message, :valid_encoding?
  end

  def test_an_openid_configuration_nested_too_deep_stops_discovery
    fake = FakeHTTP.new(CONFIG_URL => [200, nested_object(200)], JWKS_URL => [200, JSON.generate(jwks)])
    assert_refused(/openid-configuration at .* is nested too deep/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_a_jwks_nested_too_deep_stops_discovery
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, nested_object(200)])
    assert_refused(/jwks is nested too deep/) { Rakomi.discover(ISSUER, http: fake) }
  end

  # JSON has no comments. Ruby's JSON parser reads /* */ and // comments, so a document holding one, before,
  # inside or after the object, is refused as not valid JSON and the next URL is tried, as in the other Rakomi
  # SDKs. A "/" inside a string is no comment.
  def test_a_document_with_a_comment_is_not_valid_json_and_moves_on
    metadata = JSON.generate(as_metadata)
    [metadata.sub("{", "{/* c */"), metadata.sub("{", "{// c\n"), "/* c */#{metadata}", "// c\n#{metadata}",
     "#{metadata}/* c */", "#{metadata}\n// c", metadata.sub(",", ",/*\"*/"),
     %({/* " */"a":#{"[" * 200}"}), metadata.sub(",", " / ,")].each do |body|
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body
    end
    fake = FakeHTTP.new(AS_URL => [200, "{}/**/"], CONFIG_URL => [200, "[]//"])
    assert_refused(/openid-configuration at .* is not valid JSON/) { Rakomi.discover(ISSUER, http: fake) }

    body = JSON.generate(as_metadata("note" => "/* not a comment */ // nor this"))
    fake = as_fake(body)
    assert_equal "/* not a comment */ // nor this", Rakomi.discover(ISSUER, http: fake).configuration["note"]
    assert_equal [AS_URL, JWKS_URL], fake.requested
  end

  # A comment does not hide the depth or an unpaired surrogate escape of a document that starts as an object.
  def test_a_comment_does_not_hide_what_stops_discovery
    assert_stops_at_authorization_server(%({/* c */"a":#{"[" * 200}), /nested too deep/)
    assert_stops_at_authorization_server(%({"a":#{"[" * 200}/* c */), /nested too deep/)
    assert_stops_at_authorization_server(%({// c\n"a":"\\ud800"}), /unpaired surrogate escape/)
  end

  def test_malformed_json_starting_as_an_object_moves_on
    ["{", %({"issuer": ), "{]", %({"issuer":#{JSON.generate(ISSUER)}}x)].each do |body|
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body
    end
  end

  def test_an_object_with_a_nul_member_name_is_read
    fake = as_fake(as_metadata("\u0000" => 1, "a\u0000b" => "x"))
    discovery = Rakomi.discover(ISSUER, http: fake)
    assert_equal 1, discovery.configuration["\u0000"]
    assert_equal [AS_URL, JWKS_URL], fake.requested

    assert_stops_at_authorization_server(as_metadata("issuer" => "https://evil.example.com", "\u0000" => 1),
                                         /oauth-authorization-server names issuer "https:\/\/evil\.example\.com"/)
    assert_stops_at_authorization_server(as_metadata("a\u0000_endpoint" => 1),
                                         /a\\u0000_endpoint must be a string/)
  end

  def test_a_document_that_is_not_valid_utf8_moves_on
    [+"{\"issuer\":\"\xFF\"}", +"{\"issuer\":\"\xED\xA0\x80\"}", (+"{\"x\":\"\xC3\"}").b].each do |body|
      fake = as_fake(body)
      assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer, body.inspect
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested, body.inspect
    end
    fake = FakeHTTP.new(AS_URL => [200, +"{\"\xFF\":1}"], CONFIG_URL => [200, +"\xFE{}"])
    assert_refused(/openid-configuration at .* is not valid UTF-8/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_an_empty_object_stops_discovery
    assert_stops_at_authorization_server({}, /oauth-authorization-server lacks issuer/)
  end

  def test_a_wrong_typed_field_stops_discovery
    {
      { "issuer" => 1 } => /issuer must be a string/,
      { "issuer" => nil } => /issuer must be a string/,
      { "response_types_supported" => "code" } => /response_types_supported must be an array of strings/,
      { "response_types_supported" => [1] } => /response_types_supported must be an array of strings/,
      { "scopes_supported" => nil } => /scopes_supported must be an array of strings/,
      { "grant_types_supported" => "authorization_code" } => /grant_types_supported must be an array/,
      { "jwks_uri" => 1 } => /jwks_uri must be a string/,
      { "userinfo_endpoint" => nil } => /userinfo_endpoint must be a string/,
      { "registration_endpoint" => {} } => /registration_endpoint must be a string/
    }.each do |overrides, pattern|
      assert_stops_at_authorization_server(as_metadata(overrides), pattern)
    end
  end

  def test_authorization_server_metadata_missing_a_required_field_stops_discovery
    %w[authorization_endpoint token_endpoint jwks_uri response_types_supported].each do |field|
      assert_stops_at_authorization_server(as_metadata.except(field), /oauth-authorization-server lacks #{field}/)
      assert_stops_at_authorization_server(as_metadata(field => field.end_with?("supported") ? [] : ""),
                                           /oauth-authorization-server lacks #{field}/)
    end
  end

  def test_openid_configuration_needs_the_openid_fields
    %w[subject_types_supported id_token_signing_alg_values_supported].each do |field|
      config = configuration.except(field)
      assert_refused(/openid-configuration lacks #{field}/) { Rakomi.discover(ISSUER, http: http(config)) }
    end
  end

  def test_authorization_server_metadata_with_a_non_https_endpoint_stops_discovery
    assert_stops_at_authorization_server(as_metadata("token_endpoint" => "http://api.rakomi.com/oauth/token"),
                                         /token_endpoint must be an https URL/)
  end

  def test_refuses_a_credential_endpoint_or_jwks_uri_on_another_origin
    %w[jwks_uri token_endpoint userinfo_endpoint revocation_endpoint introspection_endpoint
       device_authorization_endpoint backchannel_authentication_endpoint
       pushed_authorization_request_endpoint].each do |field|
      [["https://evil.example.com/x", "host"], ["https://api.rakomi.com:8443/x", "port"]].each do |url, _what|
        assert_refused(/#{field} is not on the origin/) { Rakomi.discover(ISSUER, http: http(configuration(field => url))) }
      end
    end
  end

  def test_browser_endpoints_and_same_origin_endpoints_are_allowed
    config = configuration("authorization_endpoint" => "https://accounts.other.example/authorize",
                           "end_session_endpoint" => "https://accounts.other.example/logout",
                           "revocation_endpoint" => "https://API.rakomi.com:443/oauth/revoke")
    discovery = Rakomi.discover(ISSUER, http: http(config))
    assert_equal "https://accounts.other.example/authorize", discovery.authorization_endpoint
    assert_equal "https://API.rakomi.com:443/oauth/revoke", discovery.revocation_endpoint
  end

  def test_default_ports_are_the_same_origin_in_both_directions
    issuer = "https://api.rakomi.com:443/t/tn_0123456789abcdef0123456789abcdef"
    config = configuration("issuer" => issuer, "token_endpoint" => "https://api.rakomi.com/oauth/token",
                           "revocation_endpoint" => "https://api.rakomi.com:443/oauth/revoke")
    body = [200, JSON.generate(config)]
    documents = [issuer, ISSUER].to_h { |base| ["#{base}/.well-known/openid-configuration", body] }
    discovery = Rakomi.discover(issuer, http: FakeHTTP.new(documents.merge(JWKS_URL => [200, JSON.generate(jwks)])))
    assert_equal "https://api.rakomi.com/oauth/token", discovery.token_endpoint
  end

  def test_refuses_every_http_endpoint
    %w[userinfo_endpoint revocation_endpoint end_session_endpoint introspection_endpoint
       device_authorization_endpoint pushed_authorization_request_endpoint].each do |field|
      config = configuration(field => "http://api.rakomi.com/x")
      assert_refused(/#{field} must be an https URL/) { Rakomi.discover(ISSUER, http: http(config)) }
    end
  end

  def test_refuses_a_document_url_with_user_information_without_showing_it
    %w[jwks_uri token_endpoint end_session_endpoint].each do |field|
      config = configuration(field => "https://user:secret@api.rakomi.com/x")
      error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: http(config)) }
      assert_match(/#{field} must not carry user information/, error.message)
      refute_match(/secret|user:/, error.message)
    end
  end

  def test_refuses_an_unparseable_document_url
    ["https://", "https://api.rakomi.com/a b", "api.rakomi.com/x", "https://a\\b@c/x", ""].each do |url|
      config = configuration("token_endpoint" => url)
      assert_raises(Rakomi::DiscoveryError, url) { Rakomi.discover(ISSUER, http: http(config)) }
    end
  end

  def test_shows_a_long_issuer_cut_and_without_user_information
    other = "https://user:secret@evil.example.com/#{"x" * 200}"
    error = assert_raises(Rakomi::DiscoveryError) do
      Rakomi.discover(ISSUER, http: http(configuration("issuer" => other)))
    end
    assert_match(/names issuer "https:\/\/evil\.example\.com\/x+…", expected/, error.message)
    refute_match(/secret/, error.message)
    assert_operator error.message.length, :<, 300
  end

  # Controls (0x7F, C1 such as NEL and CSI), format characters (bidi controls), line or paragraph separators,
  # unassigned code points (Cn, noncharacters included) and private use characters (Co) from the document or the
  # issuer are written as escapes, never as they are.
  UNSAFE_CHARACTERS = { "\u007F" => '\u007F', "\u0085" => '\u0085', "\u009B" => '\u009B', "\u202E" => '\u202E',
                        "\u2028" => '\u2028', "\u2029" => '\u2029', "\u0000" => '\u0000', "\e" => '\u001B',
                        "\u200F" => '\u200F', "\u{E0001}" => '\u{E0001}', "\u0378" => '\u0378',
                        "\uFFFF" => '\uFFFF', "\u{50000}" => '\u{50000}', "\uE000" => '\uE000',
                        "\u{F0000}" => '\u{F0000}', "\u{10FFFD}" => '\u{10FFFD}' }.freeze

  def assert_escaped(message, raw, escaped)
    refute_includes message, raw, escaped
    assert_includes message, escaped
  end

  def test_escapes_unsafe_characters_of_a_document_issuer
    UNSAFE_CHARACTERS.each do |raw, escaped|
      fake = as_fake(as_metadata("issuer" => "https://evil.example.com/a#{raw}b"))
      error = assert_raises(Rakomi::DiscoveryError, escaped) { Rakomi.discover(ISSUER, http: fake) }
      assert_escaped error.message, raw, escaped
      assert_includes error.message, %("https://evil.example.com/a#{escaped}b")
      assert_equal [AS_URL], fake.requested
    end
  end

  def test_escapes_unsafe_characters_of_a_document_field_name
    UNSAFE_CHARACTERS.each do |raw, escaped|
      fake = as_fake(as_metadata("a#{raw}_endpoint" => 1))
      error = assert_raises(Rakomi::DiscoveryError, escaped) { Rakomi.discover(ISSUER, http: fake) }
      assert_escaped error.message, raw, escaped
      assert_match(/a#{Regexp.escape(escaped)}_endpoint must be a string/, error.message)
    end
  end

  # A member name is cut to 80 characters like any other value from the document, then escaped.
  def test_a_long_field_name_is_cut_and_escaped
    name = "#{"\u202E" * 10}#{"a" * 300}_endpoint"
    fake = as_fake(as_metadata(name => 1))
    error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: fake) }
    assert_includes error.message, "#{'\u202E' * 10}#{"a" * 70}… must be a string"
    refute_includes error.message, "\u202E"
    refute_includes error.message, "_endpoint"
  end

  def test_escapes_unsafe_characters_of_the_issuer_passed_in
    UNSAFE_CHARACTERS.each do |raw, escaped|
      fake = http
      error = assert_raises(Rakomi::ConfigurationError, escaped) { Rakomi.discover("#{ISSUER}#{raw}x", http: fake) }
      assert_escaped error.message, raw, escaped
      assert_empty fake.requested
    end
  end

  # The issuer is checked as UTF-8 whatever its encoding: a space or control character hidden in a binary or
  # ISO-8859-1 string is found by the same check as in a UTF-8 one.
  def test_an_issuer_in_another_encoding_is_checked_as_utf8
    ["\xC2\xA0", "\xC2\x85", "\xE2\x80\xA8", "\t"].each do |raw|
      [Encoding::BINARY, Encoding::ISO_8859_1, Encoding::UTF_8].each do |encoding|
        assert_issuer_refused(+"#{ISSUER}#{raw}x".force_encoding(encoding), /issuer is not a valid URL/)
      end
    end
    assert_issuer_refused(+" \t".b, /issuer is required/)
    fake = http
    assert_equal ISSUER, Rakomi.discover(ISSUER.b, http: fake).issuer
  end

  def test_escapes_an_issuer_that_is_not_valid_utf8
    ["#{ISSUER}\xFF".dup.force_encoding(Encoding::UTF_8), "#{ISSUER}\xED\xA0\x80".dup.force_encoding(Encoding::UTF_8),
     "#{ISSUER}\xFF".b, ISSUER.encode(Encoding::UTF_16LE)].each do |issuer|
      fake = http
      error = assert_raises(Rakomi::ConfigurationError, issuer.inspect) { Rakomi.discover(issuer, http: fake) }
      assert_match(/issuer is not a valid URL/, error.message)
      assert_predicate error.message, :valid_encoding?
      assert_empty fake.requested
    end
    error = assert_raises(Rakomi::ConfigurationError) do
      Rakomi.discover("#{ISSUER}\xED\xA0\x80".dup.force_encoding(Encoding::UTF_8), http: http)
    end
    assert_includes error.message, '\xED\xA0\x80'
  end

  def test_a_quote_or_backslash_cannot_end_the_quoted_issuer
    fake = as_fake(as_metadata("issuer" => %(https://evil.example.com/"\\x)))
    error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: fake) }
    assert_includes error.message, %("https://evil.example.com/\\"\\\\x")
  end

  def test_a_redirect_is_not_followed
    fake = FakeHTTP.new(AS_URL => [302, ""], CONFIG_URL => [301, ""])
    assert_refused(/answered HTTP 301/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_running_out_of_time_stops_discovery
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
    def fake.get(uri)
      answer = super
      sleep 0.05
      answer
    end
    assert_refused(/timed out/) { Rakomi.discover(ISSUER, timeout: 0.02, http: fake) }
    assert_equal [AS_URL], fake.requested
  end

  # Moves Rakomi::Deadline's clock on by `skip` seconds whenever the transport is asked for `skip_on`, so the
  # deadline passes while the request itself returns normally (or, for an answer of :raise, fails with IOError).
  def with_clock_skipping_on(fake, skip_on, skip)
    offset = 0
    clock = Rakomi::Deadline.method(:now)
    Rakomi::Deadline.singleton_class.send(:remove_method, :now)
    Rakomi::Deadline.define_singleton_method(:now) { clock.call + offset }
    fake.define_singleton_method(:get) do |uri|
      offset += skip if uri.to_s == skip_on
      answer = super(uri)
      raise IOError, "down: #{uri}" if answer == :raise

      answer
    end
    yield
  ensure
    Rakomi::Deadline.singleton_class.send(:remove_method, :now)
    Rakomi::Deadline.define_singleton_method(:now, clock)
  end

  # The deadline passes while a request returns normally with a failure (a status other than 200, a body over
  # 1 MiB, a body that is not JSON): discovery stops with the timeout error, it never moves on to the next URL
  # nor reports that failure.
  def test_a_deadline_passed_during_a_failed_request_is_a_timeout
    big = "{" + (" " * Rakomi::HTTPClient::MAX_BODY_BYTES) + "}"
    [[500, "{}"], [200, big], [200, "not json"], [200, "[]"]].each do |answer|
      fake = FakeHTTP.new(AS_URL => answer, CONFIG_URL => [200, JSON.generate(configuration)],
                          JWKS_URL => [200, JSON.generate(jwks)])
      with_clock_skipping_on(fake, AS_URL, 11) do
        error = assert_raises(Rakomi.const_get(:DeadlineExceeded), answer.first.to_s) { Rakomi.discover(ISSUER, http: fake) }
        assert_equal "discovery timed out after 10 s", error.message
        assert_nil error.cause
      end
      assert_equal [AS_URL], fake.requested
    end
  end

  # The same on the last discovery URL: the timeout error, not the last failure nor "no discovery document".
  def test_a_deadline_passed_during_the_last_failed_request_is_a_timeout
    [[500, "{}"], [404, "{}"], [200, "not json"]].each do |answer|
      fake = FakeHTTP.new(AS_URL => [500, "{}"], CONFIG_URL => answer)
      with_clock_skipping_on(fake, CONFIG_URL, 11) do
        error = assert_raises(Rakomi.const_get(:DeadlineExceeded), answer.first.to_s) { Rakomi.discover(ISSUER, http: fake) }
        assert_equal "discovery timed out after 10 s", error.message
        assert_nil error.cause
      end
      assert_equal [AS_URL, CONFIG_URL], fake.requested
    end
  end

  # The same for the jwks_uri: a JWKS request that fails after the time ran out is the timeout error.
  def test_a_deadline_passed_during_a_failed_jwks_request_is_a_timeout
    big = "{" + (" " * Rakomi::HTTPClient::MAX_BODY_BYTES) + "}"
    [[404, "{}"], [503, "{}"], [200, big], [200, "not json"], [200, "{}"], [200, '{"keys":[]}']].each do |answer|
      fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => answer)
      with_clock_skipping_on(fake, JWKS_URL, 11) do
        error = assert_raises(Rakomi.const_get(:DeadlineExceeded), answer.first.to_s) { Rakomi.discover(ISSUER, http: fake) }
        assert_equal "discovery timed out after 10 s", error.message
        assert_nil error.cause
      end
      assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
    end
    # A transport error after the time ran out.
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => :raise)
    with_clock_skipping_on(fake, JWKS_URL, 11) do
      error = assert_raises(Rakomi.const_get(:DeadlineExceeded)) { Rakomi.discover(ISSUER, http: fake) }
      assert_equal "discovery timed out after 10 s", error.message
      assert_nil error.cause
    end
  end

  # The caller's own transport gets the same deadline as the built-in one: a hanging get is abandoned.
  def test_a_callers_transport_is_bound_by_the_deadline
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [200, JSON.generate(jwks)])
    def fake.get(uri)
      super
      sleep 5
    end
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_refused(/timed out after 0.2 s/) { Rakomi.discover(ISSUER, timeout: 0.2, http: fake) }
    assert_operator Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, :<, 1.0
    assert_equal [AS_URL], fake.requested
  end

  def test_a_body_over_1_mib_from_a_callers_transport_is_refused
    big = JSON.generate(configuration("padding" => "x" * Rakomi::HTTPClient::MAX_BODY_BYTES))
    fake = FakeHTTP.new(AS_URL => [200, big], CONFIG_URL => [200, big])
    assert_refused(/openid-configuration at .* exceeds 1048576 bytes/) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal [AS_URL, CONFIG_URL], fake.requested
  end

  def test_a_body_over_1_mib_moves_on_to_the_next_url
    big = JSON.generate(as_metadata("padding" => "é" * (Rakomi::HTTPClient::MAX_BODY_BYTES / 2)))
    fake = FakeHTTP.new(AS_URL => [200, big], CONFIG_URL => [200, JSON.generate(configuration)],
                        JWKS_URL => [200, JSON.generate(jwks)])
    assert_equal ISSUER, Rakomi.discover(ISSUER, http: fake).issuer
    assert_equal [AS_URL, CONFIG_URL, JWKS_URL], fake.requested
  end

  def test_a_jwks_over_1_mib_is_refused
    keys = { "keys" => [jwks["keys"].first.merge("n" => "A" * Rakomi::HTTPClient::MAX_BODY_BYTES)] }
    assert_refused(/\Ajwks exceeds 1048576 bytes\z/) { Rakomi.discover(ISSUER, http: http(configuration, keys)) }
  end

  # An error of the caller's transport may quote the URL, its authority or its host (and anything a document
  # put in them): its text never reaches the message, even escaped, and it is never kept as the cause.
  def assert_no_part_of_the_url(error, url)
    uri = URI.parse(url)
    [url, uri.host, "#{uri.host}:#{uri.port}", uri.path, "secret", "\\u202E", "\u202E"].each do |part|
      refute_includes error.message, part
    end
    assert_nil error.cause
  end

  def test_a_caller_transport_error_never_reaches_the_message
    config = JSON.generate(configuration)
    caller_error = Class.new(StandardError) { def self.name = "CallerTransportError" }
    [Rakomi::DiscoveryError, caller_error, Rakomi.const_get(:DeadlineExceeded)].each do |error_class|
      transport = Object.new
      transport.define_singleton_method(:get) do |uri|
        raise error_class, "cannot reach #{uri} (#{uri.host}:#{uri.port}) secret\u202E" unless uri.to_s == CONFIG_URL

        [200, config]
      end
      error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: transport) }
      assert_equal "jwks: request failed: #{error_class.name}", error.message
      assert_no_part_of_the_url(error, JWKS_URL)

      transport.define_singleton_method(:get) { |uri| raise error_class, "down: #{uri} secret\u202E" }
      error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: transport) }
      assert_match(/openid-configuration at .*: request failed: #{error_class.name}\z/, error.message)
      # The request URL is shown once, by discovery itself; nothing of the caller's text follows it.
      assert_equal 1, error.message.scan("api.rakomi.com").size
      ["down:", "secret", "u202E"].each { |part| refute_includes error.message, part }
      assert_nil error.cause
    end
  end

  # The class name of a caller's error is caller text too: cut to 80 characters ("…" appended) and escaped.
  def test_a_long_class_name_of_a_caller_transport_error_is_cut
    long_name = "#{"E" * 100}\u202E"
    caller_error = Class.new(StandardError)
    caller_error.define_singleton_method(:name) { long_name }
    transport = Object.new
    transport.define_singleton_method(:get) { |_uri| raise caller_error }
    error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: transport) }
    assert error.message.end_with?(": request failed: #{"E" * 80}…"), error.message
    ["\\u202E", "\u202E"].each { |part| refute_includes error.message, part }
    assert_nil error.cause
  end

  def test_a_transport_answer_of_the_wrong_shape_is_refused
    [[200, nil], ["200", "{}"], nil].each do |answer|
      fake = FakeHTTP.new(AS_URL => answer, CONFIG_URL => answer)
      assert_refused(/the transport did not return \[Integer, String\]/) { Rakomi.discover(ISSUER, http: fake) }
    end
  end

  def test_refuses_a_non_positive_timeout_before_any_request
    fake = http
    assert_raises(Rakomi::ConfigurationError) { Rakomi.discover(ISSUER, timeout: 0, http: fake) }
    assert_empty fake.requested
  end

  def test_refuses_http_issuer_on_a_name_that_is_not_a_loopback_literal
    %w[http://localhost.:3001 http://localhost. http://::1 http://::1:3001/t/x http://[0:0:0:0:0:0:0:1]:3001
       http://127.1:3001].each do |issuer|
      fake = http
      assert_raises(Rakomi::ConfigurationError, issuer) { Rakomi.discover(issuer, http: fake) }
      assert_empty fake.requested, issuer
    end
  end

  LOOPBACK_LOOKALIKES = %w[127.0.0.1.evil.com 127.0.0.1.evil.com:3001 localhost.evil.com [::ffff:127.0.0.1]
                           [::ffff:127.0.0.1]:3001 [::FFFF:7f00:1]].freeze

  def test_refuses_http_issuer_on_a_loopback_lookalike
    LOOPBACK_LOOKALIKES.each do |host|
      issuer = "http://#{host}/t/tn_x"
      fake = http
      error = assert_raises(Rakomi::ConfigurationError, issuer) { Rakomi.discover(issuer, http: fake) }
      assert_match(/issuer must be an https URL/, error.message, issuer)
      assert_empty fake.requested, issuer
    end
  end

  def test_a_loopback_issuer_refuses_http_on_a_loopback_lookalike
    issuer = "http://127.0.0.1:3001/t/tn_x"
    LOOPBACK_LOOKALIKES.each do |host|
      config = configuration("issuer" => issuer, "jwks_uri" => "http://127.0.0.1:3001/jwks.json",
                             "token_endpoint" => "http://#{host}/oauth/token")
      fake = FakeHTTP.new("#{issuer}/.well-known/openid-configuration" => [200, JSON.generate(config)])
      assert_refused(/token_endpoint must be an https URL/) { Rakomi.discover(issuer, http: fake) }
    end
  end

  def test_a_loopback_issuer_accepts_http_only_on_a_loopback_host
    base = "http://[::1]:3001"
    issuer = "#{base}/t/tn_x"
    loopback = configuration("issuer" => issuer, "jwks_uri" => "#{base}/jwks.json", "token_endpoint" => "#{base}/token",
                             "userinfo_endpoint" => "#{base}/userinfo",
                             "authorization_endpoint" => "http://localhost:3000/authorize")
    fake = FakeHTTP.new("#{issuer}/.well-known/openid-configuration" => [200, JSON.generate(loopback)],
                        "#{base}/jwks.json" => [200, JSON.generate(jwks)])
    assert_equal issuer, Rakomi.discover(issuer, http: fake).issuer

    remote = loopback.merge("userinfo_endpoint" => "http://api.rakomi.com/oauth/userinfo")
    fake = FakeHTTP.new("#{issuer}/.well-known/openid-configuration" => [200, JSON.generate(remote)])
    assert_refused(/userinfo_endpoint must be an https URL/) { Rakomi.discover(issuer, http: fake) }
  end

  def test_an_https_issuer_refuses_http_even_on_a_loopback_host
    config = configuration("userinfo_endpoint" => "http://localhost:3001/oauth/userinfo")
    assert_refused(/userinfo_endpoint must be an https URL/) { Rakomi.discover(ISSUER, http: http(config)) }
  end

  def test_a_failed_jwks_names_no_document_url
    fake = FakeHTTP.new(CONFIG_URL => [200, JSON.generate(configuration)], JWKS_URL => [500, ""])
    error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(ISSUER, http: fake) }
    assert_equal "jwks answered HTTP 500", error.message
  end

  def test_results_are_frozen
    discovery = Rakomi.discover(ISSUER, http: http(configuration("extra" => { "list" => [{ "x" => "y" }] })))
    assert_predicate discovery, :frozen?
    assert_predicate discovery.configuration, :frozen?
    assert_predicate discovery.jwks, :frozen?
  end

  # A Discovery is shared (omniauth-rakomi keeps one per issuer for every request): none of its parts can change.
  def test_results_are_frozen_through_and_through
    discovery = Rakomi.discover(ISSUER, http: http(configuration("extra" => { "list" => [{ "x" => "y" }] })))
    assert_raises(FrozenError) { discovery.jwks = {} }
    assert_raises(FrozenError) { discovery.keys << {} }
    assert_raises(FrozenError) { discovery.keys.first["kid"] = "k2" }
    assert_raises(FrozenError) { discovery.keys.first["kid"] << "x" }
    assert_raises(FrozenError) { discovery.configuration["response_types_supported"] << "token" }
    assert_raises(FrozenError) { discovery.issuer << "x" }
    assert_raises(FrozenError) { discovery.configuration["extra"]["list"].first["x"] << "z" }
    assert_equal "k1", discovery.keys.first["kid"]
  end
end

class HTTPClientTest < Minitest::Test
  def test_refuses_non_https_before_connecting
    %w[http://api.rakomi.com/x http://localhost.example.com/x http://127.0.0.2/x].each do |url|
      called = false
      with_net_http_start(->(*_args, **_kwargs) { called = true }) do
        error = assert_raises(Rakomi::DiscoveryError) { Rakomi::HTTPClient.new.get(URI(url)) }
        assert_match(/non-https/, error.message)
      end
      refute called, url
    end
  end

  def test_permits_plain_http_only_on_a_loopback_host
    %w[http://localhost:3001/x http://127.0.0.1/x http://[::1]:3001/x https://api.rakomi.com/x].each do |url|
      assert Rakomi::HTTPClient.permitted?(URI(url)), url
    end
    %w[http://api.rakomi.com/x http://localhost.example.com/x http://127.0.0.2/x http://[::2]/x ftp://localhost/x
       https:/x http://127.0.0.1.evil.com/x http://[::ffff:127.0.0.1]/x http://[::ffff:127.0.0.1]:3001/x].each do |url|
      refute Rakomi::HTTPClient.permitted?(URI(url)), url
    end
  end

  def test_connects_without_tls_to_a_loopback_host
    seen = nil
    capture = lambda do |host, port, **options|
      seen = [host, port, options]
      raise Net::ReadTimeout
    end
    with_net_http_start(capture) do
      assert_raises(Rakomi::DiscoveryError) { Rakomi::HTTPClient.new.get(URI("http://[::1]:3001/x")) }
    end
    assert_equal "::1", seen[0]
    assert_equal 3001, seen[1]
    assert_equal false, seen[2][:use_ssl]
    refute seen[2].key?(:verify_mode)
  end

  def test_wraps_timeouts
    client = Rakomi::HTTPClient.new
    raise_timeout = ->(*_args, **_kwargs) { raise Net::OpenTimeout }
    with_net_http_start(raise_timeout) do
      error = assert_raises(Rakomi::DiscoveryError) { client.get(URI("https://api.rakomi.com/x")) }
      assert_match(/timed out/, error.message)
    end
  end

  def test_passes_the_time_left_and_peer_verification
    seen = nil
    capture = lambda do |_host, _port, **options|
      seen = options
      raise Net::ReadTimeout
    end
    with_net_http_start(capture) do
      assert_raises(Rakomi::DiscoveryError) do
        Rakomi::HTTPClient.new(deadline: Rakomi::Deadline.new(3)).get(URI("https://api.rakomi.com/x"))
      end
    end
    assert_equal true, seen[:use_ssl]
    assert_equal OpenSSL::SSL::VERIFY_PEER, seen[:verify_mode]
    %i[open_timeout read_timeout write_timeout ssl_timeout].each do |key|
      assert_operator seen[key], :<=, 3, key
      assert_operator seen[key], :>, 2, key
    end
  end

  def test_a_timeout_after_the_deadline_is_a_timeout
    deadline = Rakomi::Deadline.new(0.01)
    sleep 0.02
    with_net_http_start(->(*_args, **_kwargs) { raise "must not connect" }) do
      error = assert_raises(Rakomi::DiscoveryError) do
        Rakomi::HTTPClient.new(deadline: deadline).get(URI("https://api.rakomi.com/x"))
      end
      assert_match(/timed out/, error.message)
    end
  end

  OPEN_TIMEOUT_TEXT = "Failed to open TCP connection to api.rakomi.com:443 (execution expired)"

  def assert_no_cause_and_no_host(error)
    assert_nil error.cause
    ["api.rakomi.com", ":443"].each { |part| refute_includes error.message, part }
  end

  # The worker wins the race: its connect times out just as the deadline passes. The timeout error it raises
  # keeps no Net::OpenTimeout (whose text names host:port) as its cause.
  def test_a_timeout_raised_by_the_worker_keeps_no_cause
    deadline = Rakomi::Deadline.new(5)
    expire = lambda do |*_args, **_kwargs|
      deadline.instance_variable_set(:@at, Rakomi::Deadline.now - 1)
      raise Net::OpenTimeout, OPEN_TIMEOUT_TEXT
    end
    with_net_http_start(expire) do
      error = assert_raises(Rakomi.const_get(:DeadlineExceeded)) do
        Rakomi::HTTPClient.new(deadline: deadline).get(URI("https://api.rakomi.com/x"))
      end
      assert_match(/\Adiscovery timed out after 5 s\z/, error.message)
      assert_no_cause_and_no_host(error)
    end
  end

  # The waiting thread wins the race; it may itself be inside a rescue of the caller's, whose error is not kept.
  def test_a_timeout_raised_by_the_waiting_thread_keeps_no_cause
    with_net_http_start(->(*_args, **_kwargs) { sleep 5 }) do
      begin
        raise Net::OpenTimeout, OPEN_TIMEOUT_TEXT
      rescue Net::OpenTimeout
        error = assert_raises(Rakomi.const_get(:DeadlineExceeded)) do
          Rakomi::HTTPClient.new(deadline: Rakomi::Deadline.new(0.05)).get(URI("https://api.rakomi.com/x"))
        end
      end
      assert_no_cause_and_no_host(error)
    end
  end

  # A connect that times out with time left, or any other wrapped failure, keeps no cause either.
  def test_a_wrapped_transport_failure_keeps_no_cause
    [Net::OpenTimeout.new(OPEN_TIMEOUT_TEXT), SocketError.new("getaddrinfo: api.rakomi.com:443"),
     Errno::ECONNREFUSED.new("connect(2) for \"api.rakomi.com\" port 443")].each do |raised|
      with_net_http_start(->(*_args, **_kwargs) { raise raised }) do
        error = assert_raises(Rakomi::DiscoveryError) { Rakomi::HTTPClient.new.get(URI("https://api.rakomi.com/x")) }
        assert_no_cause_and_no_host(error)
      end
    end
  end

  # Through Rakomi.discover with the built-in transport: neither the timeout nor the last failure keeps a cause.
  def test_discover_with_the_built_in_transport_keeps_no_cause
    with_net_http_start(->(*_args, **_kwargs) { raise Net::OpenTimeout, OPEN_TIMEOUT_TEXT }) do
      error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover("https://api.rakomi.com") }
      assert_equal "openid-configuration at \"https://api.rakomi.com/.well-known/openid-configuration\": request timed out",
                   error.message
      assert_nil error.cause
    end
  end

  def test_refuses_a_non_positive_timeout
    [0, -1, "5", nil].each do |timeout|
      assert_raises(Rakomi::ConfigurationError, timeout.inspect) { Rakomi::Deadline.new(timeout) }
    end
  end

  def test_the_body_cap_holds_while_reading
    response = Object.new
    def response.read_body
      yield "a" * 600_000
      yield "a" * 600_000
      raise "read past the cap"
    end
    http = Object.new
    def http.read_timeout=(_value); end
    client = Rakomi::HTTPClient.new
    error = assert_raises(Rakomi::DiscoveryError) { client.send(:read_body, http, response) }
    assert_match(/exceeds 1048576 bytes/, error.message)
  end

  def test_the_deadline_holds_while_reading
    response = Object.new
    def response.read_body
      yield "{"
      sleep 0.05
      yield "}"
      raise "read past the deadline"
    end
    http = Object.new
    def http.read_timeout=(_value); end
    client = Rakomi::HTTPClient.new(deadline: Rakomi::Deadline.new(0.02))
    error = assert_raises(Rakomi::DiscoveryError) { client.send(:read_body, http, response) }
    assert_match(/timed out/, error.message)
  end

  def elapsed
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end

  # Each read gets an answer before read_timeout, so only a deadline over the whole request can stop it.
  def test_a_server_sending_its_headers_slowly_is_cut_off_at_the_deadline
    server = LocalServer.new do |socket, _head|
      socket.write("HTTP/1.1 200 OK\r\nX-Slow: ")
      60.times do
        socket.write("a")
        sleep 0.05
      end
    end
    client = Rakomi::HTTPClient.new(deadline: Rakomi::Deadline.new(0.3))
    took = elapsed do
      error = assert_raises(Rakomi::DiscoveryError) { client.get(URI(server.url("/x"))) }
      assert_match(/timed out/, error.message)
    end
    assert_operator took, :<, 1.0
  ensure
    server&.close
  end

  def test_a_server_sending_its_body_slowly_is_cut_off_at_the_deadline
    server = LocalServer.new do |socket, _head|
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
      60.times do
        socket.write(" ")
        sleep 0.05
      end
    end
    client = Rakomi::HTTPClient.new(deadline: Rakomi::Deadline.new(0.3))
    took = elapsed do
      assert_raises(Rakomi::DiscoveryError) { client.get(URI(server.url("/x"))) }
    end
    assert_operator took, :<, 1.0
  ensure
    server&.close
  end

  def test_the_deadline_bounds_a_call_that_cannot_be_interrupted
    deadline = Rakomi::Deadline.new(0.2)
    took = elapsed do
      error = assert_raises(Rakomi::DiscoveryError) do
        deadline.run do
          Thread.handle_interrupt(Object => :never) { sleep 2 }
        end
      end
      assert_match(/timed out after 0.2 s/, error.message)
    end
    assert_operator took, :<, 1.0
  end

  def live_workers
    Thread.list.select { |thread| thread.alive? && thread.name == Rakomi::Deadline::WORKER_NAME }
  end

  # A killed worker ends as soon as its blocking call is interrupted; give it a moment, then none may be left.
  def assert_no_worker_survives(threads)
    gone_by = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1.0
    sleep 0.01 while threads.any?(&:alive?) && Process.clock_gettime(Process::CLOCK_MONOTONIC) < gone_by
    assert_empty threads.select(&:alive?)
  end

  # A run inside a run (a caller's transport that bounds itself by its own deadline): when the outer deadline
  # wins, the inner worker, the one holding the socket, is killed too.
  def test_no_worker_survives_when_an_outer_deadline_wins
    outer = Rakomi::Deadline.new(0.2)
    inner = Rakomi::Deadline.new(5)
    workers = Queue.new
    error = assert_raises(Rakomi::DiscoveryError) do
      outer.run do
        workers << Thread.current
        inner.run do
          workers << Thread.current
          sleep 5
        end
      end
    end
    assert_match(/timed out after 0.2 s/, error.message)
    assert_equal 2, workers.size
    assert_no_worker_survives(Array.new(workers.size) { workers.pop })
  end

  def test_no_worker_survives_when_the_caller_is_interrupted
    workers = Queue.new
    caller_error = Class.new(StandardError)
    caller = Thread.new do
      Thread.current.report_on_exception = false
      Rakomi::Deadline.new(5).run do
        workers << Thread.current
        sleep 5
      end
    end
    worker = workers.pop
    sleep 0.01 until caller.stop?
    caller.raise(caller_error, "interrupted")
    assert_raises(caller_error) { caller.join }
    assert_no_worker_survives([worker])

    caller = Thread.new { Rakomi::Deadline.new(5).run { workers << Thread.current && sleep(5) } }
    worker = workers.pop
    caller.kill.join
    assert_no_worker_survives([worker])
  end

  # Holds a thread that has just started another one, before it can keep a reference to it, when the starting
  # thread asks for it with Thread.current[:hold_after_start].
  module HoldAfterStart
    def new(*args, &block)
      started = super
      if Thread.current[:hold_after_start]
        Thread.current[:hold_after_start] = false
        Thread.current[:held] << started
        Kernel.sleep 0.3
      end
      started
    end
  end
  Thread.singleton_class.prepend(HoldAfterStart)

  # The caller interrupted (killed, or raised in like Rack::Timeout does) right after the worker starts, before
  # #run holds it: the worker still does not outlive #run.
  def test_no_worker_survives_an_interrupt_right_after_it_starts
    caller_error = Class.new(StandardError)
    [->(thread) { thread.kill }, ->(thread) { thread.raise(caller_error, "interrupted") }].each do |interrupt|
      held = Queue.new
      caller = Thread.new do
        Thread.current.report_on_exception = false
        Thread.current[:held] = held
        Thread.current[:hold_after_start] = true
        Rakomi::Deadline.new(5).run { sleep 5 }
      rescue caller_error
        nil
      end
      worker = held.pop
      interrupt.call(caller)
      assert caller.join(2), "the caller did not end"
      assert_no_worker_survives([worker])
    end
  end

  # The built-in transport runs each request under the deadline once: one worker per request, none left after
  # the deadline ends discovery.
  def test_the_built_in_transport_runs_each_request_in_one_worker
    before = live_workers
    workers_per_request = Queue.new
    server = LocalServer.new do |socket, _head|
      workers_per_request << (live_workers - before).size
      socket.write("HTTP/1.1 200 OK\r\nX-Slow: ")
      60.times do
        socket.write("a")
        sleep 0.05
      end
    end
    error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover("http://127.0.0.1:#{server.port}", timeout: 0.3) }
    assert_match(/timed out after 0.3 s/, error.message)
    assert_equal [1], Array.new(workers_per_request.size) { workers_per_request.pop }
    assert_no_worker_survives(live_workers - before)
  ensure
    server&.close
  end

  def test_a_callers_transport_runs_in_one_worker_that_does_not_survive
    before = live_workers
    seen = Queue.new
    transport = Object.new
    transport.define_singleton_method(:get) do |_uri|
      seen << Thread.current
      sleep 5
    end
    assert_raises(Rakomi::DiscoveryError) do
      Rakomi.discover("https://api.rakomi.com/t/tn_x", timeout: 0.2, http: transport)
    end
    assert_equal 1, seen.size
    assert_equal Rakomi::Deadline::WORKER_NAME, seen.pop.name
    assert_no_worker_survives(live_workers - before)
  end

  def test_run_returns_the_value_or_raises_what_the_block_raised
    deadline = Rakomi::Deadline.new(5)
    assert_equal 42, deadline.run { 42 }
    error = assert_raises(Rakomi::DiscoveryError) { deadline.run { raise Rakomi::DiscoveryError, "boom" } }
    assert_equal "boom", error.message
  end

  def test_asks_for_an_uncompressed_json_body
    server = LocalServer.new do |socket, _head|
      socket.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
    end
    status, body, headers = Rakomi::HTTPClient.new.get(URI(server.url("/x")))
    assert_equal [200, "{}", "2"], [status, body, headers["content-length"]]
    head = server.requests.pop
    assert_match(/^Accept-Encoding: identity\r$/i, head)
    assert_match(%r{^Accept: application/json\r$}i, head)
  ensure
    server&.close
  end

  def test_a_compressed_body_is_not_inflated
    gzipped = Zlib.gzip("{}")
    server = LocalServer.new do |socket, _head|
      socket.write("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: #{gzipped.bytesize}\r\n" \
                   "Connection: close\r\n\r\n#{gzipped}")
    end
    assert_equal [200, gzipped.b], Rakomi::HTTPClient.new.get(URI(server.url("/x"))).then { |s, b| [s, b.b] }
  ensure
    server&.close
  end

  def test_wraps_protocol_failures
    {
      "garbage\r\n\r\n" => /request failed: Net::HTTPBadResponse/,
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" => /request failed: Net::HTTPBadResponse/,
      "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc" => /request failed: EOFError/
    }.each do |answer, pattern|
      server = LocalServer.new { |socket, _head| socket.write(answer) }
      error = assert_raises(Rakomi::DiscoveryError, answer) { Rakomi::HTTPClient.new.get(URI(server.url("/x"))) }
      assert_match pattern, error.message
    ensure
      server&.close
    end
  end

  def test_wraps_zlib_and_protocol_errors_raised_by_net_http
    [Zlib::DataError.new("x"), Net::ProtocolError.new("x"), Net::HTTPBadResponse.new("x"),
     Net::HTTPHeaderSyntaxError.new("x"), OpenSSL::SSL::SSLError.new("x")].each do |raised|
      with_net_http_start(->(*_args, **_kwargs) { raise raised }) do
        error = assert_raises(Rakomi::DiscoveryError) { Rakomi::HTTPClient.new.get(URI("https://api.rakomi.com/x")) }
        assert_equal "request failed: #{raised.class}", error.message
      end
    end
  end

  # One deadline for the whole Rakomi.discover call: the slow first document uses it up, the second discovery
  # URL is never tried.
  def test_the_whole_discover_call_takes_at_most_the_timeout
    server = LocalServer.new do |socket, _head|
      socket.write("HTTP/1.1 200 OK\r\nX-Slow: ")
      60.times do
        socket.write("a")
        sleep 0.05
      end
    end
    issuer = "http://127.0.0.1:#{server.port}/t/tn_x"
    took = elapsed do
      error = assert_raises(Rakomi::DiscoveryError) { Rakomi.discover(issuer, timeout: 0.4) }
      assert_match(/timed out after 0.4 s/, error.message)
    end
    assert_operator took, :<, 1.2
    assert_equal 1, server.requests.size
    assert_match %r{\AGET /\.well-known/oauth-authorization-server/t/tn_x }, server.requests.pop
  ensure
    server&.close
  end

  private

  def with_net_http_start(replacement)
    original = Net::HTTP.method(:start)
    Net::HTTP.singleton_class.send(:remove_method, :start)
    Net::HTTP.define_singleton_method(:start, &replacement)
    yield
  ensure
    Net::HTTP.singleton_class.send(:remove_method, :start)
    Net::HTTP.define_singleton_method(:start, original)
  end
end
