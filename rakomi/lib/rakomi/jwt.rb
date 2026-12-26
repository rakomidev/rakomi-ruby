# frozen_string_literal: true

require "json"
require "openssl"

module Rakomi
  # Compact JWS decoding and signature checks with OpenSSL. The algorithm is always the key's own `alg`; the token's
  # header only has to name the same one.
  module JWT
    ALGORITHMS = %w[RS256 PS256 ES256].freeze
    MIN_RSA_BITS = 2048
    MIN_RSA_EXPONENT = 65_537 # NIST SP 800-56B Rev. 2, section 6.2
    B64URL = /\A[A-Za-z0-9_-]*\z/

    # A decoded compact JWS: its header and payload as Hashes, the signing input and the raw signature.
    Decoded = Struct.new(:header, :payload, :signing_input, :signature)

    module_function

    # base64url without padding.
    def b64_encode(bytes)
      [bytes].pack("m0").tr("+/", "-_").delete("=")
    end

    def malformed(message = "the token is not a compact JWS")
      TokenError.new(message, code: "token/malformed")
    end

    # Raises Rakomi::TokenError token/malformed unless `token` is three base64url parts whose first two are JSON
    # objects.
    def decode(token)
      raise malformed unless token.is_a?(String) && token.valid_encoding?

      parts = token.split(".", -1)
      raise malformed unless parts.length == 3

      header = json_object(parts[0])
      payload = json_object(parts[1])
      Decoded.new(header, payload, "#{parts[0]}.#{parts[1]}", b64(parts[2]))
    end

    # base64url without padding, decoded strictly: "m0" also refuses unused bits that are set.
    def b64(part)
      raise malformed unless part.match?(B64URL)

      (part.tr("-_", "+/") + ("=" * ((4 - (part.length % 4)) % 4))).unpack1("m0")
    rescue ArgumentError
      raise malformed
    end

    def json_object(part)
      value = JSON.parse(b64(part).force_encoding(Encoding::UTF_8))
      raise malformed unless value.is_a?(Hash)

      value
    rescue JSON::ParserError, EncodingError
      raise malformed
    end

    # A JWK this SDK verifies with: a kid, `use` absent or "sig", an allowed `alg`, and the key type of that alg
    # (RSA of at least 2048 bits with an odd exponent of at least 65537 for RS256 and PS256, EC P-256 for ES256).
    # Returns the OpenSSL key, or nil.
    def signing_key(jwk)
      return nil unless jwk.is_a?(Hash) && jwk["kid"].is_a?(String) && !jwk["kid"].empty?
      return nil unless jwk["use"].nil? || jwk["use"] == "sig"
      return nil unless ALGORITHMS.include?(jwk["alg"])

      jwk["alg"] == "ES256" ? ec_key(jwk) : rsa_key(jwk)
    rescue ArgumentError, OpenSSL::OpenSSLError, TokenError
      nil
    end

    def rsa_key(jwk)
      return nil unless jwk["kty"] == "RSA" && jwk["n"].is_a?(String) && jwk["e"].is_a?(String)

      n = OpenSSL::BN.new(b64(jwk["n"]), 2)
      e = OpenSSL::BN.new(b64(jwk["e"]), 2)
      return nil if n.num_bits < MIN_RSA_BITS || e < MIN_RSA_EXPONENT || !e.odd?

      public_key = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(n), OpenSSL::ASN1::Integer(e)])
      spki = OpenSSL::ASN1::Sequence([
                                       OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId("rsaEncryption"),
                                                                OpenSSL::ASN1::Null(nil)]),
                                       OpenSSL::ASN1::BitString(public_key.to_der)
                                     ])
      OpenSSL::PKey::RSA.new(spki.to_der)
    end

    def ec_key(jwk)
      return nil unless jwk["kty"] == "EC" && jwk["crv"] == "P-256" && jwk["x"].is_a?(String) && jwk["y"].is_a?(String)

      x = b64(jwk["x"])
      y = b64(jwk["y"])
      return nil unless x.bytesize == 32 && y.bytesize == 32

      spki = OpenSSL::ASN1::Sequence([
                                       OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId("id-ecPublicKey"),
                                                                OpenSSL::ASN1::ObjectId("prime256v1")]),
                                       OpenSSL::ASN1::BitString("\x04".b + x + y)
                                     ])
      OpenSSL::PKey::EC.new(spki.to_der)
    end

    # True when `signature` over `input` verifies with `key` under `alg` (the key's own algorithm).
    def verify?(alg, key, input, signature)
      case alg
      when "RS256"
        signature.bytesize == key.n.num_bytes && key.verify("SHA256", signature, input)
      when "PS256"
        signature.bytesize == key.n.num_bytes &&
          key.verify_pss("SHA256", signature, input, salt_length: :digest, mgf1_hash: "SHA256")
      when "ES256"
        signature.bytesize == 64 && key.verify("SHA256", es256_der(signature), input)
      else
        false
      end
    rescue OpenSSL::PKey::PKeyError
      false
    end

    # A raw r || s ES256 signature (RFC 7518, section 3.4) as the DER sequence OpenSSL reads.
    def es256_der(signature)
      r = OpenSSL::BN.new(signature.byteslice(0, 32), 2)
      s = OpenSSL::BN.new(signature.byteslice(32, 32), 2)
      OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(r), OpenSSL::ASN1::Integer(s)]).to_der
    end
  end
  private_constant :JWT
end
