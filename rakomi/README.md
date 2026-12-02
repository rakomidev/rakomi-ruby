# rakomi

Ruby client for [Rakomi](https://rakomi.com). Version 0.2.0 does one thing: discovery of a Rakomi issuer's
metadata (RFC 8414 or OpenID Connect) and keys. It uses only the Ruby standard library (`net/http`, `json`).

## Install

```sh
gem install rakomi
```

## Use

```ruby
require "rakomi"

# The issuer of the environment whose tokens you accept: the exact `iss` value they carry,
# e.g. https://api.rakomi.com/t/tn_...
discovery = Rakomi.discover(ENV.fetch("RAKOMI_ISSUER"))
discovery.issuer                 # => the issuer you passed in
discovery.authorization_endpoint
discovery.token_endpoint
discovery.userinfo_endpoint
discovery.jwks_uri
discovery.keys                   # the keys of the issuer's JWKS, as hashes
discovery.configuration          # the whole discovery document
```

`Rakomi.discover(issuer, open_timeout: 5, read_timeout: 5)` reads the issuer's OAuth 2.0 Authorization Server
Metadata (RFC 8414, `https://host/.well-known/oauth-authorization-server/t/tn_...` for the issuer
`https://host/t/tn_...`) and, when that cannot be fetched or read, its OpenID Connect discovery document
(`https://host/t/tn_.../.well-known/openid-configuration`). Then it fetches the JWKS at the document's `jwks_uri`.
A document that is read must pass the checks below; otherwise discovery stops without trying the next URL.

`issuer` has no default. Every environment of a Rakomi tenant is its own issuer with its own keys, and only
you know which one your application trusts. It raises `Rakomi::ConfigurationError`, before any request, when
the issuer is `nil`, blank, not a string, not an `https` URL, or carries user information, a query or a
fragment. Plain `http` is accepted only on a loopback host (`localhost`, `127.0.0.1`, `[::1]`), for local
development; the same rule applies to every URL the issuer publishes and to every request.

It raises `Rakomi::DiscoveryError` when:

- `jwks_uri` or an endpoint URL is not `https` (or `http` on a loopback host);
- neither discovery URL answers HTTP 200 (redirects are not followed) with a JSON object of at most 1 MiB, or
  the JWKS response does not;
- the document names an issuer other than exactly the one passed in (a trailing slash counts);
- the document lacks `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` or
  `response_types_supported`, or an OpenID Connect document lacks `subject_types_supported` or
  `id_token_signing_alg_values_supported`;
- the JWKS has no keys;
- a connection or read times out.

Both errors are subclasses of `Rakomi::Error`.

TLS certificates are verified. This gem does not verify tokens; for signing users in to a Rack or Rails
app, see [`omniauth-rakomi`](../omniauth-rakomi/).

## License

MIT, see [LICENSE](LICENSE).
