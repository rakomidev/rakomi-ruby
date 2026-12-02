# rakomi

Ruby client for [Rakomi](https://rakomi.com). Version 0.2.0 does one thing: OpenID Connect discovery of a
Rakomi issuer. It uses only the Ruby standard library (`net/http`, `json`).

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

`Rakomi.discover(issuer, open_timeout: 5, read_timeout: 5)` fetches
`<issuer>/.well-known/openid-configuration` and then the JWKS at its `jwks_uri`.

`issuer` has no default. Every environment of a Rakomi tenant is its own issuer with its own keys, and only
you know which one your application trusts. It raises `Rakomi::ConfigurationError`, before any request, when
the issuer is `nil`, blank, not a string, not an `https` URL, or carries user information, a query or a
fragment.

It raises `Rakomi::DiscoveryError` when:

- `jwks_uri` or an endpoint URL is not `https`;
- a response is not HTTP 200 (redirects are not followed), is not a JSON object, or is larger than 1 MiB;
- the document names an issuer other than exactly the one passed in (a trailing slash counts);
- the document lacks `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`,
  `response_types_supported`, `subject_types_supported` or `id_token_signing_alg_values_supported`;
- the JWKS has no keys;
- a connection or read times out.

Both errors are subclasses of `Rakomi::Error`.

TLS certificates are verified. This gem does not verify tokens; for signing users in to a Rack or Rails
app, see [`omniauth-rakomi`](../omniauth-rakomi/).

## License

MIT, see [LICENSE](LICENSE).
