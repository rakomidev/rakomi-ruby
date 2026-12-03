# rakomi

Ruby client for [Rakomi](https://rakomi.com). Version 0.3.2 does one thing: discovery of a Rakomi issuer's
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

`Rakomi.discover(issuer, timeout: 10)` reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
`https://host/.well-known/oauth-authorization-server/t/tn_...` for the issuer `https://host/t/tn_...`) and, when
that cannot be fetched or is not a JSON object, its OpenID Connect discovery document
(`https://host/t/tn_.../.well-known/openid-configuration`). Then it fetches the JWKS at the document's `jwks_uri`.
A document that is a JSON object must pass the checks below; otherwise discovery stops without trying the next URL.
`timeout` is the time in seconds the whole call may take, every request included.

`issuer` has no default. Every environment of a Rakomi tenant is its own issuer with its own keys, and only
you know which one your application trusts. It raises `Rakomi::ConfigurationError`, before any request, when
the issuer is `nil`, blank, not a string, not an `https` URL, or carries user information, a query or a
fragment, or when `timeout` is not a positive number. Plain `http` is accepted only when the issuer's host is
written as `localhost`, `127.0.0.1` or `[::1]`, for local development (`localhost.` or another spelling of the
IPv6 loopback address is refused).

It raises `Rakomi::DiscoveryError` when:

- neither discovery URL answers HTTP 200 (redirects are not followed) with a JSON object of at most 1 MiB in
  valid UTF-8, or the JWKS response does not;
- a document that starts as a JSON object (`{` after any whitespace) nests arrays and objects more than 100
  deep, or holds in a string a `\u` escape of a surrogate that is not half of a pair (`\ud800` alone); this is
  checked before parsing, so discovery stops even when the rest is not valid JSON. A document that is not a JSON
  object (an array, deep or holding such an escape, included) or not valid UTF-8 moves on to the next URL. A member
  name `"\u0000"` is read like any other;
- the document names an issuer other than exactly the one passed in (a trailing slash counts); this is
  checked first;
- the document lacks `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` or
  `response_types_supported`, or an OpenID Connect document lacks `subject_types_supported` or
  `id_token_signing_alg_values_supported` (an empty string or an empty list counts as missing);
- a field has the wrong type: `jwks_uri` and every `*_endpoint` field must be a string, and
  `response_types_supported`, `subject_types_supported`, `id_token_signing_alg_values_supported`,
  `scopes_supported`, `grant_types_supported`, `response_modes_supported`,
  `token_endpoint_auth_methods_supported`, `code_challenge_methods_supported` and `claims_supported` lists of
  strings;
- `jwks_uri` or any `*_endpoint` URL is not `https`, or carries user information; `http` is accepted only when
  both the issuer and that URL are on `localhost`, `127.0.0.1` or `[::1]`;
- the JWKS has no keys;
- the time is up.

Both errors are subclasses of `Rakomi::Error`. Their messages never echo a URL read from a document (they name
the field), show an issuer or request URL without user information and cut to 80 characters, and write every
control, format (bidi included), line or paragraph separator character and every byte that is not valid UTF-8
of a text from the document or the issuer as an escape (`\u202E`, `\xFF`).

### Your own transport

`Rakomi.discover(issuer, http: transport)` replaces the built-in `net/http` transport. `transport.get(uri)` gets a
`URI` and returns `[status, body]`, an `Integer` status and a `String` body. It must not follow redirects
(return the 3xx as it is), must verify TLS certificates, must raise `Rakomi::DiscoveryError` when the request
fails (any other `StandardError` counts as a failed request too), and should stop reading a body larger than
1 MiB; discovery refuses a larger body anyway. The text of an error your transport raises is never shown, since
it may quote the URL or its host: the error message of discovery names only the error's class (`request failed:
Rakomi::DiscoveryError`), and your error is not kept as its `cause`. Every `get`
runs in its own thread under the deadline of the call: when the time is up, discovery kills that thread and
raises `Rakomi::DiscoveryError`.

TLS certificates are verified. This gem does not verify tokens; for signing users in to a Rack or Rails
app, see [`omniauth-rakomi`](../omniauth-rakomi/).

## License

MIT, see [LICENSE](LICENSE).
