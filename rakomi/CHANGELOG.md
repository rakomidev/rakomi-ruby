# Changelog

## 0.3.0

Security: `Rakomi.discover` checks every field of a document it reads, and the whole call has one time limit.

- Breaking: `Rakomi.discover(issuer, timeout: 10)` replaces `open_timeout:` and `read_timeout:`. `timeout` is
  the time the whole call may take, every request and read included; it used to be 5 seconds per connection
  and per read. When the time is up, discovery stops with `Rakomi::DiscoveryError`; it does not move on to the
  next URL. A `timeout` that is not a positive number raises `Rakomi::ConfigurationError`.
- Breaking: `Rakomi::HTTPClient.new` takes `deadline:` (a `Rakomi::Deadline`) instead of `open_timeout:` and
  `read_timeout:`.
- Breaking: plain `http` URLs in a document are accepted only when the issuer itself is on `localhost`,
  `127.0.0.1` or `[::1]`, and the URL is too. An `https` issuer used to accept an `http` URL on a loopback host.
- Breaking: `jwks_uri` and every field whose name ends in `_endpoint` (`userinfo_endpoint`,
  `revocation_endpoint`, `end_session_endpoint`, `device_authorization_endpoint` and the rest) must be an
  `https` URL without user information. Before, only eight named fields were checked.
- Breaking: a field of the wrong type stops discovery: a URL field that is not a string, or
  `response_types_supported`, `subject_types_supported`, `id_token_signing_alg_values_supported`,
  `scopes_supported`, `grant_types_supported`, `response_modes_supported`,
  `token_endpoint_auth_methods_supported`, `code_challenge_methods_supported` or `claims_supported` that is not
  a list of strings. JSON `null` counts as the wrong type. A required field that is an empty string or an empty
  list counts as missing.
- The issuer a document names is compared before anything else in it is checked.
- Error messages never show user information or a URL taken from a document, and show an issuer cut to 80
  characters.
- `Rakomi::Discovery#end_session_endpoint` and `#revocation_endpoint`.

## 0.2.0

Security: `Rakomi.discover` no longer has a default issuer.

- Breaking: `Rakomi.discover(issuer)` requires the issuer. `Rakomi::DEFAULT_ISSUER` is gone. Previously a call
  without an issuer discovered `https://api.rakomi.com`, the issuer of the Rakomi platform itself, so keys taken
  from that result verify tokens of the Rakomi platform instead of the tokens of your environment. Pass the issuer
  of the environment whose tokens you accept, the exact `iss` value they carry (for example
  `https://api.rakomi.com/t/tn_...`).
- Breaking: a missing, blank or invalid issuer (not a string, not an `https` URL, with user information, a query
  or a fragment) raises the new `Rakomi::ConfigurationError` before any request is made. An invalid issuer used to
  raise `Rakomi::DiscoveryError`; `Rakomi::DiscoveryError` is now raised only for what the issuer serves.
- `Rakomi.discover` reads the issuer's OAuth 2.0 Authorization Server Metadata (RFC 8414,
  `https://host/.well-known/oauth-authorization-server/t/tn_...`) first and its OpenID Connect discovery
  document second. A document that cannot be fetched or read moves on to the next URL; a document naming
  another issuer, or lacking a required field, stops discovery.
- Plain `http` is accepted for the issuer, the URLs it publishes and the requests only on a loopback host
  (`localhost`, `127.0.0.1`, `[::1]`), for local development. Every other host still needs `https`.

## 0.1.0

- `Rakomi.discover(issuer)`: fetches the OpenID Connect discovery document and the JWKS of an issuer.
