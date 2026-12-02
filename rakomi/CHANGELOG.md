# Changelog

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
