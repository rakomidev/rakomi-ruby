# Changelog

## 0.7.0

Released with the rakomi gem 0.7.0, which it now requires. The options of the strategy stay valid. An app that also calls
the rakomi gem itself, for example `verify_access_token`, follows the upgrade notes in that gem's changelog.

- A callback whose ID token cannot be checked because the issuer's keys cannot be read always fails with the OmniAuth
  failure message `jwks_fetch_failed`. Before, it could be `discovery_failed`. An app that chooses its page by the
  message should handle both.
- New option `timeout` (seconds), passed to `Rakomi::Client.new(timeout:)`: it bounds each request to the token or revocation endpoint and each discovery or key set read. Default: the rakomi gem's (10 s, at most 6 s for a refresh). An invalid value is refused like any other invalid option.
- Breaking: a callback whose query string repeats `code`, `state` or `iss` fails with the OmniAuth failure message `oauth_invalid_request` (RFC 6749 section 3.1). Before, the last value was taken.

## 0.6.0

Released with the rakomi gem 0.6.0, which it now requires.

- Breaking: sign-in, token exchange, refresh and revocation go through the rakomi gem's discovery, which now refuses a document whose token, revocation or other credential-receiving endpoint, or `jwks_uri`, is on another origin than the one it was read from. Requests to the token endpoint are time-bounded (10 s, at most 6 s for a refresh).

## 0.5.0

The strategy delegates every OAuth step to `Rakomi::Client` of the rakomi gem.

- A callback whose stored sign-in request has no nonce fails as `csrf_detected`, before the code exchange.
- Breaking: the strategy is built on `omniauth` directly and no longer depends on `omniauth_openid_connect`; its
  options (`client_options`, `discovery`, `response_type`, `pkce`, `client_auth_method: :post`, …) are gone. Set
  `client_id`, `client_secret` and `client_auth_method` (`"client_secret_basic"` or `"client_secret_post"`) next to
  `issuer`; `redirect_uri` defaults to `full_host` and the callback path.
- Breaking: the callback refuses a response without `iss` (RFC 9207, advertised by the issuer) and compares `state`
  and the ID token's `nonce` in constant time. Failure messages are the error codes of the rakomi gem with `_` for
  `/` (`oauth_access_denied`, `token_invalid_nonce`, …), `csrf_detected` for a state mismatch and
  `missing_id_token`.
- Breaking: no userinfo request; `info` comes from the verified ID token.
- Breaking: `OmniAuth::Rakomi::DiscoveryCache`, `DiscoveredConfig` and `TokenClient` are gone; clients are kept in
  `OmniAuth::Rakomi::Clients`, and each keeps its issuer's discovery.
- A sign-in request passes `prompt`, `login_hint`, `ui_locales`, `max_age` and `acr_values` on to the authorization
  request; `authorize_params` sets extra parameters for every request.
- Sign-out keeps its rules: a POST or DELETE that passes the CSRF check, `client_id`, `post_logout_redirect_uri`, a
  new `state`, and `id_token_hint` from the session.
- A token answer the callback does not hand to the app has its refresh token and then its access token revoked
  (RFC 7009), the access token even when the refresh token's revocation fails. A failed revocation, whatever it
  raises, is logged without the token and never changes the callback's failure.

## 0.4.1

Sign-out also runs on a DELETE, with the same CSRF check as a POST.

- The sign-out at `/auth/rakomi/logout` also runs on a DELETE, with the same CSRF check as a POST, so Rails'
  `button_to ..., method: :delete` (a POST that `Rack::MethodOverride` turns into a DELETE) signs out. Before,
  it went on to the app and signed nobody out.
- README: the app ends its own session on the page at `post_logout_redirect_uri`, after the `state` matches,
  not before the sign-out; a `reset_session` before it lost the ID token, the CSRF token and the `state`.

## 0.4.0

Security: sign-out runs only on a POST that passes the CSRF check.

- Breaking: the sign-out at `/auth/rakomi/logout` runs only on a POST that passes
  `OmniAuth.config.request_validation_phase`, the CSRF check of the sign-in request; a POST that fails it ends
  with the OmniAuth failure message `authenticity_error`. A GET goes on to the app and no longer signs the user
  out, so another site can no longer sign users out with a link (and, with `id_token_hint`, without the
  issuer's confirmation). Send the sign-out as a form, e.g. `button_to ..., method: :post`.
- The sign-out runs the `setup` phase, so an `issuer` set there applies to it as it does to the sign-in.
- The token request and the revocation request have time limits: 5 seconds to connect and 10 seconds for each
  read or write (`OmniAuth::Rakomi::TokenClient::OPEN_TIMEOUT` and `TIMEOUT`). Before, they had none.

## 0.3.5

Security: sign-out names the client, and a dropped token answer has its refresh token revoked.

- The sign-out redirect to `end_session_endpoint` now always carries `client_id`, a new `state` and, when the
  option is set, `post_logout_redirect_uri`, and adds `id_token_hint` when the app kept the ID token in the
  session under `"omniauth.rakomi.id_token"` (OpenID Connect RP-Initiated Logout 1.0, section 2). Before, it
  carried only `post_logout_redirect_uri`, which the issuer cannot tie to a client, so it did not redirect back.
  The `state` is kept in the session under `"omniauth.rakomi.logout_state"`; the README shows how to compare it
  on return.
- A token answer the callback drops (its `id_token` fails verification, it has no usable access token, or the
  userinfo request fails) has its refresh token revoked at the issuer's `revocation_endpoint` (RFC 7009). Before,
  the refresh token was dropped with the answer and stayed valid until it expired.

## 0.3.4

- Requires `rakomi` 0.3.4: no discovery error keeps a cause that names the host, a deadline that passes during
  the last discovery request or the `jwks_uri` request is reported as the timeout, and the class name of a
  transport's error is cut to 80 characters in the message.

## 0.3.3

- Requires `rakomi` 0.3.3: the text of an error raised by a transport passed to `Rakomi.discover` never
  reaches an error message.
- A shared discovery that lands after the requests waiting for it gave it up (after `DiscoveryCache::WAIT_LIMIT`)
  no longer replaces the newer discovery kept in its place; before, older keys could be served for up to
  `DiscoveryCache::TTL` (5 minutes).
- `Rakomi.discover` runs with the interrupt handling of the request that runs it. Before, it ran under
  `Thread.handle_interrupt(Object => :immediate)`, which overrode a deferral the caller had set with
  `Thread.handle_interrupt` around the request. Registering and landing the shared discovery stay deferred, so
  an interrupt still never leaves the other requests waiting.
- The README said no request waits longer than 15 seconds. A request waits at most `DiscoveryCache::WAIT_LIMIT`
  (15) seconds for another one's discovery and then runs its own under the 10-second limit of
  `Rakomi.discover`: up to about 25 seconds in all.

## 0.3.2

- Requires `rakomi` 0.3.2: escaped error messages, no request thread left after the discovery time limit, a
  JSON object nested too deep stops discovery, and a frozen discovery result.
- Requests that miss the discovery cache for the same issuer at the same time share one discovery instead of
  running one each; its error is raised to each of them and is not kept. An interrupt of the request running it
  (`Rack::Timeout`, `Thread#raise`, `Thread#kill`) is let in only while `Rakomi.discover` runs, so the shared
  discovery always ends and wakes the others, which then discover again; a request waits for another one's
  discovery at most `DiscoveryCache::WAIT_LIMIT` (15) seconds and then discovers itself. Tests interrupt the
  discovering request before, during and after `Rakomi.discover`.
- The `JSON::JWK::Set` built from the shared discovery is frozen through and through; a test verifies an
  `id_token` against it.
- An `issuer` option that is not valid UTF-8 raises `OmniAuth::Rakomi::ConfigurationError`.

## 0.3.1

- Requires `rakomi` 0.3.1: the discovery time limit covers each request from start to end.
- A discovery result is kept per issuer for 5 minutes (at most 32 issuers), so sign-in, callback and logout
  requests no longer fetch the metadata and the keys every time. A failed discovery is not kept.
- The README states that the token and userinfo requests follow no redirects (checked for `rack-oauth2` 2.3.0
  and `openid_connect` 2.5.0) and that `follow_redirects` must not be added through `Rack::OAuth2.http_config`
  or `OpenIDConnect.http_config`. Tests cover a 302, 307 and 308 from the token and userinfo endpoints.
- Tests: a failed discovery fails the callback and the logout with `discovery_failed`; `127.0.0.1.evil.com` and
  `[::ffff:127.0.0.1]` are refused as an `http` issuer.

## 0.3.0

Security: the strategy discovers the issuer with the `rakomi` gem instead of `omniauth_openid_connect`.

- Breaking: discovery goes through `Rakomi.discover` of the `rakomi` gem (now a dependency, same version). It
  reads RFC 8414 metadata first and the OpenID Connect discovery document second, follows no redirects, reads at
  most 1 MiB per document, gives the whole discovery 10 seconds, and accepts only `https` endpoints (`http` only
  when the issuer and the endpoint are both on `localhost`, `127.0.0.1` or `[::1]`). `omniauth_openid_connect`'s
  own discovery followed redirects, had no size limit and accepted `http` endpoints.
- Breaking: a discovery failure ends the sign-in, callback or logout request with the OmniAuth failure message
  `discovery_failed` instead of raising.
- The issuer option is checked with the rules of `Rakomi.discover`.
- The token request sends the client credentials with HTTP Basic authentication, each of them form-encoded
  first (RFC 6749, section 2.3.1); a test now covers it.

## 0.2.0

Security: the `:rakomi` strategy no longer has a default issuer.

- Breaking: the `issuer` option is required. `OmniAuth::Strategies::Rakomi::DEFAULT_ISSUER` is gone and
  `client_options[:host]` no longer defaults to `api.rakomi.com`. Previously a strategy configured without
  `issuer` signed users in against `https://api.rakomi.com`, the issuer of the Rakomi platform itself, instead of
  the issuer of your environment. Set `issuer` to the issuer of the environment whose users sign in, the exact
  `iss` value its tokens carry (for example `https://api.rakomi.com/t/tn_...`).
- Breaking: a missing or invalid issuer (blank, not a string, not an `https` URL, with user information, a query
  or a fragment; `http` is accepted for `localhost` only) raises `OmniAuth::Rakomi::ConfigurationError` when the
  strategy is built, before any network call. When the options come from a `setup` phase, the sign-in, callback
  and logout requests fail with the OmniAuth failure message `missing_issuer` or `invalid_issuer` instead.
- The strategy never looks an issuer up from `client_options[:host]`; the issuer is always the configured one.

## 0.1.0

- OmniAuth strategy `:rakomi` on `omniauth_openid_connect`, with the Rakomi issuer and discovery as defaults.
