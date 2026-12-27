# rakomi

Ruby client for [Rakomi](https://rakomi.com): sign users in with the authorization code flow and PKCE, exchange and
refresh tokens, revoke them, build the logout URL, and verify access tokens in your API. It uses only the Ruby
standard library (`net/http`, `openssl`, `json`).

## Install

```sh
gem install rakomi
```

## Configure a client

```ruby
require "rakomi"

client = Rakomi::Client.new(
  issuer: ENV.fetch("RAKOMI_ISSUER"),           # e.g. https://api.rakomi.com/t/tn_...
  client_id: ENV.fetch("RAKOMI_CLIENT_ID"),
  client_secret: ENV.fetch("RAKOMI_CLIENT_SECRET") # omit for a public client
)
```

Build one client per issuer and OAuth client and share it: it is safe to use from many threads.

| Option | Default | |
|---|---|---|
| `issuer` | none, required | The exact `iss` of the environment whose users sign in or whose tokens you accept. An `https` URL without user information, query or fragment; plain `http` only for `localhost`, `127.0.0.1` or `[::1]`. It is compared byte for byte, never normalised: a trailing slash or an upper-case host is another issuer. |
| `client_id` | none | Needed by every operation except `discover` and `verify_access_token`. |
| `client_secret` | none | A confidential client. Without it the client is public and sends `client_id` in the body. |
| `client_auth_method` | `"client_secret_basic"` | Or `"client_secret_post"`. Both need a secret. |
| `http` | built-in | Your own transport, see below. |
| `timeout` | `10` | Seconds one token or revocation request, one discovery or one later read of the keys may take in all. A refresh request takes at most 6 seconds. |
| `clock` | system clock | A callable returning the current time in seconds. |
| `clock_tolerance` | `30` | Seconds of clock skew accepted on `exp`, `nbf` and `iat`, kept within 0 to 120. |
| `logger` | `Kernel#warn` | Receives `warn` when a token of a dropped answer could not be revoked (see "Dropped answers"), and when the keys could not be read again and the ones kept are used. |

A missing or invalid option raises `Rakomi::ConfigurationError` when the client is built, before any request.

## Sign a user in

```ruby
# 1. Sign-in request: redirect the browser, keep the three values in the user's session.
auth = client.build_authorization_request(redirect_uri: "https://app.example.com/callback")
session[:rakomi] = { "state" => auth.state, "nonce" => auth.nonce, "code_verifier" => auth.code_verifier }
redirect_to auth.url, allow_other_host: true

# 2. Callback: check it, then exchange the code.
stored = session.delete(:rakomi) || {}
code = client.validate_callback(request.query_parameters, expected_state: stored["state"])
tokens = client.exchange_code(code, code_verifier: stored["code_verifier"],
                                    redirect_uri: "https://app.example.com/callback", nonce: stored["nonce"])
tokens.id_token_claims["sub"] # the user
tokens.access_token
tokens.refresh_token
```

Use string keys inside the session value: a Rails cookie session is stored as JSON, which turns nested symbol keys
into strings.

`build_authorization_request(redirect_uri:, scope: "openid profile email", extra: {})` returns `url`, `state`,
`nonce` and `code_verifier`. The verifier, state and nonce are 32 random bytes each from `SecureRandom`; the
challenge is always S256. `extra` may set `prompt`, `login_hint`, `resource`, `ui_locales`, `max_age` and
`acr_values`, nothing else. `redirect_uri` must have a shape a Rakomi client can register: `https`; `http` only on
`127.0.0.1`, `[::1]` or `localhost`; or a reverse-DNS private-use scheme such as `com.example.app:/callback`; never a
fragment or a `*`.

`validate_callback(query, expected_state:)` takes the callback's parameters (a Hash or the query string) and returns
the code. It compares `state` in constant time, then `iss`: a Rakomi issuer advertises RFC 9207
(`authorization_response_iss_parameter_supported`) in its discovery document, so a callback without `iss`, or with
any other value, is refused (`oauth/issuer_mismatch`); an `iss` that is present is always compared. A `code`,
`state` or `iss` repeated in the query string is refused (`oauth/invalid_request`; RFC 6749 section 3.1). An `error`
parameter raises `Rakomi::OAuthError` with the code `oauth/<error>`, for example `oauth/access_denied`.

`exchange_code` verifies the ID token of the answer: its signature with the issuer's keys, `iss`, `aud` (your
`client_id`; a list must contain it and `azp` must be it), `exp`, `iat` and the `nonce` you stored.

## Refresh tokens

```ruby
tokens = client.refresh_token(stored_refresh_token)
save(tokens.refresh_token) # first
use(tokens.access_token)   # then
```

Rakomi rotates the refresh token on every use. **Store the new refresh token before you use the new access
token**; the old one is spent. An answer without a new refresh token is an error (`oauth/invalid_token_response`).

- Concurrent `refresh_token` calls with the same token on one client send one request and all get its result, also when their scopes differ: the first one's scope is asked for.
- When the answer is lost (no response, or a 5xx other than 503 and 521 to 523, arriving within 8 seconds), the
  request is sent once more at once; the server hands a rotation whose answer was lost to an identical retry. If
  that retry does not settle it, the call raises `Rakomi::RefreshOutcomeUnknownError`
  (`auth/refresh_outcome_unknown`): end the session and sign the user in again. Never present that refresh token
  again.
- A 503, 521 to 523, 429 or 408 raises `oauth/temporarily_unavailable` with `retry_after_seconds` (from
  `Retry-After`, at most 120). The token was not used; try again later.
- `oauth/network_error` means the request was never sent (the issuer's name was not found, or no connection could be
  made): the refresh token is still good. Keep the session and try again later. The same holds for a
  `Rakomi::DiscoveryError`: the token endpoint was not known, so nothing was sent.
- `oauth/invalid_token_response` or a `Rakomi::TokenError` means the answer could not be used: the old refresh token is
  spent and the new one was given up. Sign the user in again.
- `invalid_grant` means the refresh token is no longer valid: sign the user in again.

## Revoke and sign out

```ruby
client.revoke_token(tokens.refresh_token)                        # RFC 7009; true, for an unknown token too
logout = client.build_end_session_url(id_token_hint: tokens.id_token,
                                      post_logout_redirect_uri: "https://app.example.com/bye")
session[:logout_state] = logout.state
redirect_to logout.url, allow_other_host: true
```

`build_end_session_url` sends no request. It returns the issuer's `end_session_endpoint` with `client_id`,
`id_token_hint` and `post_logout_redirect_uri` when given, `ui_locales` when given, and a new `state`, which you
compare with the one returned to `post_logout_redirect_uri`. An issuer without a revocation or end-session endpoint
raises `config/unsupported_operation`.

### Dropped answers

When a token answer cannot be used (no access token, an unknown `token_type`, an `expires_in` that is not an
integer, a refresh without a new refresh token, or an ID token that fails verification), the client revokes the
tokens that answer carried before it raises (RFC 7009), so the session it started does not outlive the error: its
refresh token first, then, on a code exchange, its access token, whether or not the first revocation succeeded. A
failed revocation, whatever it raises, is logged without the token (the error code, or the class of an unexpected
error) and does not change the error; a token that is empty or not a string is not sent.

## Verify access tokens in your API

```ruby
token = client.verify_access_token(bearer_token, audience: "https://api.example.com")
token.user_id    # `sub` of a user token; nil for a machine-to-machine token
token.client_id  # the client the token was issued to
token.m2m?       # true for a machine-to-machine token
token.anonymous? # true for a guest
token.claims["tenant_id"]
```

`verify_access_token` returns a frozen `Rakomi::VerifiedAccessToken` with `claims` (the payload, a Hash),
`client_id`, `user_id` and `m2m?`. The client is the `client_id` claim (RFC 9068 section 2.2), else `azp` (OpenID
Connect Core section 2). A claim that is there must be a non-empty string (`token/missing_claims`), and two different
ones are refused (`token/client_id_conflict`) before any pin is read. A machine-to-machine token (`m2m` true) must
name its client; its `sub` is the client, so `user_id` is nil.

- `audience:` the resource your API is known as; `aud` must be exactly that string.
- Without `audience:`, `aud` must be the Rakomi platform audience and `required_tenant_id:` is mandatory.
- `required_client_id:` also pins the client the token was issued to (compared with `client_id`, else `azp`; a user token that names no client is `token/client_mismatch`; a machine-to-machine token that names no client is already refused as `token/missing_claims`).

Verification accepts only RS256, PS256 and ES256 (never `none` or `HS*`). The key is chosen by `kid` from the
issuer's own key set only (`jku`, `x5u`, `jwk` and `x5c` in the header are ignored), and the algorithm is the key's:
a header naming another one is refused, and so is a header with `crit`. An RSA key needs at least 2048 bits and an odd
exponent of at least 65537. It checks `typ` (`at+jwt`), `iss` exactly, `aud`, `exp`, `nbf`, `iat` (at
most 3660 seconds old), the required claims (`sub`, `tenant_id`, `iss`, `aud`, `exp`, `iat`, `jti`, plus `sid`
and `email`, a non-empty string, for a user token; a guest token, `is_anonymous` true, has no `email`), `rkm_env`, and the issuer's `revocation_epoch`. Tokens bound to a DPoP key (`cnf.jkt`) are
refused by this method. Failures raise `Rakomi::TokenError`.

## Caching, and an issuer that does not answer

- The discovery document is kept for 5 minutes. Sign-in, refresh, revocation and logout need it: when it is older and
  cannot be read again, they fail.
- The key set is read again every 5 minutes, by one thread while the others use the keys kept, and at most once per
  30 seconds for an unknown `kid` (`jwks/no_matching_key`, or `jwks/fetch_failed` while the last read is a failed
  one). While the issuer does not answer, `verify_access_token` goes on with the keys kept
  until their `max-age` has passed (at most 1 hour); then it fails. In that time a new `revocation_epoch` cannot
  arrive, so tokens it revokes are still accepted until then.
- When a document that is needed cannot be read, every thread that waited for it gets that one failure, and so does
  every call in the next 5 seconds; then the issuer is asked again.

## Errors

Every failure is a `Rakomi::Error` with a stable `code`, compared by your code:

| Class | Codes |
|---|---|
| `Rakomi::ConfigurationError` | `config/missing_issuer`, `config/invalid_issuer`, `config/missing_client_id`, `config/invalid_option`, `config/missing_pin`, `config/missing_nonce`, `config/unsupported_operation` |
| `Rakomi::DiscoveryError` | `discovery/failed`, `discovery/issuer_mismatch`, `discovery/timeout`, `discovery/too_large`, `discovery/invalid_document` |
| `Rakomi::StateMismatchError` | `state/mismatch` |
| `Rakomi::OAuthError` | `oauth/<error>` as the server sent it (`oauth/invalid_grant`, `oauth/invalid_client`, `oauth/access_denied`, …; an unknown one as `oauth/server_error`), `oauth/issuer_mismatch`, `oauth/invalid_token_response`, `oauth/network_error`, `oauth/temporarily_unavailable` |
| `Rakomi::RefreshOutcomeUnknownError` | `auth/refresh_outcome_unknown` |
| `Rakomi::TokenError` | `token/malformed`, `token/invalid_algorithm`, `token/invalid_signature`, `token/invalid_issuer`, `token/invalid_audience`, `token/invalid_type`, `token/expired`, `token/not_yet_valid`, `token/missing_claims`, `token/revoked`, `token/tenant_mismatch`, `token/client_mismatch`, `token/client_id_conflict`, `token/invalid_nonce`, `token/invalid_dpop_proof`, `jwks/fetch_failed`, `jwks/no_matching_key`, `auth/environment_mismatch` |

When the server answered, the error also has `status`, `error`, `error_description`, `request_id` and
`retry_after_seconds`. Messages never contain the client secret, a code, a PKCE verifier or a token.

## A private certificate authority

The built-in transport verifies certificates with the default roots of the OpenSSL that Ruby uses. When your issuer
is behind a private authority, such as a company's own, set the environment variable `SSL_CERT_FILE` to a PEM file. It
replaces the default file for the whole process, it does not add to it: put your authority and the public ones you need
into that one file.

## Your own transport

`Rakomi::Client.new(..., http: transport)` replaces the built-in `net/http` transport. `transport.call(method, url,
headers, body)` gets `"GET"` or `"POST"`, a URL string, a Hash of headers and a String body (or `nil`), and returns a
`Rakomi::Response` (`status`, `headers` with lower-case names, `body`), or raises any `StandardError` when no answer
arrives. When the request was certainly not sent, it raises `Rakomi::Transport::NotSent`: a refresh is then
`oauth/network_error` and its token is still good; any other error of a refresh counts as a lost answer. It must verify
TLS certificates and must not follow redirects: a followed redirect would send the code, the
verifier or a token to another host. The built-in transport allows 5 seconds to connect and 10 seconds for each
read or write, reads at most 1 MiB, and accepts `https` only (plain `http` only on `localhost`, `127.0.0.1`,
`[::1]`).

`Rakomi::Client.new(..., timeout: seconds)` bounds each request to the token or revocation endpoint in all (name
lookup, connect, TLS, headers and body), also for your own transport. Without it a request may take 10 seconds, and
a refresh-token grant 6, so that the one retry of a lost refresh answer (within 8 seconds) still fits the 10 seconds
the server keeps a rotation. A request that runs out of time
once it has begun to leave is a lost answer (`oauth/network_error`; a refresh is then retried once). To cancel a
call, interrupt the calling thread (`Timeout.timeout`, `Thread#raise`): it is released at once and nothing is
retried. A code exchange or a refresh that has begun to leave is then answered in the background, within the same
time limit, and the tokens it brings are revoked. When another thread waits for the same refresh, that thread gets
them instead; when the interrupt comes after the answer, while its ID token is verified, the tokens are revoked and the
waiting thread gets `Rakomi::RefreshOutcomeUnknownError`. After an interrupted `refresh_token` the outcome is unknown,
because the server may have used the refresh token up: never present it again; the user may have to sign in again. At
most 10 such requests run at a time in a process; one more is stopped. A process that ends does not wait for them, and a
process forked meanwhile (Puma, Sidekiq) starts without them; tokens whose request was cut off stay valid until they
expire. The same `timeout` (default 10 seconds) bounds the client's discovery: each read of the metadata document and its key set as a
whole (`discovery/timeout`), and each later read of the key set (`jwks/fetch_failed`).

## Discovery

`client.discover` (and `Rakomi.discover(issuer, timeout: 10, http: nil)`) reads the issuer's OAuth 2.0 Authorization
Server Metadata (RFC 8414, `https://host/.well-known/oauth-authorization-server/t/tn_...` for the issuer
`https://host/t/tn_...`) and, when that cannot be fetched or is not a JSON object, its OpenID Connect discovery
document (`https://host/t/tn_.../.well-known/openid-configuration`), then the key set at `jwks_uri`. `timeout` bounds
the whole call (for `client.discover`, the `timeout` of `Rakomi::Client.new`). A document that is a JSON object must pass these checks, or discovery stops without trying the next
URL:

- it names exactly the issuer passed in (checked first; `discovery/issuer_mismatch`);
- its `jwks_uri` and every `_endpoint` except `authorization_endpoint` and `end_session_endpoint` are on the origin
  (scheme, host, port) the document was read from (`discovery/invalid_document`);
- it has `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri` and `response_types_supported`, and an
  OpenID Connect document also `subject_types_supported` and `id_token_signing_alg_values_supported`;
- `jwks_uri` and every `*_endpoint` is an `https` URL without user information (`http` only when both the issuer and
  that URL are on a loopback host), and the list fields are lists of strings;
- it is at most 1 MiB of valid UTF-8 JSON, nested at most 100 deep, without an unpaired surrogate escape;
- the key set has keys.

Redirects are not followed. Error messages never echo a URL read from a document, show an issuer without user
information and cut to 80 characters, and escape control and format characters.

`Rakomi.discover`'s own `http:` transport answers `get(uri)` with `[status, body]` or `[status, body, headers]`,
raises any `StandardError` when the request fails (its text is never shown and it is not kept as the cause), and runs
in a thread that discovery kills when the time is up.

## Conformance

The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1` at the root of the
repository) against this client, together with tests of its own.

For signing users in to a Rack or Rails app, see [`omniauth-rakomi`](../omniauth-rakomi/).

## License

MIT, see [LICENSE](LICENSE).
