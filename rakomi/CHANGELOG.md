# Changelog

## Unreleased

- An interrupt of the calling thread (`Timeout.timeout`, `Thread#raise`, `Thread#kill`) during `exchange_code` or `refresh_token` no longer loses the tokens the server issues. The caller is still released at once; a request that has begun to leave is answered in the background within its time limit, and its tokens are revoked. Before, the request was cut off, and the session it had started stayed open with nobody to use or end it.
- Threads that wait for a refresh whose own thread is interrupted get the outcome of its request. When no usable answer comes, they get `Rakomi::RefreshOutcomeUnknownError`; before, they could get that thread's own exception. When the request certainly never left, they get `oauth/network_error`: the refresh token is still good.
- A forked process that refreshes a token its parent was refreshing at the time of the fork gets `Rakomi::RefreshOutcomeUnknownError` at once. Before, it waited forever.
- A signing key whose `n`, `e`, `x` or `y` is not base64url without padding (RFC 7518, section 6) is not used. Before, a trailing `=` was accepted.

## 0.7.0

Upgrading from 0.6.0:

- `verify_access_token` returns a `Rakomi::VerifiedAccessToken`, not a Hash. Read the payload from `claims`, a
  frozen Hash:

  ```ruby
  # 0.6.0
  claims = client.verify_access_token(token, audience: audience)
  user = claims["sub"]
  # 0.7.0
  verified = client.verify_access_token(token, audience: audience)
  user = verified.user_id # nil for a machine-to-machine token, whose client is verified.client_id
  tenant = verified.claims["tenant_id"]
  ```

- `rescue Rakomi::RefreshOutcomeUnknownError` still means: end the session. A refresh that was never sent now raises
  `Rakomi::OAuthError` with the code `oauth/network_error` instead: keep the session and the refresh token, and try
  again later.
- Code that rescues `Rakomi::DiscoveryError` around `exchange_code` or `refresh_token` should also handle
  `Rakomi::TokenError` with the code `jwks/fetch_failed`: the keys for the ID token could not be read, and the code or
  the refresh token is spent.
- A transport of your own keeps working. Let it raise `Rakomi::Transport::NotSent` when the request was certainly not
  sent, so that a refresh keeps its token.
- The other entries marked "Breaking" refuse tokens, callbacks and key sets that break the standard they name. They need
  no change in your code.

Changes:

- Concurrent `refresh_token` calls of one client with the same token and different scopes share one request; the first one's scope is asked for. Before, each scope sent the token again, and a refresh token presented twice can end the session.
- README: the sign-in example works with a Rails cookie session (string keys inside the session value) and no longer names a local variable `request`, which hid the controller's own.
- A refresh request that was never sent (the issuer's name not found, connection refused or timed out, TLS handshake failed) raises `Rakomi::OAuthError` `oauth/network_error` and its refresh token is still good: keep the session and try again later. Before, it raised `Rakomi::RefreshOutcomeUnknownError`, which tells the app to end the session. A transport of your own says so by raising the new `Rakomi::Transport::NotSent`; any other error still counts as a lost answer.
- While the issuer does not answer, `verify_access_token` goes on with the keys kept until their `max-age` has passed (at most 1 hour), and logs a warning; before, it failed once the discovery document was 5 minutes old. The keys are read again every 5 minutes, by one thread while the others use the keys kept.
- Threads that waited for a discovery or key set read that failed share its failure instead of each trying in turn, and the issuer is asked again 5 seconds later at the earliest. A failed read for an unknown `kid` counts as the one read of 30 seconds, and an unknown `kid` is `jwks/fetch_failed` until the key set could be read again; before, the calls after that read got `jwks/no_matching_key`, as if the token were at fault.
- A `Rakomi::DiscoveryError` from `refresh_token` always means that nothing was sent and the refresh token is still good. When the keys for the ID token of the answer cannot be read, `refresh_token` and `exchange_code` raise `Rakomi::TokenError` `jwks/fetch_failed`; before, it could be a `Rakomi::DiscoveryError` although the refresh token was spent.
- `validate_callback` refuses a query string that is not ASCII only with `oauth/invalid_request`; before, it raised Ruby's `ArgumentError`.
- Breaking: a `code`, `state` or `iss` repeated in a callback query string is refused (`oauth/invalid_request`; RFC 6749 section 3.1). Before, the first value was taken.
- Breaking: a token whose header has `crit` is refused (`token/malformed`; RFC 7515 section 4.1.11), and an RSA key whose exponent is even or below 65537 is not used.
- `Rakomi::VerifiedAccessToken#anonymous?`: true for a guest.
- A thread waiting for a refresh that another thread sends raises `Rakomi::RefreshOutcomeUnknownError` when that thread is interrupted; before, it got `nil`.
- The 8 seconds within which a lost refresh is retried are measured with the monotonic clock and the system clock together, and the larger answer counts.
- `Rakomi::Client.new(timeout:)` also bounds the client's discovery: each read of the metadata document and its key set under one deadline (`discovery/timeout`), and each later read of the key set (`jwks/fetch_failed` from `verify_access_token`). Default 10 s, as before; until now these reads always had 10 s whatever the option. A read that fails or runs out of time is never kept.
- Breaking: `verify_access_token` returns a frozen `Rakomi::VerifiedAccessToken` (`claims`, `client_id`, `user_id`, `m2m?`) instead of the claims Hash. Read the payload from `claims`. `user_id` is `sub` for a user token and nil for a machine-to-machine token (`m2m` true), whose `sub` names the client.
- The client of an access token is its `client_id` claim (RFC 9068 section 2.2), else `azp` (OpenID Connect Core section 2). Two different ones are refused with the new code `token/client_id_conflict`, before any pin is read.
- Breaking: a `client_id` or `azp` claim that is there but is not a non-empty string is refused with `token/missing_claims`.
- Breaking: a machine-to-machine token (`m2m` true) that names no client (neither `client_id` nor `azp`) is refused with `token/missing_claims`.
- `required_client_id:` is compared with that client, so a token that carries only `azp` can be pinned; a user token naming no client fails with `token/client_mismatch`.
- Breaking: discovery refuses (`discovery/invalid_document`) a key set in which a key carries private key material (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`; RFC 7517 section 9.2).

## 0.6.0

- Breaking: discovery refuses (`discovery/invalid_document`) a document whose `jwks_uri` or any `_endpoint` other than `authorization_endpoint` and `end_session_endpoint` (token, revocation, introspection, userinfo, device authorization, pushed authorization, ...) is not on the origin (scheme, host, port) the document was read from, so a client secret, a code or a token never goes to another host. A default port counts as the same origin (`https://x` and `https://x:443`). An issuer that publishes such an endpoint on another origin is now refused, not skipped.
- Requests to the token and revocation endpoints are bounded in all (name lookup, connect, TLS, headers and body): 10 s, and 6 s for a refresh-token grant so that the one retry of a lost refresh answer still fits the server's 10 s window. `Rakomi::Client.new(timeout:)` sets one value for both; it never lengthens the 6 s of a refresh (a refresh uses the smaller of the two). A request that runs out of time is a lost answer (`oauth/network_error`; a refresh is retried once like any lost answer); this holds for a transport passed as `http:` too. Interrupting the calling thread (`Timeout.timeout`, `Thread#raise`) cancels the request and is never retried.
- `verify_access_token` accepts a guest token (anonymous sign-in: `is_anonymous` true, `sid`, no `email`); every other user token still needs `sid` and an `email` that is a non-empty string (`""` or a non-string is `token/missing_claims`; `is_anonymous` counts only as the JSON boolean `true`).

## 0.5.0

The full sign-in flow: `Rakomi::Client`.

- `Rakomi::Client.new(issuer:, client_id:, client_secret:, client_auth_method:, http:, clock:, clock_tolerance:,
  logger:)` with `discover`, `build_authorization_request` (PKCE S256, state, nonce), `validate_callback`
  (constant-time state, RFC 9207 `iss`), `exchange_code` (ID token verification with the nonce), `refresh_token`
  (rotation required, one request for concurrent calls with the same token, one immediate retry of a lost answer,
  `auth/refresh_outcome_unknown`), `revoke_token` (RFC 7009), `build_end_session_url` and `verify_access_token`
  (RS256, PS256, ES256; the key's own algorithm; exact `iss`; `aud`; `typ` `at+jwt`).
- A token without `iss` fails as `token/invalid_issuer` and one without `aud` as `token/invalid_audience`; other
  missing claims stay `token/missing_claims`.
- `exchange_code` refuses a nonce that is not a non-empty string before any request (`config/missing_nonce`).
- Concurrent `refresh_token` calls that share one request also share an unexpected error of that request.
- Client authentication `client_secret_basic` (both parts form-encoded, RFC 6749 section 2.3.1),
  `client_secret_post`, or none for a public client; one method per request, the same on the token and revocation
  endpoints.
- A token answer the client cannot use has its tokens revoked (RFC 7009) before the error is raised: its refresh
  token first, then, on a code exchange, its access token, whether or not the first revocation succeeded. A failed
  revocation, whatever it raises, is logged without the token and never replaces the error, nor does a logger that
  raises; an empty or non-string token is not sent.
- Every error has a stable `code` (`config/…`, `discovery/…`, `state/…`, `oauth/…`, `auth/…`, `token/…`, `jwks/…`)
  and, when the server answered, `status`, `error`, `error_description`, `request_id` and `retry_after_seconds`.
- Breaking: `Rakomi::Error.new` takes keyword arguments after the message, and every error has a `code`.
- Breaking: the built-in discovery transport returns `[status, body, headers]`; a transport of your own may return
  `[status, body]` or `[status, body, headers]`. `Rakomi::Discovery` gains `jwks_max_age`, `revocation_epoch`,
  `authorization_response_iss_parameter_supported` and `code_challenge_methods_supported`.
- The tests run the shared conformance vectors of the Rakomi server-side SDKs (`conformance/v1`).

## 0.4.1

No change; released together with omniauth-rakomi 0.4.1.

## 0.4.0

No change; released together with omniauth-rakomi 0.4.0.

## 0.3.5

No change; released together with omniauth-rakomi 0.3.5.

## 0.3.4

Security: no timeout or transport error of the built-in transport keeps a cause that names the host.

- When the request finished just as the time ran out, the timeout error was raised with the request's
  `Net::OpenTimeout` as its `cause`, whose text names the host and port. Every timeout error, and every failed
  request of the built-in transport, is now raised without a `cause`.
- Once the time is up, discovery always raises its timeout error. Before, a last discovery request or a
  `jwks_uri` request that failed (a status other than 200, a body over 1 MiB, a body that is not a JSON object
  or not a valid JWKS, a transport error) after the time ran out was reported as that failure.
- The class name of an error raised by your transport is cut to 80 characters in the message ("…" appended),
  like every other text there. Before, it was escaped but shown whole.

## 0.3.3

Security: the text of an error raised by your own transport never reaches an error message.

- An error raised by the transport passed as `http:` (a `Rakomi::DiscoveryError`, or any other
  `StandardError`, which now also counts as a failed request) can quote the requested URL, its authority or its
  host, the `jwks_uri` included. Its text is no longer shown, not even escaped: the message names only its
  class (`jwks: request failed: Rakomi::DiscoveryError`), as for the built-in transport, and the error is not
  kept as the `cause`. Errors of the built-in transport drop their `cause` too. A `Rakomi::DeadlineExceeded`
  raised by your transport while time is left is a failed request; once the time is up, discovery raises its
  own timeout error. Before, the message carried the transport's text, escaped.

## 0.3.2

Security: error messages escape what a document or the issuer could use to disguise them, and no request
thread outlives the time limit of `Rakomi.discover`.

- Every text from a discovery document or from the issuer in an error message (the issuer named by the
  document, the issuer passed in, a request URL, the name of a `*_endpoint` member) writes control, format
  (bidi controls such as U+202E included), line and paragraph separator characters (Unicode categories Cc, Cf,
  Zl, Zp: 0x7F, C1 and NEL included) as `\uXXXX`, and bytes that are not valid UTF-8 as `\xXX`.
- An issuer passed in that is not valid UTF-8 raises `Rakomi::ConfigurationError` instead of an `ArgumentError`.
- `Rakomi::Deadline#run` kills its worker thread however it ends: the deadline passing, the caller interrupted
  or killed while waiting, or an outer deadline winning. Before, a request run inside another run could leave
  its thread and socket behind. The built-in transport is no longer run under the deadline twice.
- A document that starts as a JSON object (`{` after any whitespace) and nests arrays and objects more than
  100 deep, or holds in a string a `\u` escape of an unpaired surrogate (`\ud800` alone, `\udc00` alone),
  stops discovery, as in the other Rakomi SDKs; the body is scanned before it is parsed, so this holds even
  when the rest is not valid JSON. Before, the next URL was tried. A document that is not a JSON object (a deep
  array or an array with such an escape included) still moves on. A body that is not valid UTF-8 now moves on
  to the next URL; before, the parser read such bytes. A member name `"\u0000"` is read like any other (now
  tested).
- The `Rakomi::Discovery` returned is frozen through and through: the struct, its configuration and JWKS, and
  every array, hash and string in them.
- The UTF-8 check runs before the scan, as in every Rakomi SDK: a body that is not valid UTF-8 moves on to the
  next URL even when it also nests too deep or holds an unpaired surrogate escape (now tested).
- "Starts as a JSON object" means `{` after JSON whitespace only (space, tab, line feed, carriage return), as in
  every Rakomi SDK: a body starting with a form feed, vertical tab, NBSP, U+2028 or a byte order mark is not
  JSON and moves on (now tested).
- The depth count of the scan never goes below zero, as in every Rakomi SDK: closing brackets before the opening
  ones (`{}}}}` followed by `[[[[…`) can no longer hide how deep a document nests.
- Error messages also escape unassigned code points (Unicode category Cn, as of the Unicode version of the
  running Ruby; noncharacters such as U+FFFF included) and private use characters (Co), as every Rakomi SDK does.
- A document holding a `/* */` or `//` comment (anywhere, before or after the object included) is not valid
  JSON and moves on to the next URL. Ruby's JSON parser reads comments and no option turns that off in every
  json version, so the scan refuses any `/` outside a string. Before, such a document was read, and a comment
  could hide brackets or a string from the scan. A comment does not hide a depth or an unpaired surrogate escape
  that stops discovery.
- The name of a `*_endpoint` member in an error message is cut to 80 characters (`…` appended), like the other
  values from a document, as well as escaped.
- The message of a `Rakomi::DiscoveryError` raised by the transport (a caller's own included), which may quote
  the requested URL or the `jwks_uri` of the document, is escaped like the rest of the error message.
- `Rakomi::Deadline#run` defers an interrupt of its caller (`Thread#kill`, `Thread#raise`, `Timeout`) from
  starting the worker until it holds it, and while it kills it: an interrupt right after the worker started no
  longer leaves it running.
- The issuer passed in is checked as UTF-8 by every check, whatever its encoding: the UTF-8 check, the blank
  check and the space and control character check read the same text, so a binary or ISO-8859-1 issuer holding
  NBSP, NEL or U+2028 is refused as not a valid URL, like a UTF-8 one.

## 0.3.1

Security: the time limit of `Rakomi.discover` covers each request from start to end, and a caller's own
transport gets the same limits as the built-in one.

- `timeout` now bounds each request as a whole: name lookup, connect, TLS handshake, headers and body. Before,
  the limit applied to each connect and each read separately, so a server sending its headers or its body a few
  bytes at a time was never cut off. Each request runs in a worker thread that is killed when the time is up.
- A transport passed as `http:` runs under the same time limit, its body is refused when it is larger than
  1 MiB, and an answer that is not `[Integer, String]` is refused. The README and the YARD of `Rakomi.discover`
  describe what such a transport must do: not follow redirects, verify TLS certificates, raise
  `Rakomi::DiscoveryError` on failure.
- `Net::HTTPBadResponse`, `Net::HTTPHeaderSyntaxError`, `Net::ProtocolError`, `Zlib` and OpenSSL errors from the
  built-in transport are raised as `Rakomi::DiscoveryError` instead of as they are. A body shorter than its
  `Content-Length` is a failed request.
- Requests send `Accept-Encoding: identity`; a compressed body is never inflated.
- Tests: `127.0.0.1.evil.com`, `localhost.evil.com` and `[::ffff:127.0.0.1]` are not loopback hosts.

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
