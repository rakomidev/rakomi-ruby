# omniauth-rakomi

[OmniAuth](https://github.com/omniauth/omniauth) strategy for signing users in with
[Rakomi](https://rakomi.com). It is a thin subclass of
[`omniauth_openid_connect`](https://github.com/omniauth/omniauth_openid_connect) with Rakomi defaults, and it
discovers the issuer with [`rakomi`](../rakomi/) instead of `omniauth_openid_connect`'s own discovery:

| Option | Default |
|---|---|
| `name` | `rakomi` |
| `issuer` | none, required (see below) |
| `discovery` | `true` (endpoints and keys come from `Rakomi.discover`) |
| `response_type` | `code` |
| `pkce` | `true` |
| `scope` | `[:openid, :email, :profile]` |

Every other `omniauth_openid_connect` option works as documented there.

## Install

```ruby
# Gemfile
gem "omniauth-rakomi"
```

## Use

Create an OAuth client in the Rakomi dashboard with the redirect URI `https://<your app>/auth/rakomi/callback`.

```ruby
# config/initializers/omniauth.rb (Rails) or your Rack builder
Rails.application.config.middleware.use OmniAuth::Builder do
  provider :rakomi,
           # The issuer of the environment whose users sign in: the exact `iss` value its tokens carry,
           # e.g. https://api.rakomi.com/t/tn_...
           issuer: ENV.fetch("RAKOMI_ISSUER"),
           client_options: {
             identifier: ENV.fetch("RAKOMI_CLIENT_ID"),
             secret: ENV.fetch("RAKOMI_CLIENT_SECRET"),
             redirect_uri: "https://app.example.com/auth/rakomi/callback"
           }
end
```

Discovery is `Rakomi.discover` with its checks: RFC 8414 metadata first, then the OpenID Connect discovery
document; the exact issuer; `https` endpoints only; no redirects; at most 1 MiB per document; 10 seconds for the
whole discovery (see the [`rakomi` README](../rakomi/README.md)). When discovery fails, the sign-in, callback or
logout request fails with the OmniAuth failure message `discovery_failed`. A successful discovery is kept per
issuer for 5 minutes (`OmniAuth::Rakomi::DiscoveryCache::TTL`, at most 32 issuers), so a new signing key is used
at most 5 minutes after the issuer publishes it; a failed one is not kept. Requests that find no kept discovery
for the same issuer at the same time share one discovery and its result or error. A request timeout or a killed
thread (`Rack::Timeout`, `Thread#raise`, `Thread#kill`) that hits the request running it still ends it, so the
others wake up and discover again. A request waits for another one's discovery at most 15 seconds
(`OmniAuth::Rakomi::DiscoveryCache::WAIT_LIMIT`) and then runs its own, which has the 10-second limit of
`Rakomi.discover`: plan for a request to spend up to about 25 seconds in discovery. A discovery that lands after
the waiting requests gave it up is not kept. `Rakomi.discover` runs with the interrupt handling of the request
that runs it: a deferral you set with `Thread.handle_interrupt` around the request holds there too.

`issuer` has no default and is never looked up from anything else. Every environment of a Rakomi tenant is its
own issuer with its own keys; the strategy discovers the endpoints and keys of the issuer you set and checks that
the discovery document and every `id_token` name exactly that issuer. Without a valid `issuer` (an `https` URL
with no user information, query or fragment; `http` only for `localhost`) the strategy raises
`OmniAuth::Rakomi::ConfigurationError` when it is built, before any network call; with `OmniAuth::Builder` that
is the first request through it. When you set options in a `setup` phase, a sign-in, callback or logout request
without a valid issuer fails with the OmniAuth failure message `missing_issuer` or `invalid_issuer`.

### Client authentication

The token request redeems the code with the `redirect_uri` and the PKCE `code_verifier` (S256) of the sign-in
request, and authenticates the client with HTTP Basic (`client_secret_basic`): `identifier` and `secret`, each
form-encoded first (RFC 6749, section 2.3.1). A Rakomi issuer accepts Basic on every grant. To send the
credentials in the body instead (`client_secret_post`), set `client_auth_method: :post` next to `issuer`. The
strategy uses one method per request, never both; the revocation request of a dropped token answer uses the same
one. The tests run the sign-in configured as above, with either method, against a token endpoint that applies
these rules.

### Redirects from the token and userinfo endpoints

The token request (`rack-oauth2`) and the userinfo request (`openid_connect`) go through Faraday clients built
without the `follow_redirects` middleware, so a 3xx answer from either endpoint ends the callback with an OmniAuth
failure and is never followed; the tests cover 302, 307 and 308. Do not add `follow_redirects` through
`Rack::OAuth2.http_config` or `OpenIDConnect.http_config` (or any other global Faraday configuration they pick
up): a followed 307 or 308 resends the token request, with the authorization code and the PKCE `code_verifier`,
to the host named in `Location`, and a followed userinfo request carries the access token there. The revocation
request of a dropped token answer goes through the same `rack-oauth2` client. The token and revocation requests
time out after 5 seconds to connect or 10 seconds for a read or write. The logout is a browser redirect to
`end_session_endpoint`; the strategy makes no request to it.

OmniAuth 2 starts the flow only on a POST to `/auth/rakomi`; protect that request against CSRF (in Rails, with
`omniauth-rails_csrf_protection`). After the callback, `request.env["omniauth.auth"]` holds the user, with
`uid` set to the `sub` claim.

### A token answer the callback does not hand to your app

When the callback receives a token answer and then drops it (its `id_token` fails verification, it has no
usable access token, or the userinfo request fails), the strategy revokes the refresh token of that answer at
the issuer's `revocation_endpoint` (RFC 7009) with the client credentials of the token request, and the callback
ends with an OmniAuth failure as before. A failed revocation is logged as a warning without the token and does
not change the failure. An answer handed to your app is never revoked: its tokens are yours, in
`request.env["omniauth.auth"].credentials`.

### Sign-out

A POST or a DELETE to `/auth/rakomi/logout` redirects the browser to the issuer's `end_session_endpoint` (OpenID Connect
RP-Initiated Logout 1.0) with:

- `client_id`, the `identifier` of `client_options`;
- `post_logout_redirect_uri`, when you set the `post_logout_redirect_uri` option. The issuer redirects back only
  to a URI registered for that client, compared exactly;
- `state`, a new random value for each sign-out, kept in the session under `"omniauth.rakomi.logout_state"`;
- `id_token_hint`, when your app kept the ID token of the sign-in in the session under
  `"omniauth.rakomi.id_token"`. The strategy takes it out of the session.

The sign-out runs only on a POST or a DELETE that passes the same check as the sign-in request,
`OmniAuth.config.request_validation_phase` (in Rails, `omniauth-rails_csrf_protection` checks the Rails CSRF
token there). A request that fails the check ends with the OmniAuth failure message `authenticity_error`. A GET, or
any other method, goes on to your app and signs nobody out, so another site cannot sign your users out with a
link or an image. Send the sign-out as a form; `method: :delete` works too (Rails turns the POST into a
DELETE before the strategy sees it):

```erb
<%= button_to "Sign out", "/auth/rakomi/logout", method: :post, data: { turbo: false } %>
```

```ruby
# After the callback:
session["omniauth.rakomi.id_token"] = request.env["omniauth.auth"].credentials.id_token

# On the page at post_logout_redirect_uri:
expected = session.delete("omniauth.rakomi.logout_state")
if expected && Rack::Utils.secure_compare(expected, params[:state].to_s)
  reset_session # the issuer ended its session; now end your app's own
end
```

The keys follow the strategy's `name` (`"omniauth.<name>.id_token"`, `"omniauth.<name>.logout_state"`). Keep your
app's session until the browser comes back: the sign-out reads the ID token and the CSRF token from it, and the
return page reads the `state`, so a `reset_session` before the sign-out loses all three. End your app's session
on the page at `post_logout_redirect_uri`, after the `state` matches. If the browser does not come back from the
issuer, your app's session lasts until it expires. The strategy redirects without calling your app. Without an `end_session_endpoint` in the issuer's discovery document the request goes on to your app.
`data: { turbo: false }` makes the button a plain form post, so the browser follows the redirect to the issuer.

## License

MIT, see [LICENSE](LICENSE).
