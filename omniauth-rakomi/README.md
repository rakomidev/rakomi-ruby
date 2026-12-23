# omniauth-rakomi

[OmniAuth](https://github.com/omniauth/omniauth) strategy for signing users in with [Rakomi](https://rakomi.com).
Every OAuth step is done by `Rakomi::Client` of the [`rakomi`](../rakomi/) gem: the authorization code flow with
PKCE S256, `state` and `nonce`, the RFC 9207 issuer check of the callback, the code exchange with client
authentication and ID token verification, and RP-initiated logout.

## Install

```ruby
# Gemfile
gem "omniauth-rakomi"
```

## Use

Create an OAuth client in the Rakomi dashboard with the redirect URI `https://<your app>/auth/rakomi/callback`.

```ruby
# config/initializers/omniauth.rb (Rails) or your Rack builder
OmniAuth.config.full_host = "https://app.example.com" # or set redirect_uri below

Rails.application.config.middleware.use OmniAuth::Builder do
  provider :rakomi,
           # The issuer of the environment whose users sign in: the exact `iss` its tokens carry,
           # e.g. https://api.rakomi.com/t/tn_...
           issuer: ENV.fetch("RAKOMI_ISSUER"),
           client_id: ENV.fetch("RAKOMI_CLIENT_ID"),
           client_secret: ENV.fetch("RAKOMI_CLIENT_SECRET"),
           post_logout_redirect_uri: "https://app.example.com/signed-out"
end
```

| Option | Default | |
|---|---|---|
| `issuer` | none, required | As in `Rakomi::Client`: an `https` URL (plain `http` only on `localhost`, `127.0.0.1`, `[::1]`), compared exactly. |
| `client_id` | none, required | |
| `client_secret` | none | Without it the client is public. |
| `client_auth_method` | `"client_secret_basic"` | Or `"client_secret_post"`. |
| `scope` | `"openid profile email"` | |
| `redirect_uri` | `full_host` + `/auth/rakomi/callback` | Must be the URI registered for the client. |
| `authorize_params` | `{}` | Extra parameters of every authorization request: `prompt`, `login_hint`, `resource`, `ui_locales`, `max_age`, `acr_values`. |
| `post_logout_redirect_uri` | none | Where the issuer sends the browser after sign-out. |
| `logout_path` | `/auth/rakomi/logout` | |
| `clock_tolerance` | `30` | Seconds of clock skew accepted on the ID token. |
| `timeout` | `10` | Seconds for each request to the token or revocation endpoint (a refresh at most 6) and for each discovery or key set read, as `Rakomi::Client.new(timeout:)`. |

A sign-in request (`POST /auth/rakomi`) may carry `prompt`, `login_hint`, `ui_locales`, `max_age` and `acr_values`;
they are passed on to the authorization request. OmniAuth 2 starts the flow only on a POST; protect it against CSRF
(in Rails, with `omniauth-rails_csrf_protection`).

Without a valid `issuer` the strategy raises `OmniAuth::Rakomi::ConfigurationError` when it is built, before any
network call; with `OmniAuth::Builder` that is the first request through it. When you set options in a `setup` phase,
a request without a valid issuer fails with the OmniAuth failure message `missing_issuer` or `invalid_issuer`.

## The callback

The sign-in request keeps its `state`, `nonce` and PKCE verifier in the session (under `"omniauth.rakomi.authorize"`)
and the callback takes them out, so each callback is used once. The callback then:

1. compares `state` (a mismatch, or no sign-in request in the session, fails with `csrf_detected`);
2. checks that `iss` names the issuer exactly (`oauth_issuer_mismatch`);
3. turns an `error` parameter into its failure message, for example `oauth_access_denied`;
4. exchanges the code with the client's authentication and verifies the ID token, its `nonce` included.

`request.env["omniauth.auth"]` then holds `uid` (the `sub` claim), `info` (`name`, `email`, `email_verified`,
`nickname`, `first_name`, `last_name`, `image` when the ID token has them), `credentials` (`token`, `token_type`,
`refresh_token`, `id_token`, `scope`, `expires_at`) and `extra.raw_info` (the ID token claims).

Failure messages: `csrf_detected`; `missing_issuer` and `invalid_issuer`; `discovery_failed`; `missing_id_token`
(the answer has no ID token); otherwise the error code of the `rakomi` gem with `_` for `/`, for example
`oauth_invalid_grant`, `oauth_invalid_client`, `token_invalid_nonce` or `token_expired`.

A token answer the callback does not hand to your app (an unusable answer, an ID token that fails verification, an
answer without an ID token) has its refresh token and then its access token revoked at the issuer (RFC 7009) before
the callback fails. A failed revocation is logged without the token and does not change the failure.

The refresh token in `credentials` is rotated on every use: call `Rakomi::Client#refresh_token` and store the new
refresh token before you use the new access token (see the [`rakomi` README](../rakomi/README.md)).

## Sign-out

A POST or a DELETE to `/auth/rakomi/logout` redirects the browser to the issuer's `end_session_endpoint` (OpenID
Connect RP-Initiated Logout 1.0) with `client_id`, `post_logout_redirect_uri` when set, a new `state`, kept in the
session under `"omniauth.rakomi.logout_state"`, and `id_token_hint` when your app kept the ID token of the sign-in in
the session under `"omniauth.rakomi.id_token"` (the strategy takes it out of the session).

The sign-out runs only on a POST or a DELETE that passes `OmniAuth.config.request_validation_phase`, the same check
as the sign-in request; a request that fails it ends with `authenticity_error`. A GET goes on to your app and signs
nobody out, so another site cannot sign your users out with a link. Without an `end_session_endpoint` the request
goes on to your app.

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

The session keys follow the strategy's `name`. Keep your app's session until the browser comes back: the sign-out
reads the ID token and the CSRF token from it, and the return page reads the `state`.

## License

MIT, see [LICENSE](LICENSE).
