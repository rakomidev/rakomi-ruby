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
at most 5 minutes after the issuer publishes it; a failed one is not kept.

`issuer` has no default and is never looked up from anything else. Every environment of a Rakomi tenant is its
own issuer with its own keys; the strategy discovers the endpoints and keys of the issuer you set and checks that
the discovery document and every `id_token` name exactly that issuer. Without a valid `issuer` (an `https` URL
with no user information, query or fragment; `http` only for `localhost`) the strategy raises
`OmniAuth::Rakomi::ConfigurationError` when it is built, before any network call; with `OmniAuth::Builder` that
is the first request through it. When you set options in a `setup` phase, a sign-in, callback or logout request
without a valid issuer fails with the OmniAuth failure message `missing_issuer` or `invalid_issuer`.

OmniAuth 2 starts the flow only on a POST to `/auth/rakomi`; protect that request against CSRF (in Rails, with
`omniauth-rails_csrf_protection`). After the callback, `request.env["omniauth.auth"]` holds the user, with
`uid` set to the `sub` claim.

## License

MIT, see [LICENSE](LICENSE).
