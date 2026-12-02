# Changelog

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
