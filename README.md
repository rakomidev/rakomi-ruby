# rakomi-ruby

Ruby libraries for [Rakomi](https://rakomi.com).

| Gem | What it does |
|---|---|
| [`rakomi`](rakomi/) | `Rakomi::Client`: sign-in with the authorization code flow and PKCE, code exchange, refresh with rotation, revocation, logout URL, access-token verification. Standard library only. |
| [`omniauth-rakomi`](omniauth-rakomi/) | OmniAuth strategy `:rakomi` on top of `Rakomi::Client`. |

Both need Ruby 3.1 or newer.

## Development

```sh
cd rakomi && bundle install && bundle exec rake test
cd omniauth-rakomi && bundle install && bundle exec rake test
```

The tests stub HTTP and make no network calls. `conformance/v1` holds the conformance vectors shared by the Rakomi
server-side SDKs; it is copied from their source and never edited here. The `rakomi` tests run every vector.

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
