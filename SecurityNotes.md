# Security notes & production hardening

This server is correct and minimal, but a few things are intentionally deferred so the code
stays readable. Address these before deploying into your secure environment.

## Topology (identity host + admin host + shared store)

- **The two hosts share one database.** The identity server and the admin API are separate
  deployables but read/write the same store. With **SQLite** that means two OS processes writing
  one file — workable for dev (WAL), but move to **PostgreSQL** for any real deployment; it also
  removes the relative-path footgun (each host defaults the SQLite file to its own directory, so
  they only truly share data when pointed at one absolute path / server).
- **Schema ownership.** The identity host owns migrations + seeding; the admin host is a stateless
  consumer and does not migrate. In production, provision the schema with a dedicated migration
  job (not at app startup) and gate both hosts on it. The AppHost's `WaitFor(identity)` only
  covers the local dev case.
- **The admin host validates tokens against the shared signing keys (read from the DB).** This
  couples it to the store rather than to the identity server's HTTP endpoint. The alternative —
  fetching JWKS over HTTP via service discovery (`.WithReference(identity)` is already wired) —
  decouples it from the DB but adds a runtime dependency and needs a pinned issuer. Choose per
  your trust/deployment boundaries.

## Signing keys

- **Encrypt the private key at rest.** `SigningKey.PrivateKeyPem` is currently stored as
  plaintext PKCS#8. Wrap it with ASP.NET Core Data Protection, a cloud KMS, or (best) keep the
  private key inside an **HSM / KMS** and have `SigningKeyService` sign via that provider so the
  key never leaves the boundary. The `ISigning`-shaped seam is already isolated in one class.
- **Rotate on a schedule.** `GenerateKeyAsync(activate: true)` retires the current key and
  publishes both in the JWKS, so in-flight tokens keep validating. Add a hosted service (or an
  admin endpoint) to call it every N days, and prune keys past `RetiredAt + maxTokenLifetime`.
- **Cache keys.** `SigningKeyService` currently reads the DB and re-imports PEM on every
  issuance/validation. For throughput, cache the parsed `SecurityKey`s in memory and invalidate
  on rotation.

## Issuer & token validation

- **Pin a fixed `Issuer`** in configuration. The request-derived fallback is a dev convenience;
  a stable absolute URI is required so resource servers can pin it. Once set, re-enable
  `ValidateIssuer = true` on the demo `JwtBearer` config (currently off only for port-agnostic
  local testing).
- **Audience is mandatory.** Every issued token targets exactly one `aud`. Resource servers must
  validate it (the demo does). Multi-audience tokens are intentionally not supported.

## Token exchange (RFC 8693)

- **Down-scoping only.** A client can never exceed its own `AllowedScopes` in an exchange. If you
  want the *subject's* scopes to also cap the result, intersect requested scopes with the subject
  token's `scope` claim in `TokenExchangeAsync`.
- **Consider `may_act`.** To restrict which clients may act on behalf of a subject, add a
  `may_act` claim to subject tokens and enforce it during exchange.
- **Subject source.** Trust root is *this server only*. The subject token must be one we issued.
  When you add a user-facing flow (e.g. authorization code), those user tokens become the natural
  subject tokens for OBO.

## Authorization code flow

- **Antiforgery is enforced on the login form.** `/account/login` renders an antiforgery request
  token in a hidden field and validates it on POST; a missing/invalid token is rejected before
  credentials are checked. (Logout is exempt — it only clears the caller's own session.)
- **Cookies are hardened.** The session and antiforgery cookies are `HttpOnly` + `SameSite=Lax`
  (Lax is required so the OAuth redirect — a top-level GET — carries the session), and
  `SecurePolicy=Always` outside the Development environment. **Serve Production over HTTPS:** the
  antiforgery system deliberately throws rather than emit a non-secure cookie over plain HTTP, so
  the login endpoint returns 500 if you run Production without TLS. This is fail-safe by design.
- **Behind a TLS-terminating reverse proxy**, the app sees the request as HTTP and secure cookies
  will break. Add `UseForwardedHeaders` (with `ForwardedHeaders.XForwardedProto` and a configured
  list of known proxies/networks) so `Request.IsHttps` reflects the original scheme.
- **The login UI is a bare stub.** Replace with your real UI and add lockout on failed logins,
  MFA, and (if third-party clients are ever added) a consent screen. The user store hashes
  passwords with PBKDF2 and resists username enumeration via a constant-time miss path.
- **PKCE is mandatory and S256-only** — `plain` is rejected. Keep it that way; do not add `plain`.
- **Authorization codes** are single-use, 60s-lived, and stored only as SHA-256 hashes. Consider
  a background sweep to delete expired/consumed codes and refresh tokens.
- **Refresh tokens rotate** on every use; replay of a consumed token revokes the whole family for
  that subject+client. Tune `RefreshTokenLifetimeSeconds`; add absolute (not just sliding) caps if
  required, and expose a revocation endpoint (RFC 7009) if clients need explicit logout.
- **Bind tokens to the audience.** User access tokens carry a single `aud` resolved from the
  `resource` parameter (RFC 8707), validated against the client's allow-list. For OBO, consider
  additionally verifying that the exchanging service was the intended audience of the subject token.

## Admin API

- **Rotate the bootstrap admin client** (`admin-console` / `admin-secret-change-me`) immediately.
  It is seeded only so the API is reachable on first run; delete or re-secret it in any real
  deployment. Consider issuing admin credentials out-of-band rather than seeding them.
- **The admin API can create clients with any scope/audience, including `identity.admin`.**
  Treat admin tokens as the highest-privilege credential in the system. Put the `/admin` surface
  behind network policy (separate listener / mTLS / IP allow-list) in addition to the scope check.
- **Audit admin mutations.** Add structured logging of create/update/delete with the acting
  `client_id` (from the admin token's `sub`).

## Transport & operations

- **TLS everywhere.** Serve only over HTTPS; the token endpoint transmits client secrets.
- **Rate-limit `/connect/token`** and log auth failures — it is the brute-force surface for
  client secrets. `AddRateLimiter` with a per-client partition is a good fit.
- **DB provider.** SQLite is the dev default and pulls a native lib flagged with a known CVE
  (`SQLitePCLRaw.lib.e_sqlite3` — GHSA-2m69-gcr7-jv3q). Switch `UseSqlite` to Npgsql/SQL Server
  for production; it's a one-line change in `Program.cs`. Note `DateTimeOffset` columns can't be
  ordered server-side under SQLite (worked around in `SigningKeyService`).
- **Secret storage.** Client secrets are PBKDF2-HMAC-SHA256 (210k iterations, per-hash salt,
  constant-time verify). Rotate the seeded demo secret and raise iterations over time as needed.
- **Clock skew** for subject-token validation defaults to 30s; tune via `IdentityServer:ClockSkewSeconds`.
```
