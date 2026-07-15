# Security notes & production hardening

This server is correct and minimal, but a few things are intentionally deferred so the code
stays readable. Address these before deploying into your secure environment.

## Topology (identity host + admin host + shared store)

- **The two hosts share one database** (SQL Server). Both read the `identitydb` connection string;
  the AppHost runs SQL Server as a container and injects that string into both. In production point
  them at a managed SQL Server instance. Tests run on SQLite — the model is provider-agnostic.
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
- **Subject source.** Trust root is *this server only*. The subject token must be one we issued
  (to a service, via client_credentials — there is no user login here).
- **Bind tokens to the audience.** Access tokens carry a single `aud` resolved from the `resource`
  parameter (RFC 8707), validated against the client's allow-list. For OBO, consider additionally
  verifying that the exchanging service was the intended audience of the subject token.

## User impersonation (`AllowUserImpersonation`)

A client flagged `AllowUserImpersonation` can present a **user key** as the `subject_token` (with
`subject_token_type = urn:identityserver:params:oauth:token-type:user-key`) and receive a token
whose `sub` is that user — **without any user credential**. The client *is* the trust anchor here,
so treat the flag as a high-privilege grant:

- **Grant it to as few clients as possible**, and never to a client whose secret is broadly
  distributed. A leaked secret on such a client means the holder can mint a token for *any* user
  the `IUserValidator` resolves. Prefer stronger client auth (mTLS / private-key JWT) for these
  clients over a shared secret.
- **The `act` claim is your audit trail.** Every impersonated token carries `act = { sub: <client> }`
  naming the vouching client. Log issuance with both `sub` and `act.sub` so impersonation is
  reconstructable after the fact; resource servers should log it too.
- **Constrain the blast radius** with the same tools as any client: minimal `AllowedScopes`,
  minimal `AllowedAudiences`, and a short `AccessTokenLifetimeSeconds` for impersonation-capable
  clients so a minted user token is short-lived.
- **`IUserValidator` is the authorization boundary.** It decides which keys resolve to which
  subjects; a permissive implementation (e.g. one that accepts any key) turns the flag into
  unrestricted user minting. Validate that the user is active/authorized there, not just that the
  key is well-formed. The demo `DemoUserValidator` resolves a single hard-coded key — replace it.
- **Rotate the seeded `svc-gateway`** (`gateway-secret-change-me`) or delete it before real use;
  it exists only to exercise the flow.

## No interactive login

This is a trusted service-to-service token service: there is **no user login page, cookie session,
antiforgery, authorization-code flow, refresh tokens, or PKCE**. All callers are services that
authenticate to `/connect/token` with their own client secret. User identity, when present, rides
in a token's `sub` and is enriched via `IUserClaimsProvider` (the server stores no user data). If
you ever reintroduce a browser-facing flow, restore CSRF protection, hardened cookies, and PKCE.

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
- **DB provider.** The app runs on **SQL Server** (migrations live in `Infrastructure/Data/Migrations`,
  applied at startup by the identity host, or as a deploy step in production). The schema is fully
  denormalized to primitive columns — no JSON: each client's grant types / scopes / audiences
  are child tables of `(FK, Value)` rows. Use a strong SA
  password / managed identity and TLS to the database, not the demo container password.
- **Secret storage.** Client secrets are PBKDF2-HMAC-SHA256 (210k iterations, per-hash salt,
  constant-time verify). Rotate the seeded demo secret and raise iterations over time as needed.
- **Clock skew** for subject-token validation defaults to 30s; tune via `IdentityServer:ClockSkewSeconds`.
```
