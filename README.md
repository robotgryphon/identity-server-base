# Identity Server

A minimal, dependency-light OAuth 2.0 token service built on .NET 10 / ASP.NET Core. No
third-party OAuth frameworks (no Duende IdentityServer, no OpenIddict) — only first-party
Microsoft platform libraries (EF Core, `Microsoft.IdentityModel.*`, ASP.NET Core `JwtBearer`).

**Trusted service-to-service only** — all callers are services authenticating with their own
credentials; there is no interactive user login (no login page, cookies, or authorization-code
flow). User identity, when needed, is carried in a token and resolved through a pluggable
[claims provider](#users--not-stored-here).

## Supported flows

| Grant | Spec | Purpose |
|-------|------|---------|
| `client_credentials` | RFC 6749 §4.4 | Service-to-service machine tokens |
| `urn:ietf:params:oauth:grant-type:token-exchange` | RFC 8693 | Delegation / "on-behalf-of" |

Tokens are JWTs signed with **ES256** (P-256 ECDSA). Resource servers validate them offline
against the published **JWKS** — no shared secrets, no call back to this server.

## Services

The system is two independently deployable web hosts over one shared identity store:

- **`IdentityServer`** — the token + discovery/JWKS endpoints. Owns the database schema and seed data.
- **`IdentityServer.Admin`** — the client-registration admin API. A separate deployable that
  validates the identity server's admin tokens and reads/writes the same store.

## Endpoints

**`IdentityServer` host**

| Method | Path | Description |
|--------|------|-------------|
| GET  | `/.well-known/openid-configuration` | Authorization Server Metadata (RFC 8414) |
| GET  | `/.well-known/jwks.json` | Public signing keys (JWKS) |
| POST | `/connect/token` | Token endpoint (client_credentials, token-exchange) |
| GET  | `/api/whoami` | **Demo** resource server, requires a valid access token |

**`IdentityServer.Admin` host**

| Method | Path | Description |
|--------|------|-------------|
| *    | `/admin/clients` (+ `/{id}`, `/{id}/secrets`) | Client registration API (see below) |

## Running

The .NET 10 SDK lives at `~/.dotnet` on this machine but isn't on `PATH`. Either add it
permanently to your shell profile, or prefix each command:

```bash
export DOTNET_ROOT="$HOME/.dotnet"
export PATH="$HOME/.dotnet:$HOME/.dotnet/tools:$PATH"
```

The store is **SQL Server**. The AppHost runs it as a Docker container (so Docker must be
running) and injects its connection string into both hosts.

**Via the Aspire AppHost** (recommended — starts SQL Server + both hosts + dashboard/telemetry):

```bash
dotnet run --project src/IdentityServer.AppHost
# Dashboard prints a login URL; "sql", "identity", and "identity-admin" are listed with status.
# The AppHost starts the SQL Server container, injects its connection string ("identitydb") into
# both hosts, and starts the admin host only after the identity host is healthy (schema + keys).
# Headless? add:  ASPIRE_ALLOW_UNSECURED_TRANSPORT=true  and  --launch-profile http
```

**Standalone** — run either host against your own SQL Server (both read the `identitydb`
connection string; the identity host owns migrations + seeding):

```bash
CS="Server=localhost,1433;Database=identity;User Id=sa;Password=Your_password123;TrustServerCertificate=true"
ConnectionStrings__identitydb="$CS" dotnet run --project src/IdentityServer       --urls http://localhost:5080
ConnectionStrings__identitydb="$CS" dotnet run --project src/IdentityServer.Admin --urls http://localhost:5081
```

> The schema contains no JSON columns: each client's grant types, scopes, and audiences are stored
> as primitive rows in dedicated child tables. See [README-DATA.md](README-DATA.md) for the ER
> diagram and table notes.

On first start it applies EF migrations, generates a signing key, and seeds three demo clients:

- Service client — **client_id** `svc-orders`, **secret** `demo-secret-change-me`,
  grants `client_credentials` + `token-exchange`, scopes `orders.read`/`orders.write`,
  audiences `api://resource`, `api://billing`
- Gateway client — **client_id** `svc-gateway`, **secret** `gateway-secret-change-me`,
  same grants/scopes/audiences as `svc-orders` **plus** `AllowUserImpersonation` — permitted to
  mint tokens on behalf of a user from a user key (see below)
- Admin client — **client_id** `admin-console`, **secret** `admin-secret-change-me`,
  scope `identity.admin`, audience `identity-admin-api`

> Prefer runnable code? [`samples/`](samples/README.md) has two standalone `HttpClient` console
> apps — client credentials and on-behalf-of — that discover, authenticate, and call a protected
> endpoint end-to-end.

## Example: client credentials

```bash
curl -u svc-orders:demo-secret-change-me -X POST http://localhost:5080/connect/token \
  -d grant_type=client_credentials -d scope=orders.read -d resource=api://resource
```

## Example: token exchange (on-behalf-of)

A middle-tier service (`svc-orders`) receives an access token from an upstream caller and
exchanges it to call a downstream API **on behalf of** that caller. The issued token keeps `sub` =
the caller, sets `aud` = the downstream, and adds an `act` claim naming the delegate (RFC 8693
§4.1), preserving any prior `act` chain.

```bash
curl -u svc-orders:demo-secret-change-me -X POST http://localhost:5080/connect/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode "subject_token=$SUBJECT_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d scope=orders.read -d resource=api://billing
# -> access token: sub=<caller>, aud=api://billing, act={ sub: svc-orders }
```

## Example: token on behalf of a user (trusted-client impersonation)

The identity server holds no user credentials. When a **trusted** client (one flagged
`AllowUserImpersonation`) already knows *which* user a request is for, it exchanges that user's
opaque key for a user-scoped access token — no user password, no interactive login. This is the
same RFC 8693 endpoint, distinguished by a custom `subject_token_type`:

```bash
curl -u svc-gateway:gateway-secret-change-me -X POST http://localhost:5080/connect/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode "subject_token=$USER_KEY" \
  -d subject_token_type=urn:identityserver:params:oauth:token-type:user-key \
  -d scope=orders.read -d resource=api://resource
# -> access token: sub=<resolved user subject>, aud=api://resource, act={ sub: svc-gateway }
```

The server resolves `subject_token` (the user key) to a subject via the swappable
`IUserValidator` seam, and enriches the token with `IUserClaimsProvider` claims — you plug in your
own user directory without the identity server ever storing user records. The `act` claim always
names the vouching client, so the resulting token is auditable back to who impersonated whom.

Guardrails: the client must carry `AllowUserImpersonation` (else `unauthorized_client`), and an
unresolvable key yields `invalid_grant`. Grant this capability sparingly — see
[SecurityNotes.md](SecurityNotes.md).

## Admin API — client registration

Runs as its own host (`IdentityServer.Admin`), deployable independently of the identity server.
It shares no in-process state with it — only the database. It secures itself with the identity
server's own tokens: a caller must present an access token carrying the `identity.admin` scope
and the `identity-admin-api` audience (validated against the shared signing keys). No separate
API-key mechanism. A bootstrap admin client is seeded by the identity server:

- **client_id**: `admin-console`   **secret**: `admin-secret-change-me`

Below, `$IDENTITY` is the identity server's URL (issues tokens) and `$ADMIN` is the admin host's
URL (serves `/admin/clients`) — both printed in the Aspire dashboard.

```bash
# 1. get an admin token FROM the identity server
ADMIN_TOKEN=$(curl -s -u admin-console:admin-secret-change-me \
  -X POST "$IDENTITY/connect/token" \
  -d grant_type=client_credentials -d scope=identity.admin -d resource=identity-admin-api \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# 2. register a client ON THE ADMIN HOST (the generated secret is returned once)
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -X POST "$ADMIN/admin/clients" -d '{
    "clientId": "svc-billing",
    "displayName": "Billing Service",
    "allowedGrantTypes": ["client_credentials"],
    "allowedScopes": ["billing.read", "billing.write"],
    "allowedAudiences": ["api://billing"]
  }'
```

| Method | Path | Result |
|--------|------|--------|
| GET    | `/admin/clients` | List all clients (with secret metadata, never hashes) |
| POST   | `/admin/clients` | Create a client; returns a one-time generated secret |
| GET    | `/admin/clients/{clientId}` | Fetch one client |
| PATCH  | `/admin/clients/{clientId}` | Partial update (displayName, enabled, grants, scopes, audiences, lifetime) |
| DELETE | `/admin/clients/{clientId}` | Delete a client (secrets cascade) |
| POST   | `/admin/clients/{clientId}/secrets` | Add/rotate a secret; returns the plaintext once |
| DELETE | `/admin/clients/{clientId}/secrets/{secretId}` | Revoke a secret |

Secrets are shown exactly once at creation; only PBKDF2 hashes are stored. Errors are returned
as RFC 7807 problem responses (`400` validation, `404` not found, `409` duplicate id). A token
without the admin scope/audience is rejected `403`; no token is `401`.

## Project layout

Six projects, orchestrated with **.NET Aspire** (v13.4.6). Two deployable web hosts sit on top
of a shared Domain + Infrastructure core:

```
IdentityServer.slnx
src/
  IdentityServer.AppHost/          Aspire orchestrator — launches both hosts, dashboard, telemetry
    AppHost.cs                     Shared DB connection string; identity + identity-admin resources
  IdentityServer.ServiceDefaults/  OpenTelemetry, health checks, service discovery, HTTP resilience

  IdentityServer.Domain/           Dependency-free core
    Client / SigningKey / User / AuthorizationCode / RefreshToken   entities
    OAuthConstants.cs              Grant / token-type / error / claim / policy identifiers
    IdentityServerOptions.cs       Issuer, lifetimes, clock skew

  IdentityServer.Infrastructure/   EF + services, shared by both hosts (references Domain)
    Data/                          DbContext, migrations, seeder
    Services/                      SigningKey, Token, ClientAuthenticator, SecretHasher,
                                   TokenHashing, Pkce, UserStore, AuthorizationCode, RefreshToken
    Admin/                         ClientAdminService + DTOs (registration logic)
    HostingExtensions.cs           AddIdentityInfrastructure() — DbContext + service DI
    AuthenticationExtensions.cs    AddIdentityAccessTokenValidation(), AddAdminApiPolicy()

  IdentityServer/                  Token host (references Infrastructure + ServiceDefaults)
    Program.cs                     Composition root; owns migrations + seeding
    Endpoints/                     Token / Discovery + OAuth helpers

  IdentityServer.Admin/            Admin API host (references Infrastructure + ServiceDefaults)
    Program.cs                     Resource server over the shared store — no migrate/seed
    ClientAdminEndpoints.cs        /admin/clients HTTP layer
test/
  IdentityServer.UnitTests/        Service-level tests (xUnit, in-memory SQLite via EnsureCreated)
  IdentityServer.IntegrationTests/ Token-flow tests (WebApplicationFactory, SQLite-backed)
samples/                           Standalone HttpClient consumers (no project references)
  ClientCredentialsSample/         Service-to-service auth -> protected call
  OnBehalfOfSample/                Token exchange (OBO) -> protected call
sql/
  create-identity-database.sql     Hand-run schema + admin bootstrap (no EF migrations needed)
```

Both hosts call `AddServiceDefaults()` + `MapDefaultEndpoints()` (adds `/health` + `/alive`) and
share `AddIdentityInfrastructure()` so their DI wiring can't drift. The identity host owns the
schema; the admin host is a stateless consumer of it.

## Tests

```bash
dotnet test                                      # everything
dotnet test test/IdentityServer.UnitTests        # services only
dotnet test test/IdentityServer.IntegrationTests # token flows only
```

Tests run on **SQLite** (fast, no container needed): the domain model is provider-agnostic, so
`EnsureCreated` builds the same denormalized schema SQL Server gets from migrations.

- **Unit tests** cover the Infrastructure services against an in-memory SQLite database
  (`SecretHasher`, `TokenHashing`, `SigningKeyService`, `TokenService`, `ClientAuthenticator`,
  `ClientAdminService`) — including key rotation, claim enrichment, and token issue/validate
  round-trips.
- **Integration tests** boot the real identity host with `WebApplicationFactory` against a
  throwaway SQLite database and drive the flows over HTTP: discovery/JWKS, `client_credentials`
  (+ wrong secret / bad scope), token exchange (OBO), and the protected resource server.

## Before production

See [SecurityNotes.md](SecurityNotes.md). The short list: pin a fixed `Issuer`, encrypt the
signing-key column at rest (or move to KMS/HSM), run migrations as a deploy step (not at app
startup) against your managed SQL Server, serve over TLS, and enforce startup ordering / schema
provisioning for the admin host in your deployment.
