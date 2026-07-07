# Identity Server

A minimal, dependency-light OAuth 2.0 authorization server built on .NET 10 / ASP.NET Core.
No third-party OAuth frameworks (no Duende IdentityServer, no OpenIddict) — only first-party
Microsoft platform libraries (EF Core, `Microsoft.IdentityModel.*`, ASP.NET Core `JwtBearer`).

## Supported flows

| Grant | Spec | Purpose |
|-------|------|---------|
| `client_credentials` | RFC 6749 §4.4 | Service-to-service machine tokens |
| `authorization_code` + PKCE | RFC 6749 §4.1 / RFC 7636 | Interactive user login (public & confidential clients) |
| `refresh_token` | RFC 6749 §6 | Long-lived sessions; rotated with reuse detection |
| `urn:ietf:params:oauth:grant-type:token-exchange` | RFC 8693 | Delegation / "on-behalf-of" |

Tokens are JWTs signed with **ES256** (P-256 ECDSA). Resource servers validate them offline
against the published **JWKS** — no shared secrets, no call back to this server.

## Services

The system is two independently deployable web hosts over one shared identity store:

- **`IdentityServer`** — the OAuth/OIDC endpoints (token, authorize, login, discovery, JWKS).
  Owns the database schema and seed data.
- **`IdentityServer.Admin`** — the client-registration admin API. A separate deployable that
  validates the identity server's admin tokens and reads/writes the same store.

## Endpoints

**`IdentityServer` host**

| Method | Path | Description |
|--------|------|-------------|
| GET  | `/.well-known/openid-configuration` | Authorization Server Metadata (RFC 8414) |
| GET  | `/.well-known/jwks.json` | Public signing keys (JWKS) |
| GET  | `/connect/authorize` | Authorization endpoint (auth code + PKCE) |
| POST | `/connect/token` | Token endpoint (all grants) |
| GET/POST | `/account/login`, `/account/logout` | Interactive login (session cookie) |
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

> The schema contains no JSON columns: each client's grant types, scopes, audiences, and redirect
> URIs (and each token's scopes) are stored as primitive rows in dedicated child tables. See
> [README-DATA.md](README-DATA.md) for the ER diagram and table notes.

On first start it applies EF migrations, generates a signing key, and seeds a demo client:

Seeded principals:

- Confidential service — **client_id** `svc-orders`, **secret** `demo-secret-change-me`,
  scopes `orders.read`/`orders.write`, audiences `api://resource`, `api://billing`
- Public web client — **client_id** `web-portal` (no secret, PKCE), redirect
  `http://localhost:5080/callback`, audience `api://resource`
- Demo user — **username** `alice`, **password** `Passw0rd!`

> Prefer runnable code? [`samples/`](samples/README.md) has two standalone `HttpClient` console
> apps — client credentials and on-behalf-of — that discover, authenticate, and call a protected
> endpoint end-to-end.

## Example: client credentials

```bash
curl -u svc-orders:demo-secret-change-me -X POST http://localhost:5080/connect/token \
  -d grant_type=client_credentials -d scope=orders.read -d resource=api://resource
```

## Example: authorization code + PKCE

Interactive flow that mints a **user** token. In a browser the user is redirected to
`/account/login`; below it's driven with curl. PKCE is mandatory (S256 only).

```bash
# 1. PKCE pair
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -binary -sha256 | openssl base64 | tr '+/' '-_' | tr -d '=')

# 2. establish a login session (browser does this via the /account/login form)
curl -s -c cookies.txt -X POST http://localhost:5080/account/login \
  -d username=alice -d 'password=Passw0rd!' -d 'returnUrl=/' -o /dev/null

# 3. authorize -> 302 to redirect_uri?code=...
LOC=$(curl -s -o /dev/null -w '%{redirect_url}' -b cookies.txt -G http://localhost:5080/connect/authorize \
  --data-urlencode response_type=code --data-urlencode client_id=web-portal \
  --data-urlencode redirect_uri=http://localhost:5080/callback \
  --data-urlencode 'scope=orders.read offline_access' --data-urlencode state=xyz \
  --data-urlencode resource=api://resource \
  --data-urlencode "code_challenge=$CHALLENGE" --data-urlencode code_challenge_method=S256)
CODE=$(echo "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')

# 4. redeem the code (public client: no secret, PKCE verifier instead)
curl -s -X POST http://localhost:5080/connect/token \
  -d grant_type=authorization_code -d "code=$CODE" \
  -d redirect_uri=http://localhost:5080/callback -d client_id=web-portal \
  --data-urlencode "code_verifier=$VERIFIER"
# -> { "access_token": "...", "refresh_token": "...", ... }  (offline_access requested)
```

Refresh (rotates the refresh token; replaying a spent one revokes the whole family):

```bash
curl -s -X POST http://localhost:5080/connect/token \
  -d grant_type=refresh_token -d "refresh_token=$REFRESH" -d client_id=web-portal
```

## Example: token exchange (on-behalf-of)

The realistic chain: `web-portal` obtains a user token (above); the `svc-orders` API receives it
and exchanges it to call a downstream API **on behalf of the user**. The issued token keeps
`sub` = the user, sets `aud` = the downstream, and adds an `act` claim naming the delegate
(RFC 8693 §4.1), preserving any prior `act` chain.

```bash
curl -u svc-orders:demo-secret-change-me -X POST http://localhost:5080/connect/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode "subject_token=$USER_ACCESS_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d scope=orders.read -d resource=api://billing
# -> access token: sub=<alice>, aud=api://billing, act={ sub: svc-orders }
```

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

  IdentityServer/                  OAuth host (references Infrastructure + ServiceDefaults)
    Program.cs                     Composition root; owns migrations + seeding
    Endpoints/                     Token / Authorize / Account / Discovery + OAuth helpers

  IdentityServer.Admin/            Admin API host (references Infrastructure + ServiceDefaults)
    Program.cs                     Resource server over the shared store — no migrate/seed
    ClientAdminEndpoints.cs        /admin/clients HTTP layer
test/
  IdentityServer.UnitTests/        Service-level tests (xUnit, in-memory SQLite via EnsureCreated)
  IdentityServer.IntegrationTests/ Auth-flow tests (WebApplicationFactory, SQLite-backed)
samples/                           Standalone HttpClient consumers (no project references)
  ClientCredentialsSample/         Service-to-service auth -> protected call
  OnBehalfOfSample/                Token exchange (OBO) -> protected call
```

Both hosts call `AddServiceDefaults()` + `MapDefaultEndpoints()` (adds `/health` + `/alive`) and
share `AddIdentityInfrastructure()` so their DI wiring can't drift. The identity host owns the
schema; the admin host is a stateless consumer of it.

## Tests

```bash
dotnet test                                      # everything (59 tests)
dotnet test test/IdentityServer.UnitTests        # services only
dotnet test test/IdentityServer.IntegrationTests # auth flows only
```

Tests run on **SQLite** (fast, no container needed): the domain model is provider-agnostic, so
`EnsureCreated` builds the same denormalized schema SQL Server gets from migrations.

- **Unit tests** cover the Infrastructure services against an in-memory SQLite database
  (`SecretHasher`, `PkceValidator`, `TokenHashing`, `SigningKeyService`, `TokenService`,
  `AuthorizationCodeService`, `RefreshTokenService`, `UserStore`, `ClientAuthenticator`,
  `ClientAdminService`) — including key rotation, code single-use, refresh reuse-detection,
  and token issue/validate round-trips.
- **Integration tests** boot the real identity host with `WebApplicationFactory` against a
  throwaway SQLite database and drive the flows over HTTP: discovery/JWKS, `client_credentials`
  (+ wrong secret / bad scope), the full authorization-code + PKCE login → code → token, refresh
  rotation with reuse rejection, token exchange (OBO), and the protected resource server.

## Before production

See [SecurityNotes.md](SecurityNotes.md). The short list: pin a fixed `Issuer`, encrypt the
signing-key column at rest (or move to KMS/HSM), run migrations as a deploy step (not at app
startup) against your managed SQL Server, serve over TLS, and enforce startup ordering / schema
provisioning for the admin host in your deployment.
