# Data model

The identity store runs on **SQL Server**. It backs a trusted service-to-service token service —
just registered clients and signing keys; there is no user, session, authorization-code, or
refresh-token state. The schema contains **no JSON columns** — every value is a primitive, bounded
column. Where a client has a collection (grant types, scopes, audiences) it is modelled as a
dedicated child table of `(Id, FK, Value)` rows rather than a serialized blob.

Migrations live in [`src/IdentityServer.Infrastructure/Data/Migrations`](src/IdentityServer.Infrastructure/Data/Migrations);
the model is defined in [`IdentityDbContext`](src/IdentityServer.Infrastructure/Data/IdentityDbContext.cs).

## Creating the schema without EF migrations

For environments that manage their own schema, [`sql/create-identity-database.sql`](sql/create-identity-database.sql)
creates every table (with keys, foreign keys, and indexes) and seeds the **`admin-console`** client
— the minimum needed to start using the admin API. Run it once in your target database:

```bash
sqlcmd -S <server> -d <database> -U <user> -P <pwd> -C -i sql/create-identity-database.sql
```

Then tell the app not to manage the schema itself:

| Option (`IdentityServer:…`) | Default | Set to `false` when… |
|-----------------------------|---------|----------------------|
| `AutoMigrate` | `true` | the schema is applied by the SQL script (skips EF migrate/create at start-up) |
| `SeedDemoData` | `true` | clients are provisioned externally (skips seeding svc-orders/admin-console) |

```bash
# e.g. run a host against an externally-managed database:
ConnectionStrings__identitydb="Server=…;Database=…;User Id=…;Password=…;TrustServerCertificate=true" \
  IdentityServer__AutoMigrate=false IdentityServer__SeedDemoData=false \
  dotnet run --project src/IdentityServer
```

The script also records the migration in `__EFMigrationsHistory`, so if you leave `AutoMigrate`
at its default the app's start-up migration simply finds the schema current and does nothing. The
identity server still generates its ES256 signing key on first start (a plain `INSERT`).
Seeded secret: `admin-console` / `admin-secret-change-me` — **rotate it before real use.**

## Entity–relationship diagram

```mermaid
erDiagram
    Clients ||--o{ ClientGrantType : "allowed grant types"
    Clients ||--o{ ClientScope     : "allowed scopes"
    Clients ||--o{ ClientAudience  : "allowed audiences"
    Clients ||--o{ ClientSecrets   : "hashed secrets"

    Clients {
        string ClientId PK "max 200"
        string DisplayName "max 200"
        bool   Enabled
        int    AccessTokenLifetimeSeconds "null = server default"
        bool   AllowUserImpersonation "may mint tokens on behalf of a user"
    }
    ClientGrantType {
        int    Id PK "identity"
        string ClientId FK "max 200"
        string Value "max 400"
    }
    ClientScope {
        int    Id PK "identity"
        string ClientId FK "max 200"
        string Value "max 400"
    }
    ClientAudience {
        int    Id PK "identity"
        string ClientId FK "max 200"
        string Value "max 400"
    }
    ClientSecrets {
        int    Id PK "identity"
        string ClientId FK "max 200"
        string Hash "PBKDF2, max 400"
        string Description "null"
        datetimeoffset CreatedAt
        datetimeoffset ExpiresAt "null = never"
    }

    SigningKeys {
        string Kid PK "max 100"
        string Algorithm "ES256"
        string PrivateKeyPem "PKCS8 PEM, max 4000"
        datetimeoffset CreatedAt
        datetimeoffset RetiredAt "null = active/current"
        bool   IsActive
    }
```

**Legend.** `PK` primary key · `FK` foreign key (all `ON DELETE CASCADE`) · `||--o{` is a
one-to-many parent→child relationship enforced by a foreign key. Attribute types are logical;
`max N` is the `nvarchar(N)` length. Exact SQL types are in the notes below.

> `SigningKeys` stands alone — it holds the server's own keys, unrelated to any client.

## Notes on the key tables

### `Clients` and its value tables — the heart of the denormalization

A client's three string collections each live in their own table:

| Collection | Table | Column | Example rows |
|-----------|-------|--------|--------------|
| Grant types | `ClientGrantType` | `Value nvarchar(400)` | `client_credentials`, `urn:…:token-exchange` |
| Scopes | `ClientScope` | `Value nvarchar(400)` | `orders.read`, `orders.write` |
| Audiences | `ClientAudience` | `Value nvarchar(400)` | `api://resource`, `api://billing` |

- Each row is `Id` (identity PK) + `ClientId` (FK, cascade) + `Value`, with a **unique index on
  `(ClientId, Value)`** so a value can't be listed twice for a client.
- In code these surface as `IReadOnlyList<string>` facades (`AllowedScopes`, `AllowedGrantTypes`,
  `AllowedAudiences`) and are auto-included when a client loads, so callers never touch the child
  tables directly.
- Deleting a client cascades to all three value tables and to `ClientSecrets`.
- Scalar client settings live on `Clients` itself: `Enabled`, an optional per-client
  `AccessTokenLifetimeSeconds`, and `AllowUserImpersonation`. All clients are confidential (they
  authenticate with a secret). `AllowUserImpersonation` is the per-client gate for the
  user-key token exchange — only clients with this bit set may mint a token on behalf of a user
  (see the impersonation example in the README and the caution in `SecurityNotes.md`).

### `ClientSecrets` — rotatable, hashed credentials

A client may hold several secrets to allow overlap during rotation. Only the **PBKDF2 hash**
(`Hash nvarchar(400)`) is stored (never the plaintext); `ExpiresAt` (nullable) phases a secret out.
Verification is constant-time and any active, unexpired secret matches.

### `SigningKeys` — the ES256 keys behind every token

One row per key. Exactly one row has `IsActive = 1` and `RetiredAt = NULL` — the key used to
**sign** new tokens. Rotation inserts a new active key and stamps `RetiredAt` on the previous one;
retired keys are kept (and still published in the JWKS) so tokens signed under them keep validating
until they expire. `PrivateKeyPem nvarchar(4000)` holds the PKCS#8 private key — **encrypt this
column at rest (KMS/HSM) in production** (see [SecurityNotes.md](SecurityNotes.md)).

### Users — not stored here

The identity server owns no user table. When a token carries a user subject (e.g. through
token-exchange), extra claims for that subject are looked up through a swappable abstraction —
[`IUserClaimsProvider`](src/IdentityServer.Domain/Users/IUserClaimsProvider.cs):

- **`IUserClaimsProvider.GetClaimsAsync(subject)`** — return the `Claim`s (name, email, roles) to
  embed in the token being generated for that subject.

The default (`NullUserClaimsProvider`) adds nothing; register your own after
`AddIdentityInfrastructure()` to plug in your directory/user service.

## Cross-cutting conventions

- **Secrets are never stored in the clear.** Client secrets are PBKDF2 hashes.
- **All timestamps are `datetimeoffset`** (UTC), so lifetime/expiry comparisons are unambiguous.
- **No `nvarchar(max)`, no JSON.** Every string column is length-bounded; every list is a child
  table of primitive rows.
