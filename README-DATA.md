# Data model

The identity store runs on **SQL Server**. The schema contains **no JSON columns** — every value
is a primitive, bounded column. Where the domain has a collection (a client's grant types, scopes,
audiences, redirect URIs; a token's scopes) it is modelled as a dedicated child table of
`(Id, FK, Value)` rows rather than a serialized blob.

Migrations live in [`src/IdentityServer.Infrastructure/Data/Migrations`](src/IdentityServer.Infrastructure/Data/Migrations);
the model is defined in [`IdentityDbContext`](src/IdentityServer.Infrastructure/Data/IdentityDbContext.cs).

## Entity–relationship diagram

```mermaid
erDiagram
    Clients ||--o{ ClientGrantType   : "allowed grant types"
    Clients ||--o{ ClientScope       : "allowed scopes"
    Clients ||--o{ ClientAudience    : "allowed audiences"
    Clients ||--o{ ClientRedirectUri : "redirect URIs"
    Clients ||--o{ ClientSecrets     : "hashed secrets"
    AuthorizationCodes ||--o{ AuthorizationCodeScope : "granted scopes"
    RefreshTokens      ||--o{ RefreshTokenScope      : "granted scopes"

    Clients {
        string ClientId PK "max 200"
        string DisplayName "max 200"
        bool   Enabled
        int    AccessTokenLifetimeSeconds "null = server default"
        bool   RequirePkce
        bool   RequireClientSecret "false = public client"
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
    ClientRedirectUri {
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

    Users {
        string Id PK "max 100, the sub claim"
        string Username UK "max 200"
        string PasswordHash "PBKDF2, max 400"
        string DisplayName "max 200"
        bool   Enabled
    }

    AuthorizationCodes {
        string CodeHash PK "SHA-256, max 100"
        string ClientId "to Clients by value"
        string SubjectId "to Users.Id by value"
        string RedirectUri "max 2000"
        string Audience "null"
        string CodeChallenge "PKCE, max 200"
        string CodeChallengeMethod "S256"
        datetimeoffset CreatedAt
        datetimeoffset ExpiresAt
        bool   Consumed
    }
    AuthorizationCodeScope {
        int    Id PK "identity"
        string CodeHash FK "max 100"
        string Value "max 400"
    }

    RefreshTokens {
        string TokenHash PK "SHA-256, max 100"
        string ClientId "to Clients by value"
        string SubjectId "to Users.Id by value, indexed"
        string Audience "null"
        datetimeoffset CreatedAt
        datetimeoffset ExpiresAt
        datetimeoffset ConsumedAt "null = live; set = spent"
    }
    RefreshTokenScope {
        int    Id PK "identity"
        string TokenHash FK "max 100"
        string Value "max 400"
    }
```

**Legend.** `PK` primary key · `FK` foreign key (all `ON DELETE CASCADE`) · `UK` unique. `||--o{`
is a one-to-many parent→child relationship enforced by a foreign key. Attribute types are logical;
`max N` is the `nvarchar(N)` length. Exact SQL types are listed in the notes below.

> **Not every reference is a foreign key.** `AuthorizationCodes` / `RefreshTokens` carry `ClientId`
> and `SubjectId` as plain values ("by value" above) — there is deliberately **no** FK to `Clients`
> / `Users`. These are short-lived operational records; decoupling them means deleting a client or
> user never cascade-deletes (or blocks on) live tokens, and token validation stays a single-row
> lookup. The only FKs are the child value/scope tables, which are true aggregates of their parent.

## Notes on the key tables

### `Clients` and its value tables — the heart of the denormalization

A client's four string collections each live in their own table:

| Collection | Table | Column | Example rows |
|-----------|-------|--------|--------------|
| Grant types | `ClientGrantType` | `Value nvarchar(400)` | `client_credentials`, `urn:…:token-exchange` |
| Scopes | `ClientScope` | `Value nvarchar(400)` | `orders.read`, `orders.write` |
| Audiences | `ClientAudience` | `Value nvarchar(400)` | `api://resource`, `api://billing` |
| Redirect URIs | `ClientRedirectUri` | `Value nvarchar(400)` | `https://app/callback` |

- Each row is `Id` (identity PK) + `ClientId` (FK, cascade) + `Value`, with a **unique index on
  `(ClientId, Value)`** so a value can't be listed twice for a client.
- In code these surface as `IReadOnlyList<string>` facades (`AllowedScopes`, `AllowedGrantTypes`,
  …) and are auto-included when a client loads, so callers never touch the child tables directly.
- Deleting a client cascades to all four value tables and to `ClientSecrets`.
- Scalar client settings live on `Clients` itself: `Enabled`, `RequirePkce`, and
  `RequireClientSecret` (`false` marks a **public** client — SPA/native — that authenticates with
  PKCE and holds no secret).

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

### `Users` — the interactive login subjects

`Id nvarchar(100)` is the stable, opaque `sub` placed in tokens issued for the user (never reuse
it). `Username` is uniquely indexed; `PasswordHash` is PBKDF2. Only the authorization-code flow
touches this table.

### `AuthorizationCodes` (+ `AuthorizationCodeScope`) — single-use, short-lived

- The primary key is the **SHA-256 hash** of the code (`CodeHash nvarchar(100)`) — a DB leak never
  exposes a usable code. Redemption looks up by hash.
- `Consumed` enforces single use; `ExpiresAt` keeps codes short-lived (~60s). Redemption also
  checks the PKCE `CodeChallenge` / `CodeChallengeMethod` against the verifier and that the
  presented `RedirectUri` matches the one bound to the code.
- Granted scopes are rows in `AuthorizationCodeScope` (FK + cascade, unique per `(CodeHash, Value)`).

### `RefreshTokens` (+ `RefreshTokenScope`) — rotated with reuse detection

- Stored only as a **SHA-256 hash** (`TokenHash nvarchar(100)`, the PK). `ConsumedAt` drives
  rotation: a live token has `ConsumedAt = NULL`; redeeming it sets the timestamp and issues a
  replacement.
- Presenting an **already-consumed** token signals theft — the whole token family for that
  `(SubjectId, ClientId)` is revoked. `SubjectId` is indexed (`IX_RefreshTokens_SubjectId`) to make
  that family sweep cheap.
- Granted scopes are rows in `RefreshTokenScope` (FK + cascade, unique per `(TokenHash, Value)`).

## Cross-cutting conventions

- **Opaque credentials are never stored in the clear.** Client secrets and user passwords are
  PBKDF2 hashes; authorization codes and refresh tokens are SHA-256 hashes used as primary keys.
- **All timestamps are `datetimeoffset`** (UTC), so lifetime/expiry comparisons are unambiguous.
- **No `nvarchar(max)`, no JSON.** Every string column is length-bounded; every list is a child
  table of primitive rows.
