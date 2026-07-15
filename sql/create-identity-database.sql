/*───────────────────────────────────────────────────────────────────────────────────────────
  Identity Server — initial schema + admin bootstrap  (Microsoft SQL Server)

  A trusted service-to-service token service: client_credentials + token-exchange (OBO) only.
  There is no interactive user login, so no user/authorization-code/refresh-token tables.

  For deployments that manage their own schema and CANNOT run EF Core migrations. Run this once,
  in your target database, with a login that can create tables (e.g. sqlcmd or SSMS):

      sqlcmd -S <server> -d <database> -U <user> -P <pwd> -C -i sql/create-identity-database.sql

  Idempotent: every object is guarded, so re-running is safe.

  Two ways the running app then coexists with this hand-created schema:
    • Leave the default `IdentityServer:AutoMigrate = true` — the __EFMigrationsHistory row seeded
      below marks the schema as current, so the app's start-up migration becomes a no-op.
    • Or set `IdentityServer:AutoMigrate = false` (and `IdentityServer:SeedDemoData = false`) so the
      app never touches migration machinery at all. Recommended when the DB login lacks DDL rights.

  The identity server generates its ES256 signing key on first start (an INSERT into SigningKeys),
  so no key needs to be seeded here.

  ⚠  The seeded admin secret below is the well-known demo value 'admin-secret-change-me'.
     ROTATE IT before real use (POST /admin/clients/admin-console/secrets, then delete this one).
───────────────────────────────────────────────────────────────────────────────────────────*/

SET XACT_ABORT ON;
SET NOCOUNT ON;
GO

/*==============================================================================================
  1. Tables
==============================================================================================*/

-- Registered (confidential, service-to-service) OAuth clients -----------------------------------
IF OBJECT_ID(N'dbo.Clients', N'U') IS NULL
CREATE TABLE dbo.Clients (
    ClientId                   nvarchar(200)  NOT NULL,
    DisplayName                nvarchar(200)  NOT NULL,
    Enabled                    bit            NOT NULL,
    AccessTokenLifetimeSeconds int            NULL,
    AllowUserImpersonation     bit            NOT NULL,  -- may mint tokens on behalf of a user
    CONSTRAINT PK_Clients PRIMARY KEY (ClientId)
);
GO

-- A client's allowed grant types (one primitive value per row) ---------------------------------
IF OBJECT_ID(N'dbo.ClientGrantType', N'U') IS NULL
CREATE TABLE dbo.ClientGrantType (
    Id       int           NOT NULL IDENTITY(1,1),
    ClientId nvarchar(200) NOT NULL,
    Value    nvarchar(400) NOT NULL,
    CONSTRAINT PK_ClientGrantType PRIMARY KEY (Id),
    CONSTRAINT FK_ClientGrantType_Clients_ClientId
        FOREIGN KEY (ClientId) REFERENCES dbo.Clients (ClientId) ON DELETE CASCADE
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ClientGrantType_ClientId_Value')
CREATE UNIQUE INDEX IX_ClientGrantType_ClientId_Value ON dbo.ClientGrantType (ClientId, Value);
GO

-- A client's allowed scopes --------------------------------------------------------------------
IF OBJECT_ID(N'dbo.ClientScope', N'U') IS NULL
CREATE TABLE dbo.ClientScope (
    Id       int           NOT NULL IDENTITY(1,1),
    ClientId nvarchar(200) NOT NULL,
    Value    nvarchar(400) NOT NULL,
    CONSTRAINT PK_ClientScope PRIMARY KEY (Id),
    CONSTRAINT FK_ClientScope_Clients_ClientId
        FOREIGN KEY (ClientId) REFERENCES dbo.Clients (ClientId) ON DELETE CASCADE
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ClientScope_ClientId_Value')
CREATE UNIQUE INDEX IX_ClientScope_ClientId_Value ON dbo.ClientScope (ClientId, Value);
GO

-- A client's allowed audiences (target resources) ----------------------------------------------
IF OBJECT_ID(N'dbo.ClientAudience', N'U') IS NULL
CREATE TABLE dbo.ClientAudience (
    Id       int           NOT NULL IDENTITY(1,1),
    ClientId nvarchar(200) NOT NULL,
    Value    nvarchar(400) NOT NULL,
    CONSTRAINT PK_ClientAudience PRIMARY KEY (Id),
    CONSTRAINT FK_ClientAudience_Clients_ClientId
        FOREIGN KEY (ClientId) REFERENCES dbo.Clients (ClientId) ON DELETE CASCADE
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ClientAudience_ClientId_Value')
CREATE UNIQUE INDEX IX_ClientAudience_ClientId_Value ON dbo.ClientAudience (ClientId, Value);
GO

-- A client's hashed secrets (PBKDF2); several allow rotation ------------------------------------
IF OBJECT_ID(N'dbo.ClientSecrets', N'U') IS NULL
CREATE TABLE dbo.ClientSecrets (
    Id          int            NOT NULL IDENTITY(1,1),
    ClientId    nvarchar(200)  NOT NULL,
    Hash        nvarchar(400)  NOT NULL,
    Description nvarchar(400)  NULL,
    CreatedAt   datetimeoffset NOT NULL,
    ExpiresAt   datetimeoffset NULL,
    CONSTRAINT PK_ClientSecrets PRIMARY KEY (Id),
    CONSTRAINT FK_ClientSecrets_Clients_ClientId
        FOREIGN KEY (ClientId) REFERENCES dbo.Clients (ClientId) ON DELETE CASCADE
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ClientSecrets_ClientId')
CREATE INDEX IX_ClientSecrets_ClientId ON dbo.ClientSecrets (ClientId);
GO

-- ES256 signing keys; exactly one is active for signing, retired keys stay for validation -------
IF OBJECT_ID(N'dbo.SigningKeys', N'U') IS NULL
CREATE TABLE dbo.SigningKeys (
    Kid           nvarchar(100)  NOT NULL,
    Algorithm     nvarchar(20)   NOT NULL,
    PrivateKeyPem nvarchar(4000) NOT NULL,
    CreatedAt     datetimeoffset NOT NULL,
    RetiredAt     datetimeoffset NULL,
    IsActive      bit            NOT NULL,
    CONSTRAINT PK_SigningKeys PRIMARY KEY (Kid)
);
GO

/*==============================================================================================
  2. EF migration bookmark
  Records the InitialSqlServer migration as applied, so an app left at the default
  AutoMigrate = true treats this schema as current and its start-up Migrate() is a no-op.
  Harmless if you instead run with AutoMigrate = false.
==============================================================================================*/
IF OBJECT_ID(N'dbo.__EFMigrationsHistory', N'U') IS NULL
CREATE TABLE dbo.__EFMigrationsHistory (
    MigrationId    nvarchar(150) NOT NULL,
    ProductVersion nvarchar(32)  NOT NULL,
    CONSTRAINT PK___EFMigrationsHistory PRIMARY KEY (MigrationId)
);
GO
IF NOT EXISTS (SELECT 1 FROM dbo.__EFMigrationsHistory WHERE MigrationId = N'20260714225125_InitialSqlServer')
INSERT INTO dbo.__EFMigrationsHistory (MigrationId, ProductVersion)
VALUES (N'20260714225125_InitialSqlServer', N'10.0.9');
GO

/*==============================================================================================
  3. Bootstrap data — the admin client
  The admin API (/admin/clients) accepts bearer tokens carrying scope 'identity.admin' and
  audience 'identity-admin-api'. Those tokens are obtained from the identity server via
  client_credentials for this 'admin-console' client. This is the minimum needed to start.

      client_id     : admin-console
      client_secret : admin-secret-change-me   ← DEMO VALUE, ROTATE IT
      grant type    : client_credentials
      scope         : identity.admin
      audience      : identity-admin-api
==============================================================================================*/
IF NOT EXISTS (SELECT 1 FROM dbo.Clients WHERE ClientId = N'admin-console')
BEGIN
    INSERT INTO dbo.Clients (ClientId, DisplayName, Enabled, AccessTokenLifetimeSeconds, AllowUserImpersonation)
    VALUES (N'admin-console', N'Admin Console', 1, NULL, 0);

    INSERT INTO dbo.ClientGrantType (ClientId, Value) VALUES (N'admin-console', N'client_credentials');
    INSERT INTO dbo.ClientScope     (ClientId, Value) VALUES (N'admin-console', N'identity.admin');
    INSERT INTO dbo.ClientAudience  (ClientId, Value) VALUES (N'admin-console', N'identity-admin-api');

    -- PBKDF2-HMAC-SHA256 hash of 'admin-secret-change-me' (produced by the app's SecretHasher).
    INSERT INTO dbo.ClientSecrets (ClientId, Hash, Description, CreatedAt, ExpiresAt)
    VALUES (
        N'admin-console',
        N'pbkdf2-sha256$210000$Dt0GOFkqL1NmhBUQ6u4eeA==$GJk3XiH1bVDpG/tB5o9f0DHEc5xH/m5uWUCmFhu4Nlw=',
        N'Initial admin secret (rotate me)',
        SYSDATETIMEOFFSET(),
        NULL);
END
GO

PRINT 'Identity schema and admin-console bootstrap are ready.';
GO
