namespace IdentityServer;

/// <summary>
/// Server-wide configuration bound from the "IdentityServer" section of appsettings.
/// </summary>
public sealed class IdentityServerOptions
{
    /// <summary>
    /// The token issuer. MUST be a stable, absolute URI that resource servers pin when
    /// validating tokens. If left blank, the request's base URL is used (dev convenience only).
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>Default access-token lifetime when a client does not override it.</summary>
    public int AccessTokenLifetimeSeconds { get; set; } = 3600;

    /// <summary>Clock skew tolerated when validating incoming subject tokens.</summary>
    public int ClockSkewSeconds { get; set; } = 30;

    /// <summary>
    /// Create/migrate the database schema at start-up. Set false when the schema is managed
    /// externally (e.g. applied via sql/create-identity-database.sql) so the app never runs EF
    /// migrations — useful when the runtime DB login lacks DDL rights.
    /// </summary>
    public bool AutoMigrate { get; set; } = true;

    /// <summary>
    /// Seed the built-in demo clients (svc-orders, admin-console) at start-up. Set false for real
    /// deployments where clients are provisioned externally.
    /// </summary>
    public bool SeedDemoData { get; set; } = true;
}
