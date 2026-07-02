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

    /// <summary>Lifetime of an authorization code. Keep short — codes are single-use.</summary>
    public int AuthorizationCodeLifetimeSeconds { get; set; } = 60;

    /// <summary>Lifetime of a refresh token (rotated on each use).</summary>
    public int RefreshTokenLifetimeSeconds { get; set; } = 14 * 24 * 3600;

    /// <summary>ECDSA curve / algorithm used to sign newly generated keys.</summary>
    public string SigningAlgorithm { get; set; } = "ES256";
}
