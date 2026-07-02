namespace IdentityServer.Domain;

/// <summary>
/// A refresh token, stored only as a SHA-256 hash. Rotated on every use: redeeming a refresh
/// token marks it consumed and issues a fresh one. A replayed (already-consumed) token is a
/// signal of theft and is refused.
/// </summary>
public sealed class RefreshToken
{
    /// <summary>SHA-256 (base64url) of the issued token. Primary key.</summary>
    public string TokenHash { get; set; } = default!;

    public string ClientId { get; set; } = default!;
    public string SubjectId { get; set; } = default!;
    public List<string> Scopes { get; set; } = new();
    public string? Audience { get; set; }

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Set when rotated/redeemed. Non-null means the token is spent.</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    public bool IsActive(DateTimeOffset now) => ConsumedAt is null && ExpiresAt > now;
}
