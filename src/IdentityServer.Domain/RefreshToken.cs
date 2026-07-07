using System.ComponentModel.DataAnnotations.Schema;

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
    public string? Audience { get; set; }

    /// <summary>Granted scopes, stored as primitive child rows (one per scope).</summary>
    public ICollection<RefreshTokenScope> ScopeEntries { get; set; } = new List<RefreshTokenScope>();

    [NotMapped] public IReadOnlyList<string> Scopes => ScopeEntries.Select(x => x.Value).ToList();

    public void SetScopes(IEnumerable<string> values)
    {
        ScopeEntries.Clear();
        foreach (var value in values.Distinct())
            ScopeEntries.Add(new RefreshTokenScope { Value = value });
    }

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Set when rotated/redeemed. Non-null means the token is spent.</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    public bool IsActive(DateTimeOffset now) => ConsumedAt is null && ExpiresAt > now;
}

public sealed class RefreshTokenScope
{
    public int Id { get; set; }
    public string TokenHash { get; set; } = default!;
    public string Value { get; set; } = default!;
}
