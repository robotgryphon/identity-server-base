using System.ComponentModel.DataAnnotations.Schema;

namespace IdentityServer.Domain;

/// <summary>
/// A single-use authorization code issued from /connect/authorize and redeemed at the token
/// endpoint. Only the SHA-256 hash of the code is stored, so a database leak does not expose
/// usable codes. Codes are short-lived (see <c>AuthorizationCodeLifetimeSeconds</c>).
/// </summary>
public sealed class AuthorizationCode
{
    /// <summary>SHA-256 (base64url) of the issued code. Primary key.</summary>
    public string CodeHash { get; set; } = default!;

    public string ClientId { get; set; } = default!;
    public string SubjectId { get; set; } = default!;
    public string RedirectUri { get; set; } = default!;

    /// <summary>Granted scopes, stored as primitive child rows (one per scope).</summary>
    public ICollection<AuthorizationCodeScope> ScopeEntries { get; set; } = new List<AuthorizationCodeScope>();

    [NotMapped] public IReadOnlyList<string> Scopes => ScopeEntries.Select(x => x.Value).ToList();

    public void SetScopes(IEnumerable<string> values)
    {
        ScopeEntries.Clear();
        foreach (var value in values.Distinct())
            ScopeEntries.Add(new AuthorizationCodeScope { Value = value });
    }

    /// <summary>Resolved target audience for the access token minted on redemption.</summary>
    public string? Audience { get; set; }

    /// <summary>PKCE challenge (RFC 7636) captured at the authorize step.</summary>
    public string CodeChallenge { get; set; } = default!;
    public string CodeChallengeMethod { get; set; } = default!;

    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Set once the code has been redeemed; a second redemption must be refused.</summary>
    public bool Consumed { get; set; }
}

public sealed class AuthorizationCodeScope
{
    public int Id { get; set; }
    public string CodeHash { get; set; } = default!;
    public string Value { get; set; } = default!;
}
