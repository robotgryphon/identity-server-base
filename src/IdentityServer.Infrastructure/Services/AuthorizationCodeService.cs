using IdentityServer.Data;
using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Services;

/// <summary>Issues and redeems single-use authorization codes.</summary>
public sealed class AuthorizationCodeService(
    IdentityDbContext db, IdentityServerOptions options, TimeProvider clock)
{
    /// <summary>Creates a code, persists its hash, and returns the plaintext to redirect with.</summary>
    public async Task<string> IssueAsync(
        string clientId, string subjectId, string redirectUri,
        IEnumerable<string> scopes, string? audience,
        string codeChallenge, string codeChallengeMethod, CancellationToken ct = default)
    {
        var code = TokenHashing.NewOpaqueToken();
        var now = clock.GetUtcNow();
        var entity = new AuthorizationCode
        {
            CodeHash = TokenHashing.Sha256Base64Url(code),
            ClientId = clientId,
            SubjectId = subjectId,
            RedirectUri = redirectUri,
            Audience = audience,
            CodeChallenge = codeChallenge,
            CodeChallengeMethod = codeChallengeMethod,
            CreatedAt = now,
            ExpiresAt = now.AddSeconds(options.AuthorizationCodeLifetimeSeconds),
        };
        entity.SetScopes(scopes);
        db.AuthorizationCodes.Add(entity);
        await db.SaveChangesAsync(ct);
        return code;
    }

    /// <summary>
    /// Atomically consumes a code. Returns null if unknown, already consumed, or expired.
    /// The caller must still verify client_id, redirect_uri, and the PKCE verifier.
    /// </summary>
    public async Task<AuthorizationCode?> RedeemAsync(string code, CancellationToken ct = default)
    {
        var hash = TokenHashing.Sha256Base64Url(code);
        var entity = await db.AuthorizationCodes.FirstOrDefaultAsync(c => c.CodeHash == hash, ct);
        if (entity is null || entity.Consumed || entity.ExpiresAt <= clock.GetUtcNow())
            return null;

        entity.Consumed = true;
        await db.SaveChangesAsync(ct);
        return entity;
    }
}
