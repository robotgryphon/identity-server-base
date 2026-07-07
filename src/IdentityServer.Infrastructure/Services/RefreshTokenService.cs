using IdentityServer.Data;
using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Services;

/// <summary>Issues and rotates refresh tokens with reuse detection.</summary>
public sealed class RefreshTokenService(
    IdentityDbContext db, IdentityServerOptions options, TimeProvider clock)
{
    public async Task<string> IssueAsync(
        string clientId, string subjectId, IEnumerable<string> scopes, string? audience,
        CancellationToken ct = default)
    {
        var token = TokenHashing.NewOpaqueToken();
        var now = clock.GetUtcNow();
        var entity = new RefreshToken
        {
            TokenHash = TokenHashing.Sha256Base64Url(token),
            ClientId = clientId,
            SubjectId = subjectId,
            Audience = audience,
            CreatedAt = now,
            ExpiresAt = now.AddSeconds(options.RefreshTokenLifetimeSeconds),
        };
        entity.SetScopes(scopes);
        db.RefreshTokens.Add(entity);
        await db.SaveChangesAsync(ct);
        return token;
    }

    /// <summary>
    /// Consumes a refresh token as part of rotation. Returns the record on success. If a token
    /// that has already been consumed is presented (replay), the entire token family for that
    /// subject+client is revoked — the standard defense against stolen refresh tokens.
    /// </summary>
    public async Task<RefreshToken?> RedeemAsync(
        string token, string clientId, CancellationToken ct = default)
    {
        var hash = TokenHashing.Sha256Base64Url(token);
        var entity = await db.RefreshTokens.FirstOrDefaultAsync(r => r.TokenHash == hash, ct);
        if (entity is null || entity.ClientId != clientId)
            return null;

        var now = clock.GetUtcNow();
        if (!entity.IsActive(now))
        {
            if (entity.ConsumedAt is not null)
                await RevokeFamilyAsync(entity.SubjectId, entity.ClientId, now, ct);
            return null;
        }

        entity.ConsumedAt = now;
        await db.SaveChangesAsync(ct);
        return entity;
    }

    private async Task RevokeFamilyAsync(
        string subjectId, string clientId, DateTimeOffset now, CancellationToken ct)
    {
        var active = await db.RefreshTokens
            .Where(r => r.SubjectId == subjectId && r.ClientId == clientId && r.ConsumedAt == null)
            .ToListAsync(ct);
        foreach (var t in active)
            t.ConsumedAt = now;
        await db.SaveChangesAsync(ct);
    }
}
