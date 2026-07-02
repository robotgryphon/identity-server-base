using System.Security.Cryptography;
using IdentityServer.Data;
using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Services;

/// <summary>
/// Owns the server's asymmetric signing keys. Provides signing credentials for token
/// issuance, the full set of public keys for validating self-issued tokens, and the JWKS
/// document. Keys are ES256 (P-256). Rotation = generate a new active key; the previous
/// key is retired but stays published so tokens signed under it still validate.
/// </summary>
public sealed class SigningKeyService(IdentityDbContext db, TimeProvider clock)
{
    private const string Alg = "ES256";

    /// <summary>Returns the active signing key, generating one on first use.</summary>
    public async Task<SigningKey> EnsureActiveKeyAsync(CancellationToken ct = default)
    {
        // At most one key is active-and-not-retired at a time. (No ORDER BY: SQLite cannot
        // sort DateTimeOffset server-side; other providers order in the caller if needed.)
        var active = await db.SigningKeys
            .Where(k => k.IsActive && k.RetiredAt == null)
            .FirstOrDefaultAsync(ct);

        return active ?? await GenerateKeyAsync(activate: true, ct);
    }

    /// <summary>Generates a new P-256 key. When <paramref name="activate"/> is true it becomes
    /// the signing key and any previously active key is retired.</summary>
    public async Task<SigningKey> GenerateKeyAsync(bool activate, CancellationToken ct = default)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = ecdsa.ExportPkcs8PrivateKeyPem();
        var kid = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(16));
        var now = clock.GetUtcNow();

        if (activate)
        {
            var current = await db.SigningKeys.Where(k => k.IsActive).ToListAsync(ct);
            foreach (var k in current)
            {
                k.IsActive = false;
                k.RetiredAt ??= now;
            }
        }

        var key = new SigningKey
        {
            Kid = kid,
            Algorithm = Alg,
            PrivateKeyPem = pem,
            CreatedAt = now,
            IsActive = activate,
        };
        db.SigningKeys.Add(key);
        await db.SaveChangesAsync(ct);
        return key;
    }

    /// <summary>Signing credentials for the active key.</summary>
    public async Task<SigningCredentials> GetSigningCredentialsAsync(CancellationToken ct = default)
    {
        var key = await EnsureActiveKeyAsync(ct);
        // Deliberately not disposed: ECDsaSecurityKey borrows this instance for the lifetime
        // of the signing operation; it is released by GC after the request completes.
        var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(key.PrivateKeyPem);
        return new SigningCredentials(new ECDsaSecurityKey(ecdsa) { KeyId = key.Kid },
            SecurityAlgorithms.EcdsaSha256);
    }

    /// <summary>Every published key, for validating self-issued (subject) tokens.</summary>
    public async Task<IReadOnlyList<SecurityKey>> GetValidationKeysAsync(CancellationToken ct = default)
    {
        var keys = await db.SigningKeys.AsNoTracking().ToListAsync(ct);
        var result = new List<SecurityKey>(keys.Count);
        foreach (var k in keys)
        {
            var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(k.PrivateKeyPem);
            result.Add(new ECDsaSecurityKey(ecdsa) { KeyId = k.Kid });
        }
        return result;
    }

    /// <summary>The public JWKS document served at /.well-known/jwks.json.</summary>
    public async Task<object> GetJwksAsync(CancellationToken ct = default)
    {
        var keys = await db.SigningKeys.AsNoTracking().ToListAsync(ct);
        var jwks = new List<object>(keys.Count);
        foreach (var k in keys)
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(k.PrivateKeyPem);
            var p = ecdsa.ExportParameters(includePrivateParameters: false);
            jwks.Add(new
            {
                kty = "EC",
                use = "sig",
                alg = k.Algorithm,
                kid = k.Kid,
                crv = "P-256",
                x = Base64UrlEncoder.Encode(p.Q.X),
                y = Base64UrlEncoder.Encode(p.Q.Y),
            });
        }
        return new { keys = jwks };
    }
}
