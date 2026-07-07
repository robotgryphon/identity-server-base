using System.Security.Claims;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Services;

/// <summary>
/// Issues signed JWT access tokens (RFC 9068 "at+jwt") and validates tokens this server
/// previously issued — used to authenticate the subject_token in a token exchange.
/// </summary>
public sealed class TokenService(SigningKeyService keys, IdentityServerOptions options, TimeProvider clock)
{
    private static readonly JsonWebTokenHandler Handler = new();

    // Claims the server controls; a claims provider may not overwrite these.
    private static readonly HashSet<string> ReservedClaims =
    [
        JwtClaims.Subject, JwtClaims.ClientId, JwtClaims.Scope, JwtClaims.JwtId,
        JwtClaims.Actor, JwtClaims.Audience, "iss", "exp", "iat", "nbf", "typ",
    ];

    public async Task<IssuedToken> IssueAccessTokenAsync(
        string issuer,
        string subject,
        string clientId,
        string audience,
        IReadOnlyCollection<string> scopes,
        IReadOnlyDictionary<string, object>? actor,
        int lifetimeSeconds,
        IReadOnlyCollection<Claim>? extraClaims = null,
        CancellationToken ct = default)
    {
        var now = clock.GetUtcNow();

        var claims = new Dictionary<string, object>
        {
            [JwtClaims.Subject] = subject,
            [JwtClaims.ClientId] = clientId,
            [JwtClaims.Scope] = string.Join(' ', scopes),
            [JwtClaims.JwtId] = Guid.NewGuid().ToString("N"),
        };
        if (actor is not null)
            claims[JwtClaims.Actor] = actor;

        // Merge caller-supplied claims (e.g. from IUserClaimsProvider). Reserved claims the server
        // controls are ignored; claims sharing a type are emitted as a JSON array (e.g. roles).
        if (extraClaims is not null)
            foreach (var group in extraClaims.GroupBy(c => c.Type))
            {
                if (ReservedClaims.Contains(group.Key))
                    continue;
                var values = group.Select(c => c.Value).ToArray();
                claims[group.Key] = values.Length == 1 ? values[0] : values;
            }

        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuer,
            Audience = audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = now.AddSeconds(lifetimeSeconds).UtcDateTime,
            TokenType = "at+jwt", // RFC 9068 media type for the typ header
            Claims = claims,
            SigningCredentials = await keys.GetSigningCredentialsAsync(ct),
        };

        return new IssuedToken(Handler.CreateToken(descriptor), lifetimeSeconds, string.Join(' ', scopes));
    }

    /// <summary>Validates a token this server issued (signature, issuer, lifetime).</summary>
    public async Task<TokenValidationResult> ValidateSelfIssuedAsync(
        string token, string issuer, CancellationToken ct = default)
    {
        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = false, // the subject token may target any resource
            ValidateLifetime = true,
            IssuerSigningKeys = await keys.GetValidationKeysAsync(ct),
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            ClockSkew = TimeSpan.FromSeconds(options.ClockSkewSeconds),
        };
        return await Handler.ValidateTokenAsync(token, parameters);
    }
}

public sealed record IssuedToken(string AccessToken, int ExpiresInSeconds, string Scope);
