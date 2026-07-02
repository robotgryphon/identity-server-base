using Microsoft.IdentityModel.JsonWebTokens;

namespace IdentityServer.IntegrationTests;

/// <summary>Reads claims from a JWT without validating it — for asserting on token contents.</summary>
internal static class Jwt
{
    public static string? Claim(string token, string name) =>
        new JsonWebToken(token).TryGetClaim(name, out var claim) ? claim.Value : null;

    public static IEnumerable<string> Audiences(string token) => new JsonWebToken(token).Audiences;
}
