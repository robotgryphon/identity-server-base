using IdentityServer.Services;

namespace IdentityServer.Endpoints;

public static class DiscoveryEndpoints
{
    public static void MapDiscoveryEndpoints(this IEndpointRouteBuilder app)
    {
        // OAuth 2.0 Authorization Server Metadata (RFC 8414).
        app.MapGet("/.well-known/openid-configuration", (HttpRequest request, IdentityServerOptions options) =>
        {
            var issuer = OAuthHelpers.ResolveIssuer(request, options);
            return Results.Json(new Dictionary<string, object?>
            {
                ["issuer"] = issuer,
                ["authorization_endpoint"] = $"{issuer}/connect/authorize",
                ["token_endpoint"] = $"{issuer}/connect/token",
                ["jwks_uri"] = $"{issuer}/.well-known/jwks.json",
                ["grant_types_supported"] = new[]
                {
                    GrantTypes.ClientCredentials,
                    GrantTypes.TokenExchange,
                    GrantTypes.AuthorizationCode,
                    GrantTypes.RefreshToken,
                },
                ["token_endpoint_auth_methods_supported"] = new[]
                {
                    "client_secret_basic",
                    "client_secret_post",
                    "none", // public clients (PKCE)
                },
                ["token_endpoint_auth_signing_alg_values_supported"] = new[] { "ES256" },
                ["subject_token_types_supported"] = new[]
                {
                    TokenTypes.AccessToken,
                    TokenTypes.Jwt,
                },
                ["response_types_supported"] = new[] { ResponseTypes.Code },
                ["code_challenge_methods_supported"] = new[] { PkceMethods.S256 },
                ["scopes_supported"] = new[] { ScopeNames.OfflineAccess },
            });
        }).WithName("Discovery");

        app.MapGet("/.well-known/jwks.json", async (SigningKeyService keys, CancellationToken ct) =>
            Results.Json(await keys.GetJwksAsync(ct))).WithName("Jwks");
    }
}
