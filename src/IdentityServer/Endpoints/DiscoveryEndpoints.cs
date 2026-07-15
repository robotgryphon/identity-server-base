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
                ["token_endpoint"] = $"{issuer}/connect/token",
                ["jwks_uri"] = $"{issuer}/.well-known/jwks.json",
                ["grant_types_supported"] = new[]
                {
                    GrantTypes.ClientCredentials,
                    GrantTypes.TokenExchange,
                },
                ["token_endpoint_auth_methods_supported"] = new[]
                {
                    "client_secret_basic",
                    "client_secret_post",
                },
                ["token_endpoint_auth_signing_alg_values_supported"] = new[] { "ES256" },
                ["subject_token_types_supported"] = new[]
                {
                    TokenTypes.AccessToken,
                    TokenTypes.Jwt,
                    TokenTypes.UserKey,
                },
                ["response_types_supported"] = Array.Empty<string>(),
            });
        }).WithName("Discovery");

        app.MapGet("/.well-known/jwks.json", async (SigningKeyService keys, CancellationToken ct) =>
            Results.Json(await keys.GetJwksAsync(ct))).WithName("Jwks");
    }
}
