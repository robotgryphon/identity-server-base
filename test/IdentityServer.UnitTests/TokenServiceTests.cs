using System.Security.Claims;
using IdentityServer;
using IdentityServer.Services;
using Microsoft.IdentityModel.JsonWebTokens;

namespace IdentityServer.UnitTests;

public class TokenServiceTests
{
    private const string Issuer = "https://id.test";

    private static async Task<TokenService> CreateAsync(TestDatabase db)
    {
        await new SigningKeyService(db.NewContext(), TimeProvider.System).EnsureActiveKeyAsync();
        return new TokenService(
            new SigningKeyService(db.NewContext(), TimeProvider.System),
            new IdentityServerOptions(),
            TimeProvider.System);
    }

    [Fact]
    public async Task IssueAccessToken_stamps_expected_claims_and_header()
    {
        await using var db = await TestDatabase.CreateAsync();
        var tokens = await CreateAsync(db);

        var issued = await tokens.IssueAccessTokenAsync(
            Issuer, subject: "user-1", clientId: "svc", audience: "api://x",
            scopes: ["read", "write"], actor: null, lifetimeSeconds: 3600);

        var jwt = new JsonWebToken(issued.AccessToken);
        Assert.Equal("ES256", jwt.Alg);
        Assert.Equal("at+jwt", jwt.Typ);
        Assert.Equal(Issuer, jwt.Issuer);
        Assert.Equal("user-1", jwt.GetClaim("sub").Value);
        Assert.Equal("svc", jwt.GetClaim("client_id").Value);
        Assert.Equal("read write", jwt.GetClaim("scope").Value);
        Assert.Contains("api://x", jwt.Audiences);
        Assert.False(string.IsNullOrEmpty(jwt.GetClaim("jti").Value));
    }

    [Fact]
    public async Task IssueAccessToken_merges_extra_claims_and_ignores_reserved()
    {
        await using var db = await TestDatabase.CreateAsync();
        var tokens = await CreateAsync(db);

        var issued = await tokens.IssueAccessTokenAsync(
            Issuer, subject: "user-1", clientId: "svc", audience: "api://x",
            scopes: ["read"], actor: null, lifetimeSeconds: 3600,
            extraClaims: [
                new Claim("name", "Alice"),
                new Claim("role", "admin"),
                new Claim("role", "ops"),
                new Claim("sub", "attacker"), // reserved — must be ignored
            ]);

        var jwt = new JsonWebToken(issued.AccessToken);
        Assert.Equal("user-1", jwt.Subject);                       // reserved sub not overridden
        Assert.Equal("Alice", jwt.GetClaim("name").Value);
        // Claims sharing a type are emitted as a JSON array.
        var roles = jwt.Claims.Where(c => c.Type == "role").Select(c => c.Value).ToArray();
        Assert.Equal(["admin", "ops"], roles);
    }

    [Fact]
    public async Task IssueAccessToken_includes_actor_claim_for_delegation()
    {
        await using var db = await TestDatabase.CreateAsync();
        var tokens = await CreateAsync(db);

        var issued = await tokens.IssueAccessTokenAsync(
            Issuer, "user-1", "svc-orders", "api://billing", ["read"],
            actor: new Dictionary<string, object> { ["sub"] = "svc-orders" }, 3600);

        var jwt = new JsonWebToken(issued.AccessToken);
        Assert.True(jwt.TryGetClaim("act", out _));
        Assert.Contains("svc-orders", jwt.GetClaim("act").Value);
    }

    [Fact]
    public async Task ValidateSelfIssued_accepts_a_token_this_server_issued()
    {
        await using var db = await TestDatabase.CreateAsync();
        var tokens = await CreateAsync(db);
        var issued = await tokens.IssueAccessTokenAsync(
            Issuer, "user-1", "svc", "api://x", ["read"], null, 3600);

        var result = await tokens.ValidateSelfIssuedAsync(issued.AccessToken, Issuer);

        Assert.True(result.IsValid);
        Assert.Equal("user-1", result.Claims["sub"]);
    }

    [Fact]
    public async Task ValidateSelfIssued_rejects_a_tampered_token()
    {
        await using var db = await TestDatabase.CreateAsync();
        var tokens = await CreateAsync(db);
        var issued = await tokens.IssueAccessTokenAsync(
            Issuer, "user-1", "svc", "api://x", ["read"], null, 3600);
        var tampered = issued.AccessToken[..^2] + (issued.AccessToken[^1] == 'A' ? "B" : "A");

        var result = await tokens.ValidateSelfIssuedAsync(tampered, Issuer);

        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task ValidateSelfIssued_rejects_a_foreign_issuer()
    {
        await using var db = await TestDatabase.CreateAsync();
        var tokens = await CreateAsync(db);
        var issued = await tokens.IssueAccessTokenAsync(
            Issuer, "user-1", "svc", "api://x", ["read"], null, 3600);

        var result = await tokens.ValidateSelfIssuedAsync(issued.AccessToken, "https://attacker.example");

        Assert.False(result.IsValid);
    }
}
