using System.Text.Json;
using IdentityServer.Services;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.UnitTests;

public class SigningKeyServiceTests
{
    [Fact]
    public async Task EnsureActiveKey_creates_an_ES256_key_on_first_use()
    {
        await using var db = await TestDatabase.CreateAsync();
        var svc = new SigningKeyService(db.NewContext(), TimeProvider.System);

        var key = await svc.EnsureActiveKeyAsync();

        Assert.False(string.IsNullOrEmpty(key.Kid));
        Assert.Equal("ES256", key.Algorithm);
        Assert.True(key.IsActive);
        Assert.Contains("BEGIN PRIVATE KEY", key.PrivateKeyPem);
    }

    [Fact]
    public async Task EnsureActiveKey_is_idempotent()
    {
        await using var db = await TestDatabase.CreateAsync();
        var first = await new SigningKeyService(db.NewContext(), TimeProvider.System).EnsureActiveKeyAsync();
        var second = await new SigningKeyService(db.NewContext(), TimeProvider.System).EnsureActiveKeyAsync();

        Assert.Equal(first.Kid, second.Kid);
        await using var ctx = db.NewContext();
        Assert.Equal(1, await ctx.SigningKeys.CountAsync());
    }

    [Fact]
    public async Task Jwks_exposes_public_EC_parameters_only()
    {
        await using var db = await TestDatabase.CreateAsync();
        var svc = new SigningKeyService(db.NewContext(), TimeProvider.System);
        var key = await svc.EnsureActiveKeyAsync();

        var json = JsonSerializer.SerializeToElement(await svc.GetJwksAsync());
        var jwk = json.GetProperty("keys")[0];

        Assert.Equal("EC", jwk.GetProperty("kty").GetString());
        Assert.Equal("P-256", jwk.GetProperty("crv").GetString());
        Assert.Equal("sig", jwk.GetProperty("use").GetString());
        Assert.Equal(key.Kid, jwk.GetProperty("kid").GetString());
        Assert.False(string.IsNullOrEmpty(jwk.GetProperty("x").GetString()));
        Assert.False(string.IsNullOrEmpty(jwk.GetProperty("y").GetString()));
        // The private component must never be published.
        Assert.False(jwk.TryGetProperty("d", out _));
    }

    [Fact]
    public async Task Rotation_retires_previous_key_but_keeps_it_for_validation()
    {
        await using var db = await TestDatabase.CreateAsync();
        var first = await new SigningKeyService(db.NewContext(), TimeProvider.System).EnsureActiveKeyAsync();
        var second = await new SigningKeyService(db.NewContext(), TimeProvider.System)
            .GenerateKeyAsync(activate: true);

        Assert.NotEqual(first.Kid, second.Kid);

        await using var ctx = db.NewContext();
        var keys = await ctx.SigningKeys.ToListAsync();
        Assert.Equal(2, keys.Count);
        Assert.Single(keys, k => k.IsActive);                       // exactly one active
        Assert.NotNull(keys.Single(k => k.Kid == first.Kid).RetiredAt);

        // Both keys remain published for validating already-issued tokens.
        var validation = await new SigningKeyService(db.NewContext(), TimeProvider.System)
            .GetValidationKeysAsync();
        Assert.Equal(2, validation.Count);
    }
}
