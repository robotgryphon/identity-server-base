using IdentityServer;
using IdentityServer.Domain;
using IdentityServer.Services;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace IdentityServer.UnitTests;

public class ClientAuthenticatorTests
{
    private static async Task SeedClientAsync(
        TestDatabase db, string id, string secret, bool requireSecret = true)
    {
        await using var ctx = db.NewContext();
        var client = new Client
        {
            ClientId = id,
            DisplayName = id,
            Enabled = true,
            RequireClientSecret = requireSecret,
            Secrets = requireSecret
                ? [new ClientSecret { ClientId = id, Hash = SecretHasher.Hash(secret), CreatedAt = default }]
                : [],
        };
        client.ReplaceGrantTypes([GrantTypes.ClientCredentials]);
        ctx.Clients.Add(client);
        await ctx.SaveChangesAsync();
    }

    private static (HttpRequest request, IFormCollection form) FormPost(params (string, string)[] fields)
    {
        var form = new FormCollection(
            fields.ToDictionary(f => f.Item1, f => new StringValues(f.Item2)));
        var ctx = new DefaultHttpContext();
        ctx.Request.ContentType = "application/x-www-form-urlencoded";
        ctx.Request.Form = form;
        return (ctx.Request, form);
    }

    [Fact]
    public async Task Authenticate_succeeds_with_the_correct_secret()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedClientAsync(db, "svc", "s3cr3t");
        var auth = new ClientAuthenticator(db.NewContext(), TimeProvider.System);
        var (request, form) = FormPost(("client_id", "svc"), ("client_secret", "s3cr3t"));

        var result = await auth.AuthenticateAsync(request, form);

        Assert.True(result.Succeeded);
        Assert.Equal("svc", result.Client!.ClientId);
    }

    [Fact]
    public async Task Authenticate_fails_with_a_wrong_secret()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedClientAsync(db, "svc", "s3cr3t");
        var auth = new ClientAuthenticator(db.NewContext(), TimeProvider.System);
        var (request, form) = FormPost(("client_id", "svc"), ("client_secret", "wrong"));

        var result = await auth.AuthenticateAsync(request, form);

        Assert.False(result.Succeeded);
        Assert.Equal(OAuthErrors.InvalidClient, result.Error);
    }

    [Fact]
    public async Task ResolveForCodeFlow_allows_a_public_client_without_a_secret()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedClientAsync(db, "spa", secret: "", requireSecret: false);
        var auth = new ClientAuthenticator(db.NewContext(), TimeProvider.System);
        var (request, form) = FormPost(("client_id", "spa"));

        var result = await auth.ResolveForCodeFlowAsync(request, form);

        Assert.True(result.Succeeded);
        Assert.Equal("spa", result.Client!.ClientId);
    }

    [Fact]
    public async Task ResolveForCodeFlow_still_requires_a_secret_for_confidential_clients()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedClientAsync(db, "svc", "s3cr3t");
        var auth = new ClientAuthenticator(db.NewContext(), TimeProvider.System);
        var (request, form) = FormPost(("client_id", "svc")); // no secret presented

        var result = await auth.ResolveForCodeFlowAsync(request, form);

        Assert.False(result.Succeeded);
    }
}
