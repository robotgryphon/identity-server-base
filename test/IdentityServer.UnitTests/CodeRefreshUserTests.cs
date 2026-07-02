using IdentityServer;
using IdentityServer.Domain;
using IdentityServer.Services;
using Microsoft.Extensions.Time.Testing;

namespace IdentityServer.UnitTests;

public class AuthorizationCodeServiceTests
{
    private static readonly DateTimeOffset Now = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static AuthorizationCodeService Service(TestDatabase db, FakeTimeProvider clock) =>
        new(db.NewContext(), new IdentityServerOptions(), clock);

    [Fact]
    public async Task Issue_then_redeem_returns_the_bound_code()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);

        var code = await Service(db, clock).IssueAsync(
            "web", "user-1", "https://app/cb", ["read", "offline_access"], "api://x", "chal", "S256");
        var redeemed = await Service(db, clock).RedeemAsync(code);

        Assert.NotNull(redeemed);
        Assert.Equal("web", redeemed!.ClientId);
        Assert.Equal("user-1", redeemed.SubjectId);
        Assert.Equal("https://app/cb", redeemed.RedirectUri);
        Assert.Equal("chal", redeemed.CodeChallenge);
        Assert.Contains("offline_access", redeemed.Scopes);
    }

    [Fact]
    public async Task Code_is_single_use()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);
        var code = await Service(db, clock).IssueAsync("web", "u", "cb", ["read"], "api://x", "c", "S256");

        Assert.NotNull(await Service(db, clock).RedeemAsync(code));
        Assert.Null(await Service(db, clock).RedeemAsync(code)); // replay refused
    }

    [Fact]
    public async Task Expired_code_is_refused()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);
        var code = await Service(db, clock).IssueAsync("web", "u", "cb", ["read"], "api://x", "c", "S256");

        clock.Advance(TimeSpan.FromSeconds(61)); // default code lifetime is 60s
        Assert.Null(await Service(db, clock).RedeemAsync(code));
    }

    [Fact]
    public async Task Unknown_code_returns_null()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Null(await Service(db, new FakeTimeProvider(Now)).RedeemAsync("never-issued"));
    }
}

public class RefreshTokenServiceTests
{
    private static readonly DateTimeOffset Now = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static RefreshTokenService Service(TestDatabase db, FakeTimeProvider clock) =>
        new(db.NewContext(), new IdentityServerOptions(), clock);

    [Fact]
    public async Task Issue_then_redeem_consumes_the_token()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);
        var token = await Service(db, clock).IssueAsync("web", "user-1", ["read"], "api://x");

        var record = await Service(db, clock).RedeemAsync(token, "web");

        Assert.NotNull(record);
        Assert.Equal("user-1", record!.SubjectId);
        Assert.NotNull(record.ConsumedAt);
    }

    [Fact]
    public async Task Redeem_rejects_a_token_presented_by_the_wrong_client()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);
        var token = await Service(db, clock).IssueAsync("web", "u", ["read"], "api://x");

        Assert.Null(await Service(db, clock).RedeemAsync(token, "another-client"));
    }

    [Fact]
    public async Task Reuse_of_a_consumed_token_revokes_the_whole_family()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);
        var a = await Service(db, clock).IssueAsync("web", "user-1", ["read"], "api://x");
        var b = await Service(db, clock).IssueAsync("web", "user-1", ["read"], "api://x");

        await Service(db, clock).RedeemAsync(a, "web");        // legitimate rotation
        Assert.Null(await Service(db, clock).RedeemAsync(a, "web")); // replay -> triggers family revocation
        Assert.Null(await Service(db, clock).RedeemAsync(b, "web")); // sibling now dead too
    }

    [Fact]
    public async Task Expired_token_is_refused()
    {
        await using var db = await TestDatabase.CreateAsync();
        var clock = new FakeTimeProvider(Now);
        var token = await Service(db, clock).IssueAsync("web", "u", ["read"], "api://x");

        clock.Advance(TimeSpan.FromDays(15)); // default lifetime is 14 days
        Assert.Null(await Service(db, clock).RedeemAsync(token, "web"));
    }
}

public class UserStoreTests
{
    private static async Task SeedUserAsync(TestDatabase db, bool enabled = true)
    {
        await using var ctx = db.NewContext();
        ctx.Users.Add(new User
        {
            Id = "u-1",
            Username = "alice",
            DisplayName = "Alice",
            Enabled = enabled,
            PasswordHash = SecretHasher.Hash("Passw0rd!"),
        });
        await ctx.SaveChangesAsync();
    }

    [Fact]
    public async Task Valid_credentials_return_the_user()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedUserAsync(db);

        var user = await new UserStore(db.NewContext()).ValidateCredentialsAsync("alice", "Passw0rd!");

        Assert.NotNull(user);
        Assert.Equal("u-1", user!.Id);
    }

    [Fact]
    public async Task Wrong_password_returns_null()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedUserAsync(db);
        Assert.Null(await new UserStore(db.NewContext()).ValidateCredentialsAsync("alice", "nope"));
    }

    [Fact]
    public async Task Unknown_user_returns_null()
    {
        await using var db = await TestDatabase.CreateAsync();
        Assert.Null(await new UserStore(db.NewContext()).ValidateCredentialsAsync("ghost", "x"));
    }

    [Fact]
    public async Task Disabled_user_cannot_authenticate()
    {
        await using var db = await TestDatabase.CreateAsync();
        await SeedUserAsync(db, enabled: false);
        Assert.Null(await new UserStore(db.NewContext()).ValidateCredentialsAsync("alice", "Passw0rd!"));
    }
}
