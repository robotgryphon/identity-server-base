using IdentityServer;
using IdentityServer.Admin;
using IdentityServer.Services;

namespace IdentityServer.UnitTests;

public class ClientAdminServiceTests
{
    private static ClientAdminService Service(TestDatabase db) =>
        new(db.NewContext(), TimeProvider.System);

    private static CreateClientRequest NewClient(string id, bool generateSecret = true) => new()
    {
        ClientId = id,
        DisplayName = id,
        AllowedGrantTypes = [GrantTypes.ClientCredentials],
        AllowedScopes = ["read"],
        AllowedAudiences = ["api://x"],
        GenerateSecret = generateSecret,
    };

    [Fact]
    public async Task Create_returns_a_one_time_secret_and_persists_the_client()
    {
        await using var db = await TestDatabase.CreateAsync();

        var result = await Service(db).CreateAsync(NewClient("svc-a"));

        Assert.Equal(AdminStatus.Ok, result.Status);
        Assert.False(string.IsNullOrEmpty(result.Value!.Secret));
        Assert.NotNull(await Service(db).GetAsync("svc-a"));
    }

    [Fact]
    public async Task Create_and_update_round_trip_the_impersonation_capability()
    {
        await using var db = await TestDatabase.CreateAsync();

        var created = await Service(db).CreateAsync(NewClient("gw") with { AllowUserImpersonation = true });
        Assert.True(created.Value!.Client.AllowUserImpersonation);

        var updated = await Service(db).UpdateAsync("gw", new UpdateClientRequest { AllowUserImpersonation = false });
        Assert.False(updated.Value!.AllowUserImpersonation);
    }

    [Fact]
    public async Task Create_rejects_a_duplicate_client_id()
    {
        await using var db = await TestDatabase.CreateAsync();
        await Service(db).CreateAsync(NewClient("dupe"));

        var again = await Service(db).CreateAsync(NewClient("dupe"));

        Assert.Equal(AdminStatus.Conflict, again.Status);
    }

    [Fact]
    public async Task Create_rejects_an_unsupported_grant_type()
    {
        await using var db = await TestDatabase.CreateAsync();
        var req = NewClient("bad") with { AllowedGrantTypes = ["password"] };

        var result = await Service(db).CreateAsync(req);

        Assert.Equal(AdminStatus.Invalid, result.Status);
    }

    [Fact]
    public async Task Add_then_revoke_secret()
    {
        await using var db = await TestDatabase.CreateAsync();
        await Service(db).CreateAsync(NewClient("svc-b"));

        var added = await Service(db).AddSecretAsync("svc-b", new AddSecretRequest { Description = "rotation" });
        Assert.Equal(AdminStatus.Ok, added.Status);
        Assert.False(string.IsNullOrEmpty(added.Value!.Secret));

        var revoked = await Service(db).RevokeSecretAsync("svc-b", added.Value.Id);
        Assert.Equal(AdminStatus.Ok, revoked.Status);

        var missing = await Service(db).RevokeSecretAsync("svc-b", 99999);
        Assert.Equal(AdminStatus.NotFound, missing.Status);
    }

    [Fact]
    public async Task Update_applies_only_the_provided_fields()
    {
        await using var db = await TestDatabase.CreateAsync();
        await Service(db).CreateAsync(NewClient("svc-c"));

        var updated = await Service(db).UpdateAsync("svc-c", new UpdateClientRequest { Enabled = false });

        Assert.Equal(AdminStatus.Ok, updated.Status);
        Assert.False(updated.Value!.Enabled);
        Assert.Equal("svc-c", updated.Value.DisplayName); // untouched
    }

    [Fact]
    public async Task Update_of_unknown_client_returns_not_found()
    {
        await using var db = await TestDatabase.CreateAsync();
        var result = await Service(db).UpdateAsync("ghost", new UpdateClientRequest { Enabled = false });
        Assert.Equal(AdminStatus.NotFound, result.Status);
    }
}
