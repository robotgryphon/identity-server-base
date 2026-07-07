using IdentityServer.Domain;
using IdentityServer.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Data;

/// <summary>
/// Ensures the schema exists, a signing key exists, and a set of demo principals is present so
/// the server is usable immediately. Safe to run on every startup — it is idempotent.
/// </summary>
public static class DbSeeder
{
    public const string DemoClientId = "svc-orders";
    public const string DemoClientSecret = "demo-secret-change-me";
    public const string DemoAudience = "api://resource";

    /// <summary>A downstream API that svc-orders may call on-behalf-of a user via token exchange.</summary>
    public const string DownstreamAudience = "api://billing";

    public const string AdminClientId = "admin-console";
    public const string AdminClientSecret = "admin-secret-change-me";

    // Public web client + demo user for the authorization code flow.
    public const string WebClientId = "web-portal";
    public const string WebRedirectUri = "http://localhost:5080/callback";
    public const string DemoUserId = "11111111-1111-1111-1111-111111111111";
    public const string DemoUsername = "alice";
    public const string DemoUserPassword = "Passw0rd!";

    public static async Task SeedAsync(IServiceProvider services, CancellationToken ct = default)
    {
        await using var scope = services.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<IdentityDbContext>();
        var clock = sp.GetRequiredService<TimeProvider>();

        // SQL Server (production) uses versioned migrations; other providers (SQLite in tests)
        // build the schema straight from the model.
        if (db.Database.ProviderName == "Microsoft.EntityFrameworkCore.SqlServer")
            await db.Database.MigrateAsync(ct);
        else
            await db.Database.EnsureCreatedAsync(ct);

        await sp.GetRequiredService<SigningKeyService>().EnsureActiveKeyAsync(ct);

        if (!await db.Clients.AnyAsync(c => c.ClientId == DemoClientId, ct))
        {
            var orders = new Client
            {
                ClientId = DemoClientId,
                DisplayName = "Orders Service (demo)",
                Enabled = true,
                Secrets = [Secret(DemoClientId, DemoClientSecret, clock)],
            };
            orders.ReplaceGrantTypes([GrantTypes.ClientCredentials, GrantTypes.TokenExchange]);
            orders.ReplaceScopes(["orders.read", "orders.write"]);
            orders.ReplaceAudiences([DemoAudience, DownstreamAudience]);
            db.Clients.Add(orders);
            await db.SaveChangesAsync(ct);
        }

        // Bootstrap admin client: authenticates via client_credentials to obtain a token
        // scoped identity.admin for the admin API. Rotate/replace this in any real deployment.
        if (!await db.Clients.AnyAsync(c => c.ClientId == AdminClientId, ct))
        {
            var admin = new Client
            {
                ClientId = AdminClientId,
                DisplayName = "Admin Console (bootstrap)",
                Enabled = true,
                Secrets = [Secret(AdminClientId, AdminClientSecret, clock)],
            };
            admin.ReplaceGrantTypes([GrantTypes.ClientCredentials]);
            admin.ReplaceScopes([AdminApi.Scope]);
            admin.ReplaceAudiences([AdminApi.Audience]);
            db.Clients.Add(admin);
            await db.SaveChangesAsync(ct);
        }

        // Public SPA/web client for the authorization code flow (PKCE, no secret).
        if (!await db.Clients.AnyAsync(c => c.ClientId == WebClientId, ct))
        {
            var web = new Client
            {
                ClientId = WebClientId,
                DisplayName = "Web Portal (demo)",
                Enabled = true,
                RequireClientSecret = false,
                RequirePkce = true,
            };
            web.ReplaceGrantTypes([GrantTypes.AuthorizationCode, GrantTypes.RefreshToken]);
            web.ReplaceScopes(["orders.read", "orders.write"]);
            web.ReplaceAudiences([DemoAudience]);
            web.ReplaceRedirectUris([WebRedirectUri]);
            db.Clients.Add(web);
            await db.SaveChangesAsync(ct);
        }

        // Demo end user for interactive login.
        if (!await db.Users.AnyAsync(u => u.Id == DemoUserId, ct))
        {
            db.Users.Add(new User
            {
                Id = DemoUserId,
                Username = DemoUsername,
                DisplayName = "Alice Example",
                Enabled = true,
                PasswordHash = SecretHasher.Hash(DemoUserPassword),
            });
            await db.SaveChangesAsync(ct);
        }
    }

    private static ClientSecret Secret(string clientId, string secret, TimeProvider clock) => new()
    {
        ClientId = clientId,
        Hash = SecretHasher.Hash(secret),
        Description = "Seeded secret",
        CreatedAt = clock.GetUtcNow(),
    };
}
