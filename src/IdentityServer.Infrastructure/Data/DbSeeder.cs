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

    /// <summary>A highly-trusted client permitted to mint tokens on behalf of users (impersonation).</summary>
    public const string GatewayClientId = "svc-gateway";
    public const string GatewayClientSecret = "gateway-secret-change-me";

    public static async Task SeedAsync(IServiceProvider services, CancellationToken ct = default)
    {
        await using var scope = services.CreateAsyncScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<IdentityDbContext>();
        var clock = sp.GetRequiredService<TimeProvider>();
        var options = sp.GetRequiredService<IdentityServerOptions>();

        // Schema init is skipped when managed externally (e.g. via sql/create-identity-database.sql).
        if (options.AutoMigrate)
        {
            // SQL Server (production) uses versioned migrations; other providers (SQLite in tests)
            // build the schema straight from the model.
            if (db.Database.ProviderName == "Microsoft.EntityFrameworkCore.SqlServer")
                await db.Database.MigrateAsync(ct);
            else
                await db.Database.EnsureCreatedAsync(ct);
        }

        // The running server always needs an active signing key (a plain INSERT, no DDL).
        await sp.GetRequiredService<SigningKeyService>().EnsureActiveKeyAsync(ct);

        if (!options.SeedDemoData)
            return;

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

        // Trusted gateway: may mint tokens on behalf of a user by exchanging a user key
        // (subject_token_type = urn:identityserver:params:oauth:token-type:user-key).
        if (!await db.Clients.AnyAsync(c => c.ClientId == GatewayClientId, ct))
        {
            var gateway = new Client
            {
                ClientId = GatewayClientId,
                DisplayName = "API Gateway (trusted, may impersonate users)",
                Enabled = true,
                AllowUserImpersonation = true,
                Secrets = [Secret(GatewayClientId, GatewayClientSecret, clock)],
            };
            gateway.ReplaceGrantTypes([GrantTypes.ClientCredentials, GrantTypes.TokenExchange]);
            gateway.ReplaceScopes(["orders.read", "orders.write"]);
            gateway.ReplaceAudiences([DemoAudience, DownstreamAudience]);
            db.Clients.Add(gateway);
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
