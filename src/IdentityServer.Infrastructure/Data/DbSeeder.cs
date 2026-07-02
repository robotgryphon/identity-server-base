using IdentityServer.Domain;
using IdentityServer.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityServer.Data;

/// <summary>
/// Applies migrations, ensures a signing key exists, and seeds a demo client so the server
/// is usable immediately. Safe to run on every startup — it is idempotent.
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

        await db.Database.MigrateAsync(ct);

        await sp.GetRequiredService<SigningKeyService>().EnsureActiveKeyAsync(ct);

        if (!await db.Clients.AnyAsync(c => c.ClientId == DemoClientId, ct))
        {
            db.Clients.Add(new Client
            {
                ClientId = DemoClientId,
                DisplayName = "Orders Service (demo)",
                Enabled = true,
                AllowedGrantTypes = [GrantTypes.ClientCredentials, GrantTypes.TokenExchange],
                AllowedScopes = ["orders.read", "orders.write"],
                AllowedAudiences = [DemoAudience, DownstreamAudience],
                Secrets =
                [
                    new ClientSecret
                    {
                        ClientId = DemoClientId,
                        Hash = SecretHasher.Hash(DemoClientSecret),
                        Description = "Seeded demo secret",
                        CreatedAt = clock.GetUtcNow(),
                    },
                ],
            });
            await db.SaveChangesAsync(ct);
        }

        // Bootstrap admin client: authenticates via client_credentials to obtain a token
        // scoped identity.admin for the admin API. Rotate/replace this in any real deployment.
        if (!await db.Clients.AnyAsync(c => c.ClientId == AdminClientId, ct))
        {
            db.Clients.Add(new Client
            {
                ClientId = AdminClientId,
                DisplayName = "Admin Console (bootstrap)",
                Enabled = true,
                AllowedGrantTypes = [GrantTypes.ClientCredentials],
                AllowedScopes = [AdminApi.Scope],
                AllowedAudiences = [AdminApi.Audience],
                Secrets =
                [
                    new ClientSecret
                    {
                        ClientId = AdminClientId,
                        Hash = SecretHasher.Hash(AdminClientSecret),
                        Description = "Seeded admin secret",
                        CreatedAt = clock.GetUtcNow(),
                    },
                ],
            });
            await db.SaveChangesAsync(ct);
        }

        // Public SPA/web client for the authorization code flow (PKCE, no secret).
        if (!await db.Clients.AnyAsync(c => c.ClientId == WebClientId, ct))
        {
            db.Clients.Add(new Client
            {
                ClientId = WebClientId,
                DisplayName = "Web Portal (demo)",
                Enabled = true,
                RequireClientSecret = false,
                RequirePkce = true,
                AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
                AllowedScopes = ["orders.read", "orders.write"],
                AllowedAudiences = [DemoAudience],
                RedirectUris = [WebRedirectUri],
            });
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
}
