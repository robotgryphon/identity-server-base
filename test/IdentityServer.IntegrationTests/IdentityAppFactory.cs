using IdentityServer.Data;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace IdentityServer.IntegrationTests;

/// <summary>
/// Boots the real identity host in-memory (TestServer) against a throwaway SQLite file, so the
/// startup path — migrations, key generation, and seeding — runs exactly as in production. The
/// seeded demo principals are what the tests exercise.
/// </summary>
public sealed class IdentityAppFactory : WebApplicationFactory<Program>
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"idsrv-it-{Guid.NewGuid():N}.db");

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        // Development so the session/antiforgery cookies work over the in-memory HTTP transport.
        builder.UseEnvironment("Development");

        builder.ConfigureTestServices(services =>
        {
            // Remove every registration tied to the app's SQL Server DbContext (options, the
            // context, and the EF Core 9+ IDbContextOptionsConfiguration that applies UseSqlServer)
            // so re-adding with SQLite doesn't leave two providers registered.
            var remove = services.Where(d =>
                d.ServiceType == typeof(IdentityDbContext) ||
                d.ServiceType == typeof(DbContextOptions<IdentityDbContext>) ||
                d.ServiceType == typeof(DbContextOptions) ||
                (d.ServiceType.FullName?.Contains("IDbContextOptionsConfiguration") == true &&
                 d.ServiceType.GenericTypeArguments.Contains(typeof(IdentityDbContext)))).ToList();
            foreach (var d in remove)
                services.Remove(d);

            services.AddDbContext<IdentityDbContext>(o => o.UseSqlite($"Data Source={_dbPath}"));
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        foreach (var file in new[] { _dbPath, _dbPath + "-wal", _dbPath + "-shm" })
        {
            try { if (File.Exists(file)) File.Delete(file); }
            catch (IOException) { /* best effort */ }
        }
    }
}

[CollectionDefinition("identity")]
public sealed class IdentityCollection : ICollectionFixture<IdentityAppFactory>;
