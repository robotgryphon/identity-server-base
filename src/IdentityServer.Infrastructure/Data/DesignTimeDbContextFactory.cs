using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace IdentityServer.Data;

/// <summary>
/// Used by <c>dotnet ef</c> at design time (e.g. `migrations add`) so the tooling can build the
/// model without booting a host. The connection string is a placeholder — generating migrations
/// does not connect to a database.
/// </summary>
public sealed class DesignTimeDbContextFactory : IDesignTimeDbContextFactory<IdentityDbContext>
{
    public IdentityDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseSqlServer("Server=localhost;Database=identity-design;TrustServerCertificate=true")
            .Options;
        return new IdentityDbContext(options);
    }
}
