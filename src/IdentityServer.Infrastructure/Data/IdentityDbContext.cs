using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace IdentityServer.Data;

public sealed class IdentityDbContext(DbContextOptions<IdentityDbContext> options) : DbContext(options)
{
    public DbSet<Client> Clients => Set<Client>();
    public DbSet<ClientSecret> ClientSecrets => Set<ClientSecret>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<Client>(e =>
        {
            e.HasKey(x => x.ClientId);
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.Property(x => x.DisplayName).HasMaxLength(200);

            // Each string collection is a primitive child table. AutoInclude keeps the facades
            // (AllowedScopes, etc.) populated wherever a client is loaded, without explicit Include.
            e.HasMany(x => x.GrantTypes).WithOne().HasForeignKey(x => x.ClientId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Scopes).WithOne().HasForeignKey(x => x.ClientId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Audiences).WithOne().HasForeignKey(x => x.ClientId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Secrets).WithOne(x => x.Client).HasForeignKey(x => x.ClientId).OnDelete(DeleteBehavior.Cascade);

            e.Navigation(x => x.GrantTypes).AutoInclude();
            e.Navigation(x => x.Scopes).AutoInclude();
            e.Navigation(x => x.Audiences).AutoInclude();
            e.Navigation(x => x.Secrets).AutoInclude();
        });

        b.Entity<ClientGrantType>(ConfigureClientValue<ClientGrantType>());
        b.Entity<ClientScope>(ConfigureClientValue<ClientScope>());
        b.Entity<ClientAudience>(ConfigureClientValue<ClientAudience>());

        b.Entity<ClientSecret>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.Property(x => x.Hash).HasMaxLength(400);
            e.Property(x => x.Description).HasMaxLength(400);
        });

        b.Entity<SigningKey>(e =>
        {
            e.HasKey(x => x.Kid);
            e.Property(x => x.Kid).HasMaxLength(100);
            e.Property(x => x.Algorithm).HasMaxLength(20);
            e.Property(x => x.PrivateKeyPem).HasMaxLength(4000);
        });
    }

    private static Action<EntityTypeBuilder<TChild>> ConfigureClientValue<TChild>()
        where TChild : class, IClientValue => e =>
    {
        e.HasKey(x => x.Id);
        e.Property(x => x.ClientId).HasMaxLength(200);
        e.Property(x => x.Value).HasMaxLength(400);
        e.HasIndex(x => new { x.ClientId, x.Value }).IsUnique();
    };
}
