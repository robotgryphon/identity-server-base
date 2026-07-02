using System.Text.Json;
using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace IdentityServer.Data;

public sealed class IdentityDbContext(DbContextOptions<IdentityDbContext> options) : DbContext(options)
{
    public DbSet<Client> Clients => Set<Client>();
    public DbSet<ClientSecret> ClientSecrets => Set<ClientSecret>();
    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();
    public DbSet<User> Users => Set<User>();
    public DbSet<AuthorizationCode> AuthorizationCodes => Set<AuthorizationCode>();
    public DbSet<RefreshToken> RefreshTokens => Set<RefreshToken>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        // Serialize string collections as JSON columns. A value comparer is required so EF
        // change-tracking treats the lists by value rather than by reference.
        var listConverter = new ValueConverter<List<string>, string>(
            v => JsonSerializer.Serialize(v, (JsonSerializerOptions?)null),
            v => JsonSerializer.Deserialize<List<string>>(v, (JsonSerializerOptions?)null) ?? new());

        var listComparer = new ValueComparer<List<string>>(
            (a, c) => (a ?? new()).SequenceEqual(c ?? new()),
            v => v.Aggregate(0, (h, s) => HashCode.Combine(h, s.GetHashCode())),
            v => v.ToList());

        b.Entity<Client>(e =>
        {
            e.HasKey(x => x.ClientId);
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.Property(x => x.AllowedGrantTypes).HasConversion(listConverter, listComparer);
            e.Property(x => x.AllowedScopes).HasConversion(listConverter, listComparer);
            e.Property(x => x.AllowedAudiences).HasConversion(listConverter, listComparer);
            e.Property(x => x.RedirectUris).HasConversion(listConverter, listComparer);
            e.HasMany(x => x.Secrets).WithOne(x => x.Client).HasForeignKey(x => x.ClientId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        b.Entity<ClientSecret>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Hash).HasMaxLength(400);
        });

        b.Entity<SigningKey>(e =>
        {
            e.HasKey(x => x.Kid);
            e.Property(x => x.Kid).HasMaxLength(100);
            e.Property(x => x.Algorithm).HasMaxLength(20);
        });

        b.Entity<User>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasMaxLength(100);
            e.Property(x => x.Username).HasMaxLength(200);
            e.HasIndex(x => x.Username).IsUnique();
        });

        b.Entity<AuthorizationCode>(e =>
        {
            e.HasKey(x => x.CodeHash);
            e.Property(x => x.CodeHash).HasMaxLength(100);
            e.Property(x => x.Scopes).HasConversion(listConverter, listComparer);
        });

        b.Entity<RefreshToken>(e =>
        {
            e.HasKey(x => x.TokenHash);
            e.Property(x => x.TokenHash).HasMaxLength(100);
            e.Property(x => x.Scopes).HasConversion(listConverter, listComparer);
            e.HasIndex(x => x.SubjectId);
        });
    }
}
