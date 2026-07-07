using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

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
            e.HasMany(x => x.RedirectUriEntries).WithOne().HasForeignKey(x => x.ClientId).OnDelete(DeleteBehavior.Cascade);
            e.HasMany(x => x.Secrets).WithOne(x => x.Client).HasForeignKey(x => x.ClientId).OnDelete(DeleteBehavior.Cascade);

            e.Navigation(x => x.GrantTypes).AutoInclude();
            e.Navigation(x => x.Scopes).AutoInclude();
            e.Navigation(x => x.Audiences).AutoInclude();
            e.Navigation(x => x.RedirectUriEntries).AutoInclude();
            e.Navigation(x => x.Secrets).AutoInclude();
        });

        b.Entity<ClientGrantType>(ConfigureClientValue<ClientGrantType>());
        b.Entity<ClientScope>(ConfigureClientValue<ClientScope>());
        b.Entity<ClientAudience>(ConfigureClientValue<ClientAudience>());
        b.Entity<ClientRedirectUri>(ConfigureClientValue<ClientRedirectUri>());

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

        b.Entity<User>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasMaxLength(100);
            e.Property(x => x.Username).HasMaxLength(200);
            e.Property(x => x.DisplayName).HasMaxLength(200);
            e.Property(x => x.PasswordHash).HasMaxLength(400);
            e.HasIndex(x => x.Username).IsUnique();
        });

        b.Entity<AuthorizationCode>(e =>
        {
            e.HasKey(x => x.CodeHash);
            e.Property(x => x.CodeHash).HasMaxLength(100);
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.Property(x => x.SubjectId).HasMaxLength(200);
            e.Property(x => x.RedirectUri).HasMaxLength(2000);
            e.Property(x => x.Audience).HasMaxLength(400);
            e.Property(x => x.CodeChallenge).HasMaxLength(200);
            e.Property(x => x.CodeChallengeMethod).HasMaxLength(20);
            e.HasMany(x => x.ScopeEntries).WithOne().HasForeignKey(x => x.CodeHash).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.ScopeEntries).AutoInclude();
        });
        b.Entity<AuthorizationCodeScope>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.CodeHash).HasMaxLength(100);
            e.Property(x => x.Value).HasMaxLength(400);
            e.HasIndex(x => new { x.CodeHash, x.Value }).IsUnique();
        });

        b.Entity<RefreshToken>(e =>
        {
            e.HasKey(x => x.TokenHash);
            e.Property(x => x.TokenHash).HasMaxLength(100);
            e.Property(x => x.ClientId).HasMaxLength(200);
            e.Property(x => x.SubjectId).HasMaxLength(200);
            e.Property(x => x.Audience).HasMaxLength(400);
            e.HasIndex(x => x.SubjectId);
            e.HasMany(x => x.ScopeEntries).WithOne().HasForeignKey(x => x.TokenHash).OnDelete(DeleteBehavior.Cascade);
            e.Navigation(x => x.ScopeEntries).AutoInclude();
        });
        b.Entity<RefreshTokenScope>(e =>
        {
            e.HasKey(x => x.Id);
            e.Property(x => x.TokenHash).HasMaxLength(100);
            e.Property(x => x.Value).HasMaxLength(400);
            e.HasIndex(x => new { x.TokenHash, x.Value }).IsUnique();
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
