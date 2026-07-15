using IdentityServer;
using IdentityServer.Admin;
using IdentityServer.Data;
using IdentityServer.Infrastructure.Users;
using IdentityServer.Services;
using IdentityServer.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.Extensions.Hosting;

/// <summary>
/// Composition helpers shared by every host that fronts the identity store (the identity
/// server and the admin API). Keeps DI wiring in one place so the two deployables can't drift.
/// </summary>
public static class IdentityInfrastructureExtensions
{
    /// <summary>
    /// Registers the identity store: options, the EF Core DbContext (SQLite by default), and
    /// the domain/application services. The connection string comes from
    /// <c>ConnectionStrings:Identity</c>; the AppHost injects a shared value so both hosts use
    /// the same database.
    /// </summary>
    public static TBuilder AddIdentityInfrastructure<TBuilder>(this TBuilder builder)
        where TBuilder : IHostApplicationBuilder
    {
        var options = builder.Configuration.GetSection("IdentityServer").Get<IdentityServerOptions>()
                      ?? new IdentityServerOptions();
        builder.Services.AddSingleton(options);
        builder.Services.TryAddSingleton(TimeProvider.System);

        // SQL Server. The AppHost injects the real connection string as "identitydb" (pointing at
        // its container); the localhost fallback is only for running a host standalone.
        builder.Services.AddDbContext<IdentityDbContext>(o =>
            o.UseSqlServer(builder.Configuration.GetConnectionString("identitydb")
                ?? "Server=localhost,1433;Database=identity;User Id=sa;Password=Your_password123;TrustServerCertificate=true"));

        builder.Services.AddScoped<SigningKeyService>();
        builder.Services.AddScoped<TokenService>();
        builder.Services.AddScoped<ClientAuthenticator>();
        builder.Services.AddScoped<ClientAdminService>();

        // User identity is reached through swappable seams — the server owns no user store. These
        // are sample/no-op defaults; register your own after AddIdentityInfrastructure() to plug in
        // your directory (a later registration of the same interface wins).
        //   IUserValidator      — resolves a user key -> subject id (trusted-client user-exchange)
        //   IUserClaimsProvider — supplies extra token claims for a subject
        builder.Services.AddScoped<IUserValidator, DemoUserValidator>();
        builder.Services.AddScoped<IUserClaimsProvider, NullUserClaimsProvider>();

        return builder;
    }
}
