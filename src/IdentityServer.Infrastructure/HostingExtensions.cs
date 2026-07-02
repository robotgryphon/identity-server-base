using IdentityServer;
using IdentityServer.Admin;
using IdentityServer.Data;
using IdentityServer.Services;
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

        builder.Services.AddDbContext<IdentityDbContext>(o =>
            o.UseSqlite(builder.Configuration.GetConnectionString("Identity")
                        ?? "Data Source=identityserver.db"));

        builder.Services.AddScoped<SigningKeyService>();
        builder.Services.AddScoped<TokenService>();
        builder.Services.AddScoped<ClientAuthenticator>();
        builder.Services.AddScoped<ClientAdminService>();
        builder.Services.AddScoped<UserStore>();
        builder.Services.AddScoped<AuthorizationCodeService>();
        builder.Services.AddScoped<RefreshTokenService>();

        return builder;
    }
}
