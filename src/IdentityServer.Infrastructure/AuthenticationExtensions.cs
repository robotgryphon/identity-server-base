using IdentityServer;
using IdentityServer.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Access-token validation shared by every resource surface (the identity server's own
/// protected endpoints and the admin API). Tokens are validated against the identity store's
/// ES256 signing keys, read from the database at validation time so key rotation is picked up
/// without a restart. Audience is enforced per authorization policy, not here.
/// </summary>
public static class IdentityAuthenticationExtensions
{
    public static AuthenticationBuilder AddIdentityAccessTokenValidation(this IServiceCollection services)
    {
        var authBuilder = services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
            .AddJwtBearer(o =>
            {
                o.MapInboundClaims = false;
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    // Issuer validation is off so the demo works on any dev host; a production
                    // resource server MUST pin the issuer.
                    ValidateIssuer = false,
                    ValidateAudience = false,
                    ValidateLifetime = true,
                    ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
                };
            });

        // Resolve signing keys from the shared database per validation.
        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IServiceProvider>((o, sp) =>
                o.TokenValidationParameters.IssuerSigningKeyResolver = (_, _, _, _) =>
                {
                    using var scope = sp.CreateScope();
                    return scope.ServiceProvider.GetRequiredService<SigningKeyService>()
                        .GetValidationKeysAsync().GetAwaiter().GetResult();
                });

        return authBuilder;
    }

    /// <summary>
    /// The admin authorization policy: the token must target the admin audience AND carry the
    /// <c>identity.admin</c> scope. Used by the admin API host.
    /// </summary>
    public static AuthorizationBuilder AddAdminApiPolicy(this AuthorizationBuilder builder) =>
        builder.AddPolicy(AdminApi.Policy, p => p.RequireAssertion(ctx =>
            ctx.User.FindAll(JwtClaims.Audience).Any(c => c.Value == AdminApi.Audience) &&
            (ctx.User.FindFirst(JwtClaims.Scope)?.Value ?? "")
                .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Contains(AdminApi.Scope)));
}
