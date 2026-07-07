using IdentityServer;
using IdentityServer.Data;
using IdentityServer.Endpoints;

var builder = WebApplication.CreateBuilder(args);

// Aspire service defaults: OpenTelemetry, health checks, service discovery, HTTP resilience.
builder.AddServiceDefaults();

// The identity store (DbContext + domain/application services), shared with the admin host.
builder.AddIdentityInfrastructure();

// --- Authentication & authorization -----------------------------------------------------
// This is a trusted service-to-service token service: no interactive user login, so no cookie
// scheme or antiforgery — only bearer-token validation for the protected resource surface.
builder.Services.AddIdentityAccessTokenValidation();

// Demo resource server policy: token must target the resource audience.
builder.Services.AddAuthorizationBuilder()
    .AddPolicy(Policies.ResourceApi, p => p.RequireAssertion(ctx =>
        ctx.User.FindAll(JwtClaims.Audience).Any(c => c.Value == DbSeeder.DemoAudience)));

var app = builder.Build();

// --- Pipeline & endpoints ---------------------------------------------------------------
app.UseAuthentication();
app.UseAuthorization();

// Aspire health/liveness endpoints (/health, /alive).
app.MapDefaultEndpoints();

app.MapDiscoveryEndpoints();
app.MapTokenEndpoint();

// Demo resource server: echoes the caller's identity from the validated access token.
app.MapGet("/api/whoami", (HttpContext ctx) => Results.Json(new
{
    subject = ctx.User.FindFirst(JwtClaims.Subject)?.Value,
    client_id = ctx.User.FindFirst(JwtClaims.ClientId)?.Value,
    scope = ctx.User.FindFirst(JwtClaims.Scope)?.Value,
    acting_as = ctx.User.FindFirst(JwtClaims.Actor)?.Value,
})).RequireAuthorization(Policies.ResourceApi);

// The identity host owns schema + seed data for the shared store.
await DbSeeder.SeedAsync(app.Services);

app.Run();

// Exposed so the integration test project can drive the real host via WebApplicationFactory.
public partial class Program;
