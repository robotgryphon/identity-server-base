using IdentityServer;
using IdentityServer.Data;
using IdentityServer.Endpoints;

var builder = WebApplication.CreateBuilder(args);

// Aspire service defaults: OpenTelemetry, health checks, service discovery, HTTP resilience.
builder.AddServiceDefaults();

// The identity store (DbContext + domain/application services), shared with the admin host.
builder.AddIdentityInfrastructure();

// --- Authentication & authorization -----------------------------------------------------
// Cookies are HTTPS-only outside Development; locally they fall back to the request scheme so
// the demo works over plain HTTP.
var secureCookies = builder.Environment.IsDevelopment()
    ? CookieSecurePolicy.SameAsRequest
    : CookieSecurePolicy.Always;

builder.Services.AddIdentityAccessTokenValidation()
    // Session cookie backing the interactive login for the authorization code flow.
    .AddCookie(AuthSchemes.InteractiveCookie, o =>
    {
        o.Cookie.Name = AuthSchemes.InteractiveCookie;
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax; // Lax so the OAuth redirect (top-level GET) carries it
        o.Cookie.SecurePolicy = secureCookies;
        o.LoginPath = "/account/login";
        o.ExpireTimeSpan = TimeSpan.FromHours(1);
        o.SlidingExpiration = true;
    });

// CSRF protection for the interactive login form. The request token is embedded as a hidden
// field; the paired cookie is validated on POST. The token endpoint is exempt — it uses client
// credentials / PKCE, not the ambient session cookie.
builder.Services.AddAntiforgery(o =>
{
    o.Cookie.Name = "idsrv.antiforgery";
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Lax;
    o.Cookie.SecurePolicy = secureCookies;
    o.FormFieldName = "__RequestVerificationToken";
});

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
app.MapAuthorizeEndpoint();
app.MapAccountEndpoints();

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
