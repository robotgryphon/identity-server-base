using IdentityServer.Admin;

var builder = WebApplication.CreateBuilder(args);

// Aspire service defaults: OpenTelemetry, health checks, service discovery, HTTP resilience.
builder.AddServiceDefaults();

// The admin API is a thin host over the shared identity store. It does NOT migrate or seed —
// the identity server owns the schema and seed data. The AppHost injects the same connection
// string into both hosts and starts the admin host only after the identity server is ready.
builder.AddIdentityInfrastructure();

// Resource server: validate identity.admin bearer tokens (issued by the identity server)
// against the shared signing keys, then enforce the admin scope + audience via policy.
builder.Services.AddIdentityAccessTokenValidation();
builder.Services.AddAuthorizationBuilder().AddAdminApiPolicy();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

// Aspire health/liveness endpoints (/health, /alive).
app.MapDefaultEndpoints();

app.MapClientAdminEndpoints();

app.Run();
