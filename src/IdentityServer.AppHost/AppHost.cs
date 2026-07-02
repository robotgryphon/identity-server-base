var builder = DistributedApplication.CreateBuilder(args);

// Shared identity store: both hosts point at the same SQLite file (absolute path) so the admin
// API and the identity server read/write the same clients, keys, and users.
// Production: replace with `builder.AddPostgres("db").AddDatabase("identity")` referenced by both.
var sharedDb = $"Data Source={Path.Combine(builder.AppHostDirectory, "identity.db")}";

// The identity server owns the schema + seed data for the shared store.
var identity = builder.AddProject<Projects.IdentityServer>("identity")
    .WithEnvironment("ConnectionStrings__Identity", sharedDb);

// The admin API is deployed independently. It shares the store and validates the admin tokens
// the identity server issues. WaitFor ensures the schema + signing keys exist before it starts.
builder.AddProject<Projects.IdentityServer_Admin>("identity-admin")
    .WithEnvironment("ConnectionStrings__Identity", sharedDb)
    .WithReference(identity)
    .WaitFor(identity);

builder.Build().Run();
