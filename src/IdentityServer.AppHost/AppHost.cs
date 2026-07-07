var builder = DistributedApplication.CreateBuilder(args);

// Shared identity store: a SQL Server container. Both hosts get its connection string injected
// (as ConnectionStrings:identity) and read/write the same clients, keys, and users.
var sql = builder.AddSqlServer("sql")
    .WithDataVolume();               // persist data across restarts
var identityDb = sql.AddDatabase("identitydb");

// The identity server owns the schema (migrations) + seed data for the shared store.
var identity = builder.AddProject<Projects.IdentityServer>("identity")
    .WithReference(identityDb)
    .WaitFor(identityDb);

// The admin API is deployed independently. It shares the store and validates the admin tokens
// the identity server issues. WaitFor ensures the schema + signing keys exist before it starts.
builder.AddProject<Projects.IdentityServer_Admin>("identity-admin")
    .WithReference(identityDb)
    .WithReference(identity)
    .WaitFor(identity);

builder.Build().Run();
