using IdentityServer.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.UnitTests;

/// <summary>
/// A real (migrated) <see cref="IdentityDbContext"/> backed by an in-memory SQLite database.
/// The connection is kept open for the lifetime of the fixture so the schema survives; each
/// <see cref="NewContext"/> hands out a fresh context over the same connection, mimicking the
/// scoped-per-operation lifetime the services see in production.
/// </summary>
public sealed class TestDatabase : IAsyncDisposable
{
    private readonly SqliteConnection _connection;

    private TestDatabase(SqliteConnection connection) => _connection = connection;

    public static async Task<TestDatabase> CreateAsync()
    {
        var connection = new SqliteConnection("DataSource=:memory:");
        await connection.OpenAsync();
        var db = new TestDatabase(connection);
        await using var ctx = db.NewContext();
        // Build the schema straight from the model. Migrations are SQL Server-specific; the model
        // itself is provider-agnostic, so EnsureCreated gives SQLite the same (denormalized) tables.
        await ctx.Database.EnsureCreatedAsync();
        return db;
    }

    public IdentityDbContext NewContext() =>
        new(new DbContextOptionsBuilder<IdentityDbContext>().UseSqlite(_connection).Options);

    public async ValueTask DisposeAsync() => await _connection.DisposeAsync();
}
