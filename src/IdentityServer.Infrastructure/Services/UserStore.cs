using IdentityServer.Data;
using IdentityServer.Domain;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Services;

/// <summary>Looks up users and verifies their credentials for interactive login.</summary>
public sealed class UserStore(IdentityDbContext db)
{
    // A well-formed PBKDF2 hash of a random value, verified against on the miss path so that a
    // non-existent username costs the same as a wrong password (mitigates user enumeration).
    private static readonly string DummyHash = SecretHasher.Hash("user-enumeration-guard");

    public Task<User?> FindByIdAsync(string id, CancellationToken ct = default) =>
        db.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == id && u.Enabled, ct);

    public async Task<User?> ValidateCredentialsAsync(
        string username, string password, CancellationToken ct = default)
    {
        var user = await db.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Username == username && u.Enabled, ct);

        if (user is null)
        {
            SecretHasher.Verify(password, DummyHash); // equalize timing
            return null;
        }

        return SecretHasher.Verify(password, user.PasswordHash) ? user : null;
    }
}
