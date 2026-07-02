using System.Security.Cryptography;

namespace IdentityServer.Services;

/// <summary>
/// Hashes and verifies client secrets with PBKDF2-HMAC-SHA256. Encoded form:
/// <c>pbkdf2-sha256$&lt;iterations&gt;$&lt;saltB64&gt;$&lt;hashB64&gt;</c>.
/// Verification is constant-time. Iteration count travels with the hash so it can be
/// raised over time without invalidating existing secrets.
/// </summary>
public static class SecretHasher
{
    private const int SaltSize = 16;      // 128-bit salt
    private const int HashSize = 32;      // 256-bit output
    private const int Iterations = 210_000;
    private static readonly HashAlgorithmName Prf = HashAlgorithmName.SHA256;
    private const string Prefix = "pbkdf2-sha256";

    public static string Hash(string secret)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(secret, salt, Iterations, Prf, HashSize);
        return $"{Prefix}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool Verify(string secret, string encoded)
    {
        var parts = encoded.Split('$');
        if (parts.Length != 4 || parts[0] != Prefix) return false;
        if (!int.TryParse(parts[1], out var iterations) || iterations <= 0) return false;

        byte[] salt, expected;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }

        var actual = Rfc2898DeriveBytes.Pbkdf2(secret, salt, iterations, Prf, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
