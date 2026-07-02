using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Services;

/// <summary>
/// Hashing and random-token helpers for opaque credentials (authorization codes, refresh
/// tokens) and PKCE. Opaque tokens are stored as SHA-256 hashes; the plaintext lives only in
/// the response to the client.
/// </summary>
public static class TokenHashing
{
    public static string Sha256Base64Url(string value) =>
        Base64UrlEncoder.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    /// <summary>A cryptographically random, URL-safe opaque token.</summary>
    public static string NewOpaqueToken(int bytes = 32) =>
        Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(bytes));
}
