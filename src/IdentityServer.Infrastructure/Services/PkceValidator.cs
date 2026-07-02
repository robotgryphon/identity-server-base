using System.Security.Cryptography;
using System.Text;

namespace IdentityServer.Services;

/// <summary>PKCE (RFC 7636) verification. Only the S256 method is accepted; "plain" is refused.</summary>
public static class PkceValidator
{
    /// <summary>A valid code_verifier is 43–128 chars from the unreserved set (RFC 7636 §4.1).</summary>
    public static bool IsWellFormedVerifier(string codeVerifier) =>
        codeVerifier.Length is >= 43 and <= 128 &&
        codeVerifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    /// <summary>True if S256(codeVerifier) equals the stored code_challenge.</summary>
    public static bool VerifyS256(string codeVerifier, string codeChallenge)
    {
        var computed = TokenHashing.Sha256Base64Url(codeVerifier);
        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(computed), Encoding.ASCII.GetBytes(codeChallenge));
    }
}
