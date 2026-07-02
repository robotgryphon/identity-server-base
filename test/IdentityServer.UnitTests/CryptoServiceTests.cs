using IdentityServer.Services;

namespace IdentityServer.UnitTests;

public class SecretHasherTests
{
    [Fact]
    public void Hash_then_Verify_succeeds()
    {
        var hash = SecretHasher.Hash("correct horse battery staple");
        Assert.True(SecretHasher.Verify("correct horse battery staple", hash));
    }

    [Fact]
    public void Verify_rejects_wrong_secret()
    {
        var hash = SecretHasher.Hash("s3cr3t");
        Assert.False(SecretHasher.Verify("not-it", hash));
    }

    [Fact]
    public void Hash_is_salted_so_two_hashes_of_same_input_differ()
    {
        Assert.NotEqual(SecretHasher.Hash("same"), SecretHasher.Hash("same"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-the-right-format")]
    [InlineData("pbkdf2-sha256$notanumber$salt$hash")]
    public void Verify_returns_false_for_malformed_encoding(string encoded)
    {
        Assert.False(SecretHasher.Verify("whatever", encoded));
    }
}

public class PkceValidatorTests
{
    [Fact]
    public void VerifyS256_accepts_matching_verifier()
    {
        // challenge = BASE64URL(SHA256(verifier))
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        var challenge = TokenHashing.Sha256Base64Url(verifier);
        Assert.True(PkceValidator.VerifyS256(verifier, challenge));
    }

    [Fact]
    public void VerifyS256_rejects_wrong_verifier()
    {
        var challenge = TokenHashing.Sha256Base64Url("the-real-verifier-value-that-is-long-enough-01");
        Assert.False(PkceValidator.VerifyS256("a-different-verifier-value-that-is-long-eno", challenge));
    }

    [Theory]
    [InlineData("too-short", false)]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", true)]  // 43 chars, unreserved set
    public void IsWellFormedVerifier_enforces_length_and_charset(string verifier, bool expected)
    {
        Assert.Equal(expected, PkceValidator.IsWellFormedVerifier(verifier));
    }

    [Fact]
    public void IsWellFormedVerifier_rejects_disallowed_characters()
    {
        var withSpace = new string('a', 42) + " ";
        Assert.False(PkceValidator.IsWellFormedVerifier(withSpace));
    }
}

public class TokenHashingTests
{
    [Fact]
    public void Sha256Base64Url_is_deterministic()
    {
        Assert.Equal(TokenHashing.Sha256Base64Url("abc"), TokenHashing.Sha256Base64Url("abc"));
    }

    [Fact]
    public void Sha256Base64Url_is_url_safe_and_unpadded()
    {
        var hash = TokenHashing.Sha256Base64Url("some value");
        Assert.DoesNotContain('+', hash);
        Assert.DoesNotContain('/', hash);
        Assert.DoesNotContain('=', hash);
    }

    [Fact]
    public void NewOpaqueToken_produces_distinct_values()
    {
        Assert.NotEqual(TokenHashing.NewOpaqueToken(), TokenHashing.NewOpaqueToken());
    }
}
