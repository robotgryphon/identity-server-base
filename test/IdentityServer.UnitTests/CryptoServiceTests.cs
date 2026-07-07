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
