using IdentityServer.Infrastructure.Users;
using IdentityServer.Users;

namespace IdentityServer.UnitTests;

public class DemoUserValidatorTests
{
    private readonly IUserValidator _validator = new DemoUserValidator();

    [Fact]
    public async Task Resolves_the_demo_user_key_to_its_subject()
    {
        var subject = await _validator.ResolveSubjectAsync(DemoUserValidator.DemoUserKey);
        Assert.Equal(DemoUserValidator.DemoSubject, subject);
    }

    [Fact]
    public async Task Unknown_key_returns_null() =>
        Assert.Null(await _validator.ResolveSubjectAsync("nobody"));
}

public class NullUserClaimsProviderTests
{
    [Fact]
    public async Task Returns_no_claims() =>
        Assert.Empty(await new NullUserClaimsProvider().GetClaimsAsync("any-subject"));
}
