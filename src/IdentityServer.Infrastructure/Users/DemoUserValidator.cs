using IdentityServer.Users;

namespace IdentityServer.Infrastructure.Users;

/// <summary>
/// SAMPLE <see cref="IUserValidator"/> — replace with one backed by your own directory / user
/// service. Resolves a single demo user key so the trusted-client user-exchange flow works out of
/// the box. Register your own after <c>AddIdentityInfrastructure()</c> to override it.
/// </summary>
public sealed class DemoUserValidator : IUserValidator
{
    public const string DemoUserKey = "alice";
    public const string DemoSubject = "11111111-1111-1111-1111-111111111111";

    public Task<string?> ResolveSubjectAsync(string userKey, CancellationToken ct = default) =>
        Task.FromResult<string?>(
            string.Equals(userKey, DemoUserKey, StringComparison.OrdinalIgnoreCase) ? DemoSubject : null);
}
