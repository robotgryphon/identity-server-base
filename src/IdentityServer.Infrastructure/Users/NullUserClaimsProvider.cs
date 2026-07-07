using System.Security.Claims;
using IdentityServer.Users;

namespace IdentityServer.Infrastructure.Users;

/// <summary>
/// Default <see cref="IUserClaimsProvider"/> that adds no claims. Register your own after
/// <c>AddIdentityInfrastructure()</c> to enrich tokens with subject claims (name, roles, …).
/// </summary>
public sealed class NullUserClaimsProvider : IUserClaimsProvider
{
    private static readonly IReadOnlyCollection<Claim> None = [];

    public Task<IReadOnlyCollection<Claim>> GetClaimsAsync(string subject, CancellationToken ct = default) =>
        Task.FromResult(None);
}
