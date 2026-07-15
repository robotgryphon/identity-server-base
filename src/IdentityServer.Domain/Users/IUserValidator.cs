namespace IdentityServer.Users;

/// <summary>
/// Resolves a user to a stable subject id from a unique key, for the trusted-client user-exchange
/// flow (a permitted client vouches for a user via <c>subject_token_type=</c>
/// <see cref="IdentityServer.TokenTypes.UserKey"/>). No credential is checked — the authenticated
/// client is the trust anchor. Implement this against your own directory / user service so it can
/// be swapped without the server knowing your user schema.
/// </summary>
public interface IUserValidator
{
    /// <summary>
    /// Resolves the user identified by <paramref name="userKey"/> (username, email, employee id, …)
    /// to the stable subject id placed in the token's <c>sub</c>, or <c>null</c> if the user is
    /// unknown or inactive.
    /// </summary>
    Task<string?> ResolveSubjectAsync(string userKey, CancellationToken ct = default);
}
