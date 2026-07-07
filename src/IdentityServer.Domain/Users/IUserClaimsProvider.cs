using System.Security.Claims;

namespace IdentityServer.Users;

/// <summary>
/// Supplies additional claims to embed in a token being generated for a user subject (for
/// example name, email, or roles). Implement this against your own user service; the identity
/// server does not know where the data lives. Return <see cref="Claim"/>s directly — the server
/// packs them into the token. Reserved claims (sub, aud, iss, exp, scope, client_id, jti, act, …)
/// are set by the server and are ignored if returned here. Claims that share a <see cref="Claim.Type"/>
/// are emitted as a JSON array (e.g. multiple <c>role</c> claims).
/// </summary>
public interface IUserClaimsProvider
{
    /// <summary>Returns the extra claims for <paramref name="subject"/>, or an empty collection if none.</summary>
    Task<IReadOnlyCollection<Claim>> GetClaimsAsync(string subject, CancellationToken ct = default);
}
