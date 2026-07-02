using System.Net.Http.Headers;
using System.Text;
using IdentityServer.Data;
using IdentityServer.Domain;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;

namespace IdentityServer.Services;

/// <summary>
/// Authenticates the calling client from a token request. Supports both
/// <c>client_secret_basic</c> (HTTP Basic header) and <c>client_secret_post</c>
/// (credentials in the form body), per RFC 6749 §2.3.1.
/// </summary>
public sealed class ClientAuthenticator(IdentityDbContext db, TimeProvider clock)
{
    public async Task<ClientAuthResult> AuthenticateAsync(
        HttpRequest request, IFormCollection form, CancellationToken ct = default)
    {
        if (!TryReadCredentials(request, form, out var clientId, out var secret))
            return ClientAuthResult.Fail(OAuthErrors.InvalidClient, "No client credentials were presented.");

        var client = await db.Clients
            .Include(c => c.Secrets)
            .FirstOrDefaultAsync(c => c.ClientId == clientId, ct);

        // Same generic failure whether the client is unknown, disabled, or the secret is
        // wrong — avoids leaking which client ids exist.
        if (client is null || !client.Enabled)
            return ClientAuthResult.Fail(OAuthErrors.InvalidClient, "Client authentication failed.");

        var now = clock.GetUtcNow();
        var matched = client.Secrets.Any(s => s.IsActive(now) && SecretHasher.Verify(secret, s.Hash));
        if (!matched)
            return ClientAuthResult.Fail(OAuthErrors.InvalidClient, "Client authentication failed.");

        return ClientAuthResult.Ok(client);
    }

    /// <summary>
    /// Resolves the client for flows that may involve public clients (authorization_code,
    /// refresh_token). Confidential clients must still pass secret authentication; public
    /// clients (RequireClientSecret = false) are identified by client_id alone and rely on PKCE.
    /// </summary>
    public async Task<ClientAuthResult> ResolveForCodeFlowAsync(
        HttpRequest request, IFormCollection form, CancellationToken ct = default)
    {
        var clientId = form["client_id"].ToString();
        if (string.IsNullOrEmpty(clientId))
            return ClientAuthResult.Fail(OAuthErrors.InvalidClient, "client_id is required.");

        var client = await db.Clients.Include(c => c.Secrets)
            .FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        if (client is null || !client.Enabled)
            return ClientAuthResult.Fail(OAuthErrors.InvalidClient, "Client authentication failed.");

        // Confidential client: delegate to full secret verification.
        if (client.RequireClientSecret)
            return await AuthenticateAsync(request, form, ct);

        return ClientAuthResult.Ok(client);
    }

    private static bool TryReadCredentials(
        HttpRequest request, IFormCollection form, out string clientId, out string secret)
    {
        clientId = string.Empty;
        secret = string.Empty;

        var auth = request.Headers.Authorization.ToString();
        if (!string.IsNullOrEmpty(auth) &&
            AuthenticationHeaderValue.TryParse(auth, out var parsed) &&
            string.Equals(parsed.Scheme, "Basic", StringComparison.OrdinalIgnoreCase) &&
            parsed.Parameter is { Length: > 0 } param)
        {
            string decoded;
            try { decoded = Encoding.UTF8.GetString(Convert.FromBase64String(param)); }
            catch (FormatException) { return false; }

            var sep = decoded.IndexOf(':');
            if (sep < 0) return false;
            // Values are form-urlencoded within the Basic credential per RFC 6749 §2.3.1.
            clientId = Uri.UnescapeDataString(decoded[..sep]);
            secret = Uri.UnescapeDataString(decoded[(sep + 1)..]);
            return clientId.Length > 0;
        }

        clientId = form["client_id"].ToString();
        secret = form["client_secret"].ToString();
        return clientId.Length > 0 && secret.Length > 0;
    }
}

public sealed record ClientAuthResult(Client? Client, string? Error, string? ErrorDescription)
{
    public bool Succeeded => Client is not null;
    public static ClientAuthResult Ok(Client client) => new(client, null, null);
    public static ClientAuthResult Fail(string error, string description) => new(null, error, description);
}
