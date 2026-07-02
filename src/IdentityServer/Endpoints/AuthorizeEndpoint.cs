using System.Text.Encodings.Web;
using IdentityServer.Domain;
using IdentityServer.Services;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using IdentityServer.Data;

namespace IdentityServer.Endpoints;

using IdentityServer;

/// <summary>
/// The authorization endpoint (RFC 6749 §3.1) for the authorization code flow with PKCE.
/// Requires an interactive session; unauthenticated users are bounced to /account/login.
/// </summary>
public static class AuthorizeEndpoint
{
    public static void MapAuthorizeEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapGet("/connect/authorize", HandleAsync).WithName("Authorize");
    }

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        IdentityDbContext db,
        AuthorizationCodeService codes,
        IdentityServerOptions options,
        CancellationToken ct)
    {
        var q = http.Request.Query;
        var clientId = q["client_id"].ToString();
        var redirectUri = q["redirect_uri"].ToString();

        // --- Errors before redirect_uri is validated must NOT redirect (RFC 6749 §4.1.2.1) ----
        var client = string.IsNullOrEmpty(clientId)
            ? null
            : await db.Clients.AsNoTracking().FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        if (client is null || !client.Enabled)
            return ErrorPage("Unknown or disabled client.");
        if (string.IsNullOrEmpty(redirectUri) || !client.AllowsRedirectUri(redirectUri))
            return ErrorPage("Invalid redirect_uri for this client.");

        var state = q["state"].ToString();

        // --- From here, report errors by redirecting back to the client -----------------------
        if (!client.AllowsGrant(GrantTypes.AuthorizationCode))
            return Redirect(redirectUri, OAuthErrors.UnauthorizedClient,
                "Client may not use the authorization code flow.", state);

        if (q["response_type"].ToString() != ResponseTypes.Code)
            return Redirect(redirectUri, "unsupported_response_type",
                "Only response_type=code is supported.", state);

        // PKCE is mandatory (S256 only).
        var codeChallenge = q["code_challenge"].ToString();
        var codeChallengeMethod = q["code_challenge_method"].ToString();
        if (client.RequirePkce || !string.IsNullOrEmpty(codeChallenge))
        {
            if (string.IsNullOrEmpty(codeChallenge))
                return Redirect(redirectUri, OAuthErrors.InvalidRequest, "code_challenge is required.", state);
            if (codeChallengeMethod != PkceMethods.S256)
                return Redirect(redirectUri, OAuthErrors.InvalidRequest,
                    "code_challenge_method must be S256.", state);
        }

        if (!TryResolveScopes(q["scope"].ToString(), client, out var scopes, out var scopeError))
            return Redirect(redirectUri, OAuthErrors.InvalidScope, scopeError!, state);

        if (!TryResolveAudience(q["resource"].ToString(), client, out var audience, out var audError))
            return Redirect(redirectUri, OAuthErrors.InvalidTarget, audError!, state);

        // --- Require an authenticated session -------------------------------------------------
        var session = await http.AuthenticateAsync(AuthSchemes.InteractiveCookie);
        var subjectId = session.Principal?.FindFirst(JwtClaims.Subject)?.Value;
        if (session.Succeeded is false || string.IsNullOrEmpty(subjectId))
        {
            var returnUrl = http.Request.GetEncodedPathAndQuery();
            return Results.Redirect($"/account/login?returnUrl={Uri.EscapeDataString(returnUrl)}");
        }

        // --- Issue the code and redirect back -------------------------------------------------
        var code = await codes.IssueAsync(
            client.ClientId, subjectId, redirectUri, scopes, audience,
            codeChallenge, codeChallengeMethod, ct);

        var parameters = new Dictionary<string, string?> { ["code"] = code };
        if (!string.IsNullOrEmpty(state)) parameters["state"] = state;
        return Results.Redirect(QueryHelpers.AddQueryString(redirectUri, parameters));
    }

    private static bool TryResolveScopes(
        string scope, Client client, out List<string> scopes, out string? error)
    {
        scopes = new();
        var requested = OAuthHelpers.ParseSpaceList(scope);
        var wantsOffline = requested.Contains(ScopeNames.OfflineAccess);
        var resourceScopes = requested.Where(s => s != ScopeNames.OfflineAccess).ToArray();

        var disallowed = resourceScopes.Where(s => !client.AllowedScopes.Contains(s)).ToArray();
        if (disallowed.Length > 0)
        {
            error = $"Scope(s) not allowed: {string.Join(", ", disallowed)}.";
            return false;
        }

        scopes = resourceScopes.Length == 0 ? client.AllowedScopes.ToList() : resourceScopes.ToList();
        // Grant offline_access only if the client is allowed the refresh_token grant.
        if (wantsOffline && client.AllowsGrant(GrantTypes.RefreshToken))
            scopes.Add(ScopeNames.OfflineAccess);

        error = null;
        return true;
    }

    private static bool TryResolveAudience(
        string resource, Client client, out string? audience, out string? error)
    {
        audience = null;
        if (string.IsNullOrEmpty(resource))
        {
            if (client.AllowedAudiences.Count == 1)
            {
                audience = client.AllowedAudiences[0];
                error = null;
                return true;
            }
            error = "A target resource is required (client has multiple or none configured).";
            return false;
        }

        if (!client.AllowedAudiences.Contains(resource))
        {
            error = $"Client is not allowed to request tokens for '{resource}'.";
            return false;
        }

        audience = resource;
        error = null;
        return true;
    }

    private static IResult Redirect(string redirectUri, string error, string description, string state)
    {
        var parameters = new Dictionary<string, string?>
        {
            ["error"] = error,
            ["error_description"] = description,
        };
        if (!string.IsNullOrEmpty(state)) parameters["state"] = state;
        return Results.Redirect(QueryHelpers.AddQueryString(redirectUri, parameters));
    }

    private static IResult ErrorPage(string message) =>
        Results.Content(
            $"<!doctype html><html><body style=\"font-family:sans-serif\"><h1>Authorization error</h1>" +
            $"<p>{HtmlEncoder.Default.Encode(message)}</p></body></html>",
            "text/html", statusCode: StatusCodes.Status400BadRequest);
}
