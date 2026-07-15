using IdentityServer.Domain;
using IdentityServer.Services;
using IdentityServer.Users;

namespace IdentityServer.Endpoints;

public static class TokenEndpoint
{
    public static void MapTokenEndpoint(this IEndpointRouteBuilder app)
    {
        app.MapPost("/connect/token", HandleAsync)
            .WithName("Token")
            .DisableAntiforgery();
    }

    private static async Task<IResult> HandleAsync(
        HttpContext http,
        ClientAuthenticator clientAuth,
        TokenService tokens,
        IUserClaimsProvider userClaims,
        IUserValidator users,
        IdentityServerOptions options,
        CancellationToken ct)
    {
        if (!http.Request.HasFormContentType)
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest,
                "Request must be application/x-www-form-urlencoded.");

        var form = await http.Request.ReadFormAsync(ct);
        var grantType = form["grant_type"].ToString();

        if (grantType.Length == 0)
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest, "grant_type is required.");
        if (!GrantTypes.Supported.Contains(grantType))
            return OAuthHelpers.Error(OAuthErrors.UnsupportedGrantType,
                $"grant_type '{grantType}' is not supported.");

        // All clients are confidential (service-to-service) — always authenticate with a secret.
        var auth = await clientAuth.AuthenticateAsync(http.Request, form, ct);
        if (!auth.Succeeded)
            return OAuthHelpers.InvalidClient(auth.ErrorDescription);
        var client = auth.Client!;

        return grantType switch
        {
            GrantTypes.ClientCredentials =>
                await ClientCredentialsAsync(http, form, client, tokens, options, ct),
            GrantTypes.TokenExchange =>
                await TokenExchangeAsync(http, form, client, tokens, userClaims, users, options, ct),
            _ => OAuthHelpers.Error(OAuthErrors.UnsupportedGrantType,
                $"grant_type '{grantType}' is not supported."),
        };
    }

    // ---- client_credentials (RFC 6749 §4.4) --------------------------------------------

    private static async Task<IResult> ClientCredentialsAsync(
        HttpContext http, IFormCollection form, Client client,
        TokenService tokens, IdentityServerOptions options, CancellationToken ct)
    {
        if (!client.AllowsGrant(GrantTypes.ClientCredentials))
            return OAuthHelpers.Error(OAuthErrors.UnauthorizedClient,
                "Client is not permitted to use the client_credentials grant.");

        if (!TryResolveScopes(form, client, out var scopes, out var scopeError))
            return scopeError!;

        if (!TryResolveAudience(form, client, out var audience, out var audienceError))
            return audienceError!;

        var issuer = OAuthHelpers.ResolveIssuer(http.Request, options);
        var lifetime = client.AccessTokenLifetimeSeconds ?? options.AccessTokenLifetimeSeconds;

        // Machine identity: subject is the client itself, no actor, no user claims.
        var issued = await tokens.IssueAccessTokenAsync(
            issuer, client.ClientId, client.ClientId, audience!, scopes, actor: null, lifetime, ct: ct);

        return TokenResponse(issued);
    }

    // ---- token exchange (RFC 8693) -----------------------------------------------------

    private static async Task<IResult> TokenExchangeAsync(
        HttpContext http, IFormCollection form, Client client,
        TokenService tokens, IUserClaimsProvider userClaims, IUserValidator users,
        IdentityServerOptions options, CancellationToken ct)
    {
        if (!client.AllowsGrant(GrantTypes.TokenExchange))
            return OAuthHelpers.Error(OAuthErrors.UnauthorizedClient,
                "Client is not permitted to use the token-exchange grant.");

        var subjectToken = form["subject_token"].ToString();
        var subjectTokenType = form["subject_token_type"].ToString();
        if (string.IsNullOrEmpty(subjectToken))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest, "subject_token is required.");
        if (subjectTokenType is not (TokenTypes.AccessToken or TokenTypes.Jwt or TokenTypes.UserKey))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest,
                $"Unsupported subject_token_type '{subjectTokenType}'.");

        // requested_token_type is optional; we only issue access tokens.
        var requestedType = form["requested_token_type"].ToString();
        if (!string.IsNullOrEmpty(requestedType) &&
            requestedType is not (TokenTypes.AccessToken or TokenTypes.Jwt))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest,
                $"Unsupported requested_token_type '{requestedType}'.");

        var issuer = OAuthHelpers.ResolveIssuer(http.Request, options);

        // Resolve the subject (the party the token is minted for) and any inherited delegation.
        string? subject;
        object? priorActor = null;

        if (subjectTokenType == TokenTypes.UserKey)
        {
            // Trusted-client user exchange: the client vouches for a user by unique key. This is an
            // impersonation capability, gated per client — see AllowUserImpersonation.
            if (!client.AllowUserImpersonation)
                return OAuthHelpers.Error(OAuthErrors.UnauthorizedClient,
                    "Client is not permitted to mint tokens on behalf of a user.");

            subject = await users.ResolveSubjectAsync(subjectToken, ct);
            if (string.IsNullOrEmpty(subject))
                return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "Unknown or inactive user.");
        }
        else
        {
            // Standard OBO: the subject_token is an access token this server issued.
            var validation = await tokens.ValidateSelfIssuedAsync(subjectToken, issuer, ct);
            if (!validation.IsValid)
                return OAuthHelpers.Error(OAuthErrors.InvalidGrant,
                    "subject_token is not valid or was not issued by this server.");

            subject = validation.Claims.TryGetValue(JwtClaims.Subject, out var sub) ? sub?.ToString() : null;
            if (string.IsNullOrEmpty(subject))
                return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "subject_token has no subject.");

            if (validation.Claims.TryGetValue(JwtClaims.Actor, out var priorAct))
                priorActor = priorAct;
        }

        if (!TryResolveScopes(form, client, out var scopes, out var scopeError))
            return scopeError!;

        if (!TryResolveAudience(form, client, out var audience, out var audienceError))
            return audienceError!;

        // RFC 8693 §4.1: the acting party is the authenticated client. Preserve any existing
        // delegation chain by nesting the prior act claim.
        var actor = new Dictionary<string, object> { [JwtClaims.Subject] = client.ClientId };
        if (priorActor is not null)
            actor[JwtClaims.Actor] = priorActor;

        var lifetime = client.AccessTokenLifetimeSeconds ?? options.AccessTokenLifetimeSeconds;
        var extra = await userClaims.GetClaimsAsync(subject, ct);
        var issued = await tokens.IssueAccessTokenAsync(
            issuer, subject, client.ClientId, audience!, scopes, actor, lifetime, extra, ct);

        return TokenResponse(issued, TokenTypes.AccessToken);
    }

    // ---- shared helpers ----------------------------------------------------------------

    private static bool TryResolveScopes(
        IFormCollection form, Client client, out string[] scopes, out IResult? error)
    {
        var requested = OAuthHelpers.ParseSpaceList(form["scope"].ToString());
        if (requested.Length == 0)
        {
            // No scope requested: grant the client's full allowed set.
            scopes = client.AllowedScopes.ToArray();
            error = null;
            return true;
        }

        var disallowed = requested.Where(s => !client.AllowedScopes.Contains(s)).ToArray();
        if (disallowed.Length > 0)
        {
            scopes = [];
            error = OAuthHelpers.Error(OAuthErrors.InvalidScope,
                $"Scope(s) not allowed for this client: {string.Join(", ", disallowed)}.");
            return false;
        }

        scopes = requested;
        error = null;
        return true;
    }

    private static bool TryResolveAudience(
        IFormCollection form, Client client, out string? audience, out IResult? error)
    {
        var requested = OAuthHelpers.ResolveRequestedAudience(form);
        if (requested is null)
        {
            if (client.AllowedAudiences.Count == 1)
            {
                audience = client.AllowedAudiences[0];
                error = null;
                return true;
            }
            audience = null;
            error = OAuthHelpers.Error(OAuthErrors.InvalidTarget,
                "A target resource/audience is required (client has multiple or none configured).");
            return false;
        }

        if (!client.AllowedAudiences.Contains(requested))
        {
            audience = null;
            error = OAuthHelpers.Error(OAuthErrors.InvalidTarget,
                $"Client is not allowed to request tokens for '{requested}'.");
            return false;
        }

        audience = requested;
        error = null;
        return true;
    }

    private static IResult TokenResponse(IssuedToken issued, string? issuedTokenType = null)
    {
        var body = new Dictionary<string, object?>
        {
            ["access_token"] = issued.AccessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = issued.ExpiresInSeconds,
            ["scope"] = issued.Scope,
        };
        if (issuedTokenType is not null)
            body["issued_token_type"] = issuedTokenType; // RFC 8693 §2.2.1

        return Results.Json(body, statusCode: StatusCodes.Status200OK);
    }
}
