using IdentityServer.Domain;
using IdentityServer.Services;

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
        AuthorizationCodeService codes,
        RefreshTokenService refreshTokens,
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

        // authorization_code and refresh_token may be used by public clients (PKCE, no secret);
        // the other grants always require confidential client authentication.
        var isCodeFlow = grantType is GrantTypes.AuthorizationCode or GrantTypes.RefreshToken;
        var auth = isCodeFlow
            ? await clientAuth.ResolveForCodeFlowAsync(http.Request, form, ct)
            : await clientAuth.AuthenticateAsync(http.Request, form, ct);
        if (!auth.Succeeded)
            return OAuthHelpers.InvalidClient(auth.ErrorDescription);
        var client = auth.Client!;

        return grantType switch
        {
            GrantTypes.ClientCredentials =>
                await ClientCredentialsAsync(http, form, client, tokens, options, ct),
            GrantTypes.TokenExchange =>
                await TokenExchangeAsync(http, form, client, tokens, options, ct),
            GrantTypes.AuthorizationCode =>
                await AuthorizationCodeAsync(http, form, client, tokens, codes, refreshTokens, options, ct),
            GrantTypes.RefreshToken =>
                await RefreshTokenAsync(http, form, client, tokens, refreshTokens, options, ct),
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

        // Machine identity: subject is the client itself, no actor.
        var issued = await tokens.IssueAccessTokenAsync(
            issuer, client.ClientId, client.ClientId, audience!, scopes, actor: null, lifetime, ct);

        return TokenResponse(issued);
    }

    // ---- token exchange (RFC 8693) -----------------------------------------------------

    private static async Task<IResult> TokenExchangeAsync(
        HttpContext http, IFormCollection form, Client client,
        TokenService tokens, IdentityServerOptions options, CancellationToken ct)
    {
        if (!client.AllowsGrant(GrantTypes.TokenExchange))
            return OAuthHelpers.Error(OAuthErrors.UnauthorizedClient,
                "Client is not permitted to use the token-exchange grant.");

        var subjectToken = form["subject_token"].ToString();
        var subjectTokenType = form["subject_token_type"].ToString();
        if (string.IsNullOrEmpty(subjectToken))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest, "subject_token is required.");
        if (subjectTokenType is not (TokenTypes.AccessToken or TokenTypes.Jwt))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest,
                $"Unsupported subject_token_type '{subjectTokenType}'.");

        // requested_token_type is optional; we only issue access tokens.
        var requestedType = form["requested_token_type"].ToString();
        if (!string.IsNullOrEmpty(requestedType) &&
            requestedType is not (TokenTypes.AccessToken or TokenTypes.Jwt))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest,
                $"Unsupported requested_token_type '{requestedType}'.");

        var issuer = OAuthHelpers.ResolveIssuer(http.Request, options);

        var validation = await tokens.ValidateSelfIssuedAsync(subjectToken, issuer, ct);
        if (!validation.IsValid)
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant,
                "subject_token is not valid or was not issued by this server.");

        var subject = validation.Claims.TryGetValue(JwtClaims.Subject, out var sub)
            ? sub?.ToString()
            : null;
        if (string.IsNullOrEmpty(subject))
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "subject_token has no subject.");

        if (!TryResolveScopes(form, client, out var scopes, out var scopeError))
            return scopeError!;

        if (!TryResolveAudience(form, client, out var audience, out var audienceError))
            return audienceError!;

        // RFC 8693 §4.1: the acting party is the authenticated client. Preserve any existing
        // delegation chain by nesting the prior act claim.
        var actor = new Dictionary<string, object> { [JwtClaims.Subject] = client.ClientId };
        if (validation.Claims.TryGetValue(JwtClaims.Actor, out var priorAct) && priorAct is not null)
            actor[JwtClaims.Actor] = priorAct;

        var lifetime = client.AccessTokenLifetimeSeconds ?? options.AccessTokenLifetimeSeconds;
        var issued = await tokens.IssueAccessTokenAsync(
            issuer, subject, client.ClientId, audience!, scopes, actor, lifetime, ct);

        return TokenResponse(issued, TokenTypes.AccessToken);
    }

    // ---- authorization_code (RFC 6749 §4.1 + PKCE RFC 7636) ----------------------------

    private static async Task<IResult> AuthorizationCodeAsync(
        HttpContext http, IFormCollection form, Client client,
        TokenService tokens, AuthorizationCodeService codes, RefreshTokenService refreshTokens,
        IdentityServerOptions options, CancellationToken ct)
    {
        if (!client.AllowsGrant(GrantTypes.AuthorizationCode))
            return OAuthHelpers.Error(OAuthErrors.UnauthorizedClient,
                "Client is not permitted to use the authorization_code grant.");

        var code = form["code"].ToString();
        if (string.IsNullOrEmpty(code))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest, "code is required.");

        var redeemed = await codes.RedeemAsync(code, ct);
        if (redeemed is null)
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "Authorization code is invalid or expired.");

        // The code is bound to the client and redirect_uri it was issued for.
        if (redeemed.ClientId != client.ClientId)
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "Authorization code was issued to another client.");
        if (redeemed.RedirectUri != form["redirect_uri"].ToString())
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "redirect_uri does not match the authorization request.");

        // PKCE proof.
        var verifier = form["code_verifier"].ToString();
        if (string.IsNullOrEmpty(verifier) || !PkceValidator.VerifyS256(verifier, redeemed.CodeChallenge))
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "Invalid PKCE code_verifier.");

        var issuer = OAuthHelpers.ResolveIssuer(http.Request, options);
        var lifetime = client.AccessTokenLifetimeSeconds ?? options.AccessTokenLifetimeSeconds;
        var accessScopes = redeemed.Scopes.Where(s => s != ScopeNames.OfflineAccess).ToArray();

        // User identity: subject is the end user, no actor.
        var issued = await tokens.IssueAccessTokenAsync(
            issuer, redeemed.SubjectId, client.ClientId, redeemed.Audience ?? "",
            accessScopes, actor: null, lifetime, ct);

        string? refreshToken = null;
        if (redeemed.Scopes.Contains(ScopeNames.OfflineAccess) && client.AllowsGrant(GrantTypes.RefreshToken))
            refreshToken = await refreshTokens.IssueAsync(
                client.ClientId, redeemed.SubjectId, redeemed.Scopes, redeemed.Audience, ct);

        return TokenResponse(issued, refreshToken: refreshToken);
    }

    // ---- refresh_token (RFC 6749 §6, with rotation) ------------------------------------

    private static async Task<IResult> RefreshTokenAsync(
        HttpContext http, IFormCollection form, Client client,
        TokenService tokens, RefreshTokenService refreshTokens,
        IdentityServerOptions options, CancellationToken ct)
    {
        if (!client.AllowsGrant(GrantTypes.RefreshToken))
            return OAuthHelpers.Error(OAuthErrors.UnauthorizedClient,
                "Client is not permitted to use the refresh_token grant.");

        var presented = form["refresh_token"].ToString();
        if (string.IsNullOrEmpty(presented))
            return OAuthHelpers.Error(OAuthErrors.InvalidRequest, "refresh_token is required.");

        var record = await refreshTokens.RedeemAsync(presented, client.ClientId, ct);
        if (record is null)
            return OAuthHelpers.Error(OAuthErrors.InvalidGrant, "Refresh token is invalid, expired, or reused.");

        // Optional down-scoping: requested scopes must be a subset of the token's scopes.
        var scopes = record.Scopes.ToList();
        var requested = OAuthHelpers.ParseSpaceList(form["scope"].ToString());
        if (requested.Length > 0)
        {
            var disallowed = requested.Where(s => !record.Scopes.Contains(s)).ToArray();
            if (disallowed.Length > 0)
                return OAuthHelpers.Error(OAuthErrors.InvalidScope,
                    $"Requested scope(s) exceed the refresh token grant: {string.Join(", ", disallowed)}.");
            scopes = requested.ToList();
        }

        var issuer = OAuthHelpers.ResolveIssuer(http.Request, options);
        var lifetime = client.AccessTokenLifetimeSeconds ?? options.AccessTokenLifetimeSeconds;
        var accessScopes = scopes.Where(s => s != ScopeNames.OfflineAccess).ToArray();

        var issued = await tokens.IssueAccessTokenAsync(
            issuer, record.SubjectId, client.ClientId, record.Audience ?? "",
            accessScopes, actor: null, lifetime, ct);

        // Rotation: mint a replacement refresh token carrying the (possibly narrowed) scopes.
        var rotated = await refreshTokens.IssueAsync(
            client.ClientId, record.SubjectId, scopes, record.Audience, ct);

        return TokenResponse(issued, refreshToken: rotated);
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

    private static IResult TokenResponse(
        IssuedToken issued, string? issuedTokenType = null, string? refreshToken = null)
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
        if (refreshToken is not null)
            body["refresh_token"] = refreshToken;

        return Results.Json(body, statusCode: StatusCodes.Status200OK);
    }
}
