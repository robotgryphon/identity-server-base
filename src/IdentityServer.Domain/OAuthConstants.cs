namespace IdentityServer;

/// <summary>Well-known OAuth 2.0 / RFC 8693 identifiers used throughout the server.</summary>
public static class GrantTypes
{
    public const string ClientCredentials = "client_credentials";
    public const string TokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AuthorizationCode = "authorization_code";
    public const string RefreshToken = "refresh_token";

    /// <summary>Grant types this server can issue tokens for.</summary>
    public static readonly IReadOnlySet<string> Supported =
        new HashSet<string> { ClientCredentials, TokenExchange, AuthorizationCode, RefreshToken };
}

public static class ResponseTypes
{
    public const string Code = "code";
}

/// <summary>PKCE code-challenge methods (RFC 7636). "plain" is intentionally not supported.</summary>
public static class PkceMethods
{
    public const string S256 = "S256";
}

public static class ScopeNames
{
    /// <summary>Requests a refresh token (RFC 6749 / OIDC offline_access).</summary>
    public const string OfflineAccess = "offline_access";
}

public static class TokenTypes
{
    // RFC 8693 §3 token type identifiers.
    public const string AccessToken = "urn:ietf:params:oauth:token-type:access_token";
    public const string Jwt = "urn:ietf:params:oauth:token-type:jwt";
}

public static class OAuthErrors
{
    public const string InvalidRequest = "invalid_request";
    public const string InvalidClient = "invalid_client";
    public const string InvalidGrant = "invalid_grant";
    public const string UnauthorizedClient = "unauthorized_client";
    public const string UnsupportedGrantType = "unsupported_grant_type";
    public const string InvalidScope = "invalid_scope";
    public const string InvalidTarget = "invalid_target"; // RFC 8707 (resource indicators)
}

public static class JwtClaims
{
    public const string Subject = "sub";
    public const string ClientId = "client_id";
    public const string Scope = "scope";
    public const string Actor = "act"; // RFC 8693 §4.1 delegation claim
    public const string JwtId = "jti";
    public const string Audience = "aud";
}

/// <summary>Identifiers for the server's own administrative API.</summary>
public static class AdminApi
{
    /// <summary>Scope a token must carry to call the admin API.</summary>
    public const string Scope = "identity.admin";

    /// <summary>Audience the admin API accepts. Distinct from resource-server audiences.</summary>
    public const string Audience = "identity-admin-api";

    /// <summary>Authorization policy name.</summary>
    public const string Policy = "AdminApi";
}

/// <summary>Authorization policy names for resource surfaces.</summary>
public static class Policies
{
    public const string ResourceApi = "ResourceApi";
}

public static class AuthSchemes
{
    /// <summary>Cookie scheme for the interactive login session backing /connect/authorize.</summary>
    public const string InteractiveCookie = "idsrv.session";
}
