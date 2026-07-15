namespace IdentityServer;

/// <summary>Well-known OAuth 2.0 / RFC 8693 identifiers used throughout the server.</summary>
public static class GrantTypes
{
    public const string ClientCredentials = "client_credentials";
    public const string TokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange";

    /// <summary>Grant types this server can issue tokens for. Service-to-service only — there is
    /// no interactive user login, so no authorization_code / refresh_token.</summary>
    public static readonly IReadOnlySet<string> Supported =
        new HashSet<string> { ClientCredentials, TokenExchange };
}

public static class TokenTypes
{
    // RFC 8693 §3 token type identifiers.
    public const string AccessToken = "urn:ietf:params:oauth:token-type:access_token";
    public const string Jwt = "urn:ietf:params:oauth:token-type:jwt";

    /// <summary>
    /// Custom subject_token_type for the trusted-client user-exchange flow: the subject_token is a
    /// bare user key (not a token) resolved to a subject via <see cref="Users.IUserValidator"/>.
    /// </summary>
    public const string UserKey = "urn:identityserver:params:oauth:token-type:user-key";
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
