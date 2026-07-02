namespace IdentityServer.Domain;

/// <summary>
/// A registered OAuth client. Secrets are stored hashed in <see cref="ClientSecret"/>.
/// </summary>
public sealed class Client
{
    public string ClientId { get; set; } = default!;
    public string DisplayName { get; set; } = default!;
    public bool Enabled { get; set; } = true;

    /// <summary>Grant types this client may use, e.g. client_credentials, token-exchange.</summary>
    public List<string> AllowedGrantTypes { get; set; } = new();

    /// <summary>Scopes this client is permitted to request.</summary>
    public List<string> AllowedScopes { get; set; } = new();

    /// <summary>
    /// Audiences (resource identifiers) this client may mint tokens for. A token request
    /// whose target is not in this list is rejected with invalid_target.
    /// </summary>
    public List<string> AllowedAudiences { get; set; } = new();

    /// <summary>Per-client override of the access-token lifetime, in seconds.</summary>
    public int? AccessTokenLifetimeSeconds { get; set; }

    /// <summary>Exact redirect URIs permitted for the authorization code flow.</summary>
    public List<string> RedirectUris { get; set; } = new();

    /// <summary>Require PKCE on the authorization code flow. Should stay true.</summary>
    public bool RequirePkce { get; set; } = true;

    /// <summary>
    /// Whether the client must authenticate with a secret. Public clients (e.g. SPAs, native
    /// apps) set this false and rely on PKCE; confidential clients keep it true.
    /// </summary>
    public bool RequireClientSecret { get; set; } = true;

    public List<ClientSecret> Secrets { get; set; } = new();

    public bool AllowsGrant(string grantType) => AllowedGrantTypes.Contains(grantType);
    public bool AllowsRedirectUri(string uri) => RedirectUris.Contains(uri);
}

/// <summary>A hashed client credential. A client may hold several to enable rotation.</summary>
public sealed class ClientSecret
{
    public int Id { get; set; }
    public string ClientId { get; set; } = default!;
    public Client Client { get; set; } = default!;

    /// <summary>PBKDF2 hash in the encoded form produced by <c>SecretHasher</c>.</summary>
    public string Hash { get; set; } = default!;

    public string? Description { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? ExpiresAt { get; set; }

    public bool IsActive(DateTimeOffset now) => ExpiresAt is null || ExpiresAt > now;
}
