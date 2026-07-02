namespace IdentityServer.Admin;

// ---- Requests --------------------------------------------------------------------------

public sealed record CreateClientRequest
{
    public string ClientId { get; init; } = default!;
    public string DisplayName { get; init; } = default!;
    public List<string> AllowedGrantTypes { get; init; } = new();
    public List<string> AllowedScopes { get; init; } = new();
    public List<string> AllowedAudiences { get; init; } = new();
    public List<string> RedirectUris { get; init; } = new();
    public int? AccessTokenLifetimeSeconds { get; init; }

    /// <summary>Public clients (SPA/native) set false and rely on PKCE.</summary>
    public bool RequireClientSecret { get; init; } = true;
    public bool RequirePkce { get; init; } = true;

    /// <summary>When true (default), the server generates and returns an initial secret.</summary>
    public bool GenerateSecret { get; init; } = true;
}

/// <summary>All fields optional; only those provided are changed. ClientId is immutable.</summary>
public sealed record UpdateClientRequest
{
    public string? DisplayName { get; init; }
    public bool? Enabled { get; init; }
    public List<string>? AllowedGrantTypes { get; init; }
    public List<string>? AllowedScopes { get; init; }
    public List<string>? AllowedAudiences { get; init; }
    public List<string>? RedirectUris { get; init; }
    public int? AccessTokenLifetimeSeconds { get; init; }
    public bool? RequireClientSecret { get; init; }
    public bool? RequirePkce { get; init; }
}

public sealed record AddSecretRequest
{
    /// <summary>Optional caller-supplied secret. If omitted, the server generates one.</summary>
    public string? Secret { get; init; }
    public string? Description { get; init; }
    public DateTimeOffset? ExpiresAt { get; init; }
}

// ---- Responses -------------------------------------------------------------------------

public sealed record SecretInfo(
    int Id, string? Description, DateTimeOffset CreatedAt, DateTimeOffset? ExpiresAt, bool Active);

public sealed record ClientDetail(
    string ClientId,
    string DisplayName,
    bool Enabled,
    List<string> AllowedGrantTypes,
    List<string> AllowedScopes,
    List<string> AllowedAudiences,
    List<string> RedirectUris,
    bool RequireClientSecret,
    bool RequirePkce,
    int? AccessTokenLifetimeSeconds,
    List<SecretInfo> Secrets);

/// <summary>Returned on create. <see cref="Secret"/> is the one-time plaintext, if generated.</summary>
public sealed record CreateClientResponse(ClientDetail Client, string? Secret);

/// <summary>Returned when a secret is added. <see cref="Secret"/> is shown only once.</summary>
public sealed record AddSecretResponse(int Id, string Secret, DateTimeOffset? ExpiresAt);
