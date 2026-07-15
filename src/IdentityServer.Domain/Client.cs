using System.ComponentModel.DataAnnotations.Schema;

namespace IdentityServer.Domain;

/// <summary>
/// A registered (confidential, service-to-service) OAuth client. Its string collections (grant
/// types, scopes, audiences) are stored as primitive child rows — one string per row — rather
/// than serialized blobs, so the schema contains no JSON. The <c>Allowed*</c> facades project
/// those child rows back to plain strings for the business logic; use the <c>Replace*</c> methods
/// to mutate them.
/// </summary>
public sealed class Client
{
    public string ClientId { get; set; } = default!;
    public string DisplayName { get; set; } = default!;
    public bool Enabled { get; set; } = true;

    /// <summary>Per-client override of the access-token lifetime, in seconds.</summary>
    public int? AccessTokenLifetimeSeconds { get; set; }

    /// <summary>
    /// Whether this client may mint tokens on behalf of a user via token-exchange with a
    /// <c>user-key</c> subject token. This is an impersonation capability — grant it only to a
    /// small set of highly-trusted clients.
    /// </summary>
    public bool AllowUserImpersonation { get; set; }

    // --- Mapped child collections (one primitive value per row) ---------------------------
    public ICollection<ClientGrantType> GrantTypes { get; set; } = new List<ClientGrantType>();
    public ICollection<ClientScope> Scopes { get; set; } = new List<ClientScope>();
    public ICollection<ClientAudience> Audiences { get; set; } = new List<ClientAudience>();
    public List<ClientSecret> Secrets { get; set; } = new();

    // --- String facades used by the business logic ---------------------------------------
    [NotMapped] public IReadOnlyList<string> AllowedGrantTypes => GrantTypes.Select(x => x.Value).ToList();
    [NotMapped] public IReadOnlyList<string> AllowedScopes => Scopes.Select(x => x.Value).ToList();
    [NotMapped] public IReadOnlyList<string> AllowedAudiences => Audiences.Select(x => x.Value).ToList();

    public bool AllowsGrant(string grantType) => GrantTypes.Any(x => x.Value == grantType);

    public void ReplaceGrantTypes(IEnumerable<string> values) =>
        Replace(GrantTypes, values, v => new ClientGrantType { Value = v });
    public void ReplaceScopes(IEnumerable<string> values) =>
        Replace(Scopes, values, v => new ClientScope { Value = v });
    public void ReplaceAudiences(IEnumerable<string> values) =>
        Replace(Audiences, values, v => new ClientAudience { Value = v });

    private static void Replace<T>(ICollection<T> target, IEnumerable<string> values, Func<string, T> make)
    {
        target.Clear();
        foreach (var value in values.Distinct())
            target.Add(make(value));
    }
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

/// <summary>One value in a client's string collection. Surrogate int key + a (ClientId, Value)
/// unique index keeps every column primitive.</summary>
public interface IClientValue
{
    int Id { get; set; }
    string ClientId { get; set; }
    string Value { get; set; }
}

public sealed class ClientGrantType : IClientValue { public int Id { get; set; } public string ClientId { get; set; } = default!; public string Value { get; set; } = default!; }
public sealed class ClientScope : IClientValue { public int Id { get; set; } public string ClientId { get; set; } = default!; public string Value { get; set; } = default!; }
public sealed class ClientAudience : IClientValue { public int Id { get; set; } public string ClientId { get; set; } = default!; public string Value { get; set; } = default!; }
