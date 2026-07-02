namespace IdentityServer.Domain;

/// <summary>
/// An end user who can authenticate interactively (authorization code flow). The user's
/// <see cref="Id"/> is the stable <c>sub</c> claim placed in tokens issued on their behalf.
/// </summary>
public sealed class User
{
    /// <summary>Stable subject identifier (opaque, e.g. a GUID). Never reuse.</summary>
    public string Id { get; set; } = default!;

    public string Username { get; set; } = default!;

    /// <summary>PBKDF2 hash in the encoded form produced by <c>SecretHasher</c>.</summary>
    public string PasswordHash { get; set; } = default!;

    public string DisplayName { get; set; } = default!;

    public bool Enabled { get; set; } = true;
}
