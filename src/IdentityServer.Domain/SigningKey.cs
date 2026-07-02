namespace IdentityServer.Domain;

/// <summary>
/// An asymmetric signing key. The private key is stored as PKCS#8 PEM. In production this
/// column should be encrypted at rest (DataProtection / KMS / HSM) — see SecurityNotes.md.
/// Multiple keys coexist to support rotation: exactly one is active for signing, while
/// retired keys remain published in the JWKS so previously issued tokens still validate.
/// </summary>
public sealed class SigningKey
{
    /// <summary>The JWK "kid". Also the JWT header kid so verifiers can select the right key.</summary>
    public string Kid { get; set; } = default!;

    /// <summary>JWS algorithm, e.g. ES256.</summary>
    public string Algorithm { get; set; } = default!;

    /// <summary>PKCS#8 PEM-encoded EC private key.</summary>
    public string PrivateKeyPem { get; set; } = default!;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When set, the key is no longer used to sign but is still published for verification.</summary>
    public DateTimeOffset? RetiredAt { get; set; }

    /// <summary>True for the single key currently used to sign new tokens.</summary>
    public bool IsActive { get; set; }
}
