using System.Security.Cryptography;
using IdentityServer.Data;
using IdentityServer.Domain;
using IdentityServer.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.Admin;

public enum AdminStatus { Ok, NotFound, Invalid, Conflict }

/// <summary>Outcome of an admin operation, mapped to HTTP status by the endpoint layer.</summary>
public sealed record AdminResult<T>(AdminStatus Status, T? Value, string? Error)
{
    public static AdminResult<T> Ok(T value) => new(AdminStatus.Ok, value, null);
    public static AdminResult<T> NotFound(string? error = null) => new(AdminStatus.NotFound, default, error);
    public static AdminResult<T> Invalid(string error) => new(AdminStatus.Invalid, default, error);
    public static AdminResult<T> Conflict(string error) => new(AdminStatus.Conflict, default, error);
}

/// <summary>
/// Client registration and secret lifecycle for the admin API. Plaintext secrets are
/// generated here, returned once to the caller, and only ever persisted as PBKDF2 hashes.
/// </summary>
public sealed class ClientAdminService(IdentityDbContext db, TimeProvider clock)
{
    public async Task<IReadOnlyList<ClientDetail>> ListAsync(CancellationToken ct = default)
    {
        var clients = await db.Clients.Include(c => c.Secrets).AsNoTracking().ToListAsync(ct);
        var now = clock.GetUtcNow();
        return clients.Select(c => ToDetail(c, now)).ToList();
    }

    public async Task<ClientDetail?> GetAsync(string clientId, CancellationToken ct = default)
    {
        var client = await db.Clients.Include(c => c.Secrets).AsNoTracking()
            .FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        return client is null ? null : ToDetail(client, clock.GetUtcNow());
    }

    public async Task<AdminResult<CreateClientResponse>> CreateAsync(
        CreateClientRequest req, CancellationToken ct = default)
    {
        var clientId = req.ClientId?.Trim() ?? "";
        if (Validate(clientId, req.DisplayName, req.AllowedGrantTypes,
                req.AllowedScopes, req.AllowedAudiences, out var error) is false)
            return AdminResult<CreateClientResponse>.Invalid(error!);

        if (await db.Clients.AnyAsync(c => c.ClientId == clientId, ct))
            return AdminResult<CreateClientResponse>.Conflict($"Client '{clientId}' already exists.");

        var now = clock.GetUtcNow();
        var client = new Client
        {
            ClientId = clientId,
            DisplayName = req.DisplayName.Trim(),
            Enabled = true,
            RequireClientSecret = req.RequireClientSecret,
            RequirePkce = req.RequirePkce,
            AccessTokenLifetimeSeconds = req.AccessTokenLifetimeSeconds,
        };
        client.ReplaceGrantTypes(Clean(req.AllowedGrantTypes));
        client.ReplaceScopes(Clean(req.AllowedScopes));
        client.ReplaceAudiences(Clean(req.AllowedAudiences));
        client.ReplaceRedirectUris(Clean(req.RedirectUris));

        // Public clients don't get a secret even if GenerateSecret defaulted to true.
        string? plaintext = null;
        if (req.GenerateSecret && client.RequireClientSecret)
        {
            plaintext = GenerateSecret();
            client.Secrets.Add(new ClientSecret
            {
                ClientId = clientId,
                Hash = SecretHasher.Hash(plaintext),
                Description = "Initial secret",
                CreatedAt = now,
            });
        }

        db.Clients.Add(client);
        await db.SaveChangesAsync(ct);
        return AdminResult<CreateClientResponse>.Ok(
            new CreateClientResponse(ToDetail(client, now), plaintext));
    }

    public async Task<AdminResult<ClientDetail>> UpdateAsync(
        string clientId, UpdateClientRequest req, CancellationToken ct = default)
    {
        var client = await db.Clients.Include(c => c.Secrets)
            .FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        if (client is null)
            return AdminResult<ClientDetail>.NotFound($"Client '{clientId}' not found.");

        if (req.AllowedGrantTypes is { } grants)
        {
            var invalid = grants.Where(g => !GrantTypes.Supported.Contains(g)).ToArray();
            if (invalid.Length > 0)
                return AdminResult<ClientDetail>.Invalid(
                    $"Unsupported grant type(s): {string.Join(", ", invalid)}.");
            client.ReplaceGrantTypes(Clean(grants));
        }

        if (req.DisplayName is { } name)
        {
            if (string.IsNullOrWhiteSpace(name))
                return AdminResult<ClientDetail>.Invalid("DisplayName cannot be blank.");
            client.DisplayName = name.Trim();
        }
        if (req.Enabled is { } enabled) client.Enabled = enabled;
        if (req.AllowedScopes is { } scopes) client.ReplaceScopes(Clean(scopes));
        if (req.AllowedAudiences is { } audiences) client.ReplaceAudiences(Clean(audiences));
        if (req.RedirectUris is { } redirects) client.ReplaceRedirectUris(Clean(redirects));
        if (req.RequireClientSecret is { } requireSecret) client.RequireClientSecret = requireSecret;
        if (req.RequirePkce is { } requirePkce) client.RequirePkce = requirePkce;
        if (req.AccessTokenLifetimeSeconds is { } lifetime)
            client.AccessTokenLifetimeSeconds = lifetime;

        await db.SaveChangesAsync(ct);
        return AdminResult<ClientDetail>.Ok(ToDetail(client, clock.GetUtcNow()));
    }

    public async Task<bool> DeleteAsync(string clientId, CancellationToken ct = default)
    {
        var client = await db.Clients.FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        if (client is null) return false;
        db.Clients.Remove(client); // secrets cascade
        await db.SaveChangesAsync(ct);
        return true;
    }

    public async Task<AdminResult<AddSecretResponse>> AddSecretAsync(
        string clientId, AddSecretRequest req, CancellationToken ct = default)
    {
        var client = await db.Clients.FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        if (client is null)
            return AdminResult<AddSecretResponse>.NotFound($"Client '{clientId}' not found.");

        if (req.ExpiresAt is { } exp && exp <= clock.GetUtcNow())
            return AdminResult<AddSecretResponse>.Invalid("ExpiresAt must be in the future.");

        var plaintext = string.IsNullOrEmpty(req.Secret) ? GenerateSecret() : req.Secret;
        var secret = new ClientSecret
        {
            ClientId = clientId,
            Hash = SecretHasher.Hash(plaintext),
            Description = req.Description,
            CreatedAt = clock.GetUtcNow(),
            ExpiresAt = req.ExpiresAt,
        };
        db.ClientSecrets.Add(secret);
        await db.SaveChangesAsync(ct);
        return AdminResult<AddSecretResponse>.Ok(
            new AddSecretResponse(secret.Id, plaintext, secret.ExpiresAt));
    }

    public async Task<AdminResult<bool>> RevokeSecretAsync(
        string clientId, int secretId, CancellationToken ct = default)
    {
        var secret = await db.ClientSecrets
            .FirstOrDefaultAsync(s => s.Id == secretId && s.ClientId == clientId, ct);
        if (secret is null)
            return AdminResult<bool>.NotFound("Secret not found for this client.");
        db.ClientSecrets.Remove(secret);
        await db.SaveChangesAsync(ct);
        return AdminResult<bool>.Ok(true);
    }

    // ---- helpers -----------------------------------------------------------------------

    private static bool Validate(
        string clientId, string? displayName, List<string> grants,
        List<string> scopes, List<string> audiences, out string? error)
    {
        if (string.IsNullOrWhiteSpace(clientId) || clientId.Length > 200)
            return Fail("ClientId is required and must be at most 200 characters.", out error);
        if (string.IsNullOrWhiteSpace(displayName))
            return Fail("DisplayName is required.", out error);
        if (grants.Count == 0)
            return Fail("At least one grant type is required.", out error);

        var invalid = grants.Where(g => !GrantTypes.Supported.Contains(g)).ToArray();
        if (invalid.Length > 0)
            return Fail($"Unsupported grant type(s): {string.Join(", ", invalid)}.", out error);
        if (scopes.Any(string.IsNullOrWhiteSpace) || audiences.Any(string.IsNullOrWhiteSpace))
            return Fail("Scopes and audiences must not contain blank entries.", out error);

        error = null;
        return true;
    }

    private static bool Fail(string message, out string? error)
    {
        error = message;
        return false;
    }

    private static List<string> Clean(List<string> values) =>
        values.Select(v => v.Trim()).Where(v => v.Length > 0).Distinct().ToList();

    private static string GenerateSecret() =>
        Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    private static ClientDetail ToDetail(Client c, DateTimeOffset now) => new(
        c.ClientId, c.DisplayName, c.Enabled,
        c.AllowedGrantTypes.ToList(), c.AllowedScopes.ToList(),
        c.AllowedAudiences.ToList(), c.RedirectUris.ToList(),
        c.RequireClientSecret, c.RequirePkce,
        c.AccessTokenLifetimeSeconds,
        c.Secrets.Select(s => new SecretInfo(
                s.Id, s.Description, s.CreatedAt, s.ExpiresAt, s.IsActive(now)))
            .ToList());
}
