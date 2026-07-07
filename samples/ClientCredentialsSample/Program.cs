using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

// =============================================================================================
// Client Credentials sample  (OAuth 2.0 RFC 6749 §4.4)
//
// A service authenticating AS ITSELF (no user) to call a protected API — the pattern for
// machine-to-machine calls and background jobs. The whole workflow with a raw HttpClient:
//
//   1. discover the token endpoint     GET  /.well-known/openid-configuration
//   2. get an access token             POST /connect/token   (grant_type=client_credentials)
//   3. call the protected resource     GET  /api/whoami       (Authorization: Bearer <token>)
//
// Run the identity server first (standalone):
//   dotnet run --project src/IdentityServer --urls http://localhost:5080
// Then:
//   dotnet run --project samples/ClientCredentialsSample                          # defaults to :5080
//   dotnet run --project samples/ClientCredentialsSample http://localhost:5197    # or pass a URL
// =============================================================================================

var identityUrl = args.ElementAtOrDefault(0)
    ?? Environment.GetEnvironmentVariable("IDENTITY_URL")
    ?? "http://localhost:5080";

// Seeded demo client (see DbSeeder). In a real service the secret comes from a secret store.
const string clientId = "svc-orders";
const string clientSecret = "demo-secret-change-me";
const string scope = "orders.read";
const string resource = "api://resource"; // the API this token is FOR (RFC 8707)

var json = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
using var http = new HttpClient { BaseAddress = new Uri(identityUrl) };

Console.WriteLine($"Identity API: {identityUrl}\n");

// --- 1. Discovery: never hard-code endpoint paths -------------------------------------------
var discovery = await http.GetFromJsonAsync<Discovery>(".well-known/openid-configuration", json)
    ?? throw new InvalidOperationException("Discovery document was empty.");
Console.WriteLine($"issuer          {discovery.Issuer}");
Console.WriteLine($"token_endpoint  {discovery.TokenEndpoint}\n");

// --- 2. Acquire a token (cached + auto-renewed) ---------------------------------------------
var tokens = new AccessTokenProvider(http, discovery.TokenEndpoint, clientId, clientSecret, scope, resource, json);

var accessToken = await tokens.GetAsync();
Console.WriteLine("Got an access token. Claims:");
foreach (var (name, value) in Jwt.DecodeClaims(accessToken))
    Console.WriteLine($"  {name,-11} {value}");

// --- 3. Call the protected resource ---------------------------------------------------------
Console.WriteLine("\nCalling GET /api/whoami ...");
Console.WriteLine("  -> " + await CallWhoAmIAsync(http, accessToken));

// Second call reuses the cached token (no second round-trip to the token endpoint).
Console.WriteLine("\nCalling it again (token served from cache) ...");
Console.WriteLine("  -> " + await CallWhoAmIAsync(http, await tokens.GetAsync()));

return 0;

static async Task<string> CallWhoAmIAsync(HttpClient http, string accessToken)
{
    using var request = new HttpRequestMessage(HttpMethod.Get, "api/whoami");
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
    using var response = await http.SendAsync(request);
    var body = await response.Content.ReadAsStringAsync();
    return response.IsSuccessStatusCode ? body : $"{(int)response.StatusCode} {response.StatusCode}: {body}";
}

// Records for the JSON we read (snake_case mapped via the serializer options).
record Discovery(string Issuer, string TokenEndpoint);
record TokenResponse(string AccessToken, string TokenType, int ExpiresIn, string? Scope);

/// <summary>
/// Fetches a client-credentials token and caches it until shortly before it expires. Real apps
/// should NOT request a fresh token per call — the token endpoint is comparatively expensive and
/// tokens are reusable until they expire.
/// </summary>
sealed class AccessTokenProvider(
    HttpClient http, string tokenEndpoint,
    string clientId, string clientSecret, string scope, string resource,
    JsonSerializerOptions json)
{
    private string? _token;
    private DateTimeOffset _expiresAt;

    public async Task<string> GetAsync()
    {
        if (_token is not null && DateTimeOffset.UtcNow < _expiresAt - TimeSpan.FromSeconds(60))
            return _token;

        // Credentials go in an HTTP Basic header (client_secret_basic). The alternative is to put
        // client_id/client_secret in the form body (client_secret_post) — this server accepts both.
        using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = scope,
                ["resource"] = resource,
            }),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}")));

        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        if (!response.IsSuccessStatusCode)
            throw new InvalidOperationException($"Token request failed ({(int)response.StatusCode}): {body}");

        var token = JsonSerializer.Deserialize<TokenResponse>(body, json)
            ?? throw new InvalidOperationException("Empty token response.");
        _token = token.AccessToken;
        _expiresAt = DateTimeOffset.UtcNow.AddSeconds(token.ExpiresIn);
        return _token;
    }
}

/// <summary>Decodes a JWT payload for display. NOT validation — never trust a token you didn't verify.</summary>
static class Jwt
{
    public static IEnumerable<(string Name, string Value)> DecodeClaims(string jwt)
    {
        var payload = jwt.Split('.')[1];
        var padded = payload.Replace('-', '+').Replace('_', '/')
            .PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
        using var doc = JsonDocument.Parse(Convert.FromBase64String(padded));
        foreach (var p in doc.RootElement.EnumerateObject())
            yield return (p.Name, p.Value.ToString());
    }
}
