using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

// =============================================================================================
// On-Behalf-Of sample  (OAuth 2.0 Token Exchange, RFC 8693)
//
// The middle-tier pattern: a service (here "svc-orders") receives an access token from an
// upstream caller, and needs to call a DOWNSTREAM API *as that caller*, not as itself. It
// exchanges the incoming token for a new one whose `sub` is still the caller but which carries
// an `act` (actor) claim naming the delegating service.
//
//   1. discover the token endpoint
//   2. obtain the SUBJECT token (the caller's token)   -- see note below
//   3. exchange it                                       POST /connect/token
//        grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//        subject_token=<caller token>&resource=<downstream API>
//   4. call the protected resource with the exchanged token
//
// NOTE on the subject token: in production it is the end user's access token (from the
// authorization-code flow), forwarded by the caller in the Authorization header. To keep this
// sample non-interactive, we mint a stand-in via client_credentials (as "admin-console",
// standing in for the upstream caller). Set SUBJECT_TOKEN=<jwt> to use a real token instead.
//
// Run the identity server first:  dotnet run --project src/IdentityServer --urls http://localhost:5080
// Then:                           dotnet run --project samples/OnBehalfOfSample
// =============================================================================================

var identityUrl = args.ElementAtOrDefault(0)
    ?? Environment.GetEnvironmentVariable("IDENTITY_URL")
    ?? "http://localhost:5080";

var json = new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
using var http = new HttpClient { BaseAddress = new Uri(identityUrl) };

Console.WriteLine($"Identity API: {identityUrl}\n");

// --- 1. Discovery ---------------------------------------------------------------------------
var discovery = await http.GetFromJsonAsync<Discovery>(".well-known/openid-configuration", json)
    ?? throw new InvalidOperationException("Discovery document was empty.");
var tokenEndpoint = discovery.TokenEndpoint;

// --- 2. Obtain the subject token (the caller's token) ---------------------------------------
var subjectToken = Environment.GetEnvironmentVariable("SUBJECT_TOKEN");
if (string.IsNullOrEmpty(subjectToken))
{
    Console.WriteLine("No SUBJECT_TOKEN provided — minting a stand-in caller token via client_credentials.\n");
    subjectToken = (await GetTokenAsync(http, tokenEndpoint, "admin-console", "admin-secret-change-me",
        new() { ["grant_type"] = "client_credentials", ["scope"] = "identity.admin", ["resource"] = "identity-admin-api" },
        json)).AccessToken;
}
Console.WriteLine("Subject token (the caller) — sub=" + Jwt.Claim(subjectToken, "sub") + "\n");

// --- 3. Exchange it: svc-orders acts on behalf of the caller --------------------------------
// The middle-tier service authenticates with ITS OWN credentials, and presents the caller's
// token as `subject_token`. The result targets the downstream API (`resource`).
Console.WriteLine("Exchanging (svc-orders acting on behalf of the caller) ...");
var exchanged = await GetTokenAsync(http, tokenEndpoint, "svc-orders", "demo-secret-change-me",
    new()
    {
        ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
        ["subject_token"] = subjectToken,
        ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
        ["resource"] = "api://resource",   // the downstream API this delegated token is for
        ["scope"] = "orders.read",
    },
    json);

Console.WriteLine("Exchanged (delegated) token claims:");
foreach (var (name, value) in Jwt.DecodeClaims(exchanged.AccessToken))
    Console.WriteLine($"  {name,-11} {value}");
Console.WriteLine("  (note: `sub` is still the caller, `act` names svc-orders as the delegate)\n");

// --- 4. Call the protected resource with the delegated token --------------------------------
Console.WriteLine("Calling GET /api/whoami with the delegated token ...");
using (var request = new HttpRequestMessage(HttpMethod.Get, "api/whoami"))
{
    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", exchanged.AccessToken);
    using var response = await http.SendAsync(request);
    var body = await response.Content.ReadAsStringAsync();
    Console.WriteLine(response.IsSuccessStatusCode
        ? "  -> " + body
        : $"  -> {(int)response.StatusCode} {response.StatusCode}: {body}");
}

return 0;

// Posts a form to the token endpoint with HTTP Basic client authentication and parses the result.
static async Task<TokenResponse> GetTokenAsync(
    HttpClient http, string tokenEndpoint, string clientId, string clientSecret,
    Dictionary<string, string> form, JsonSerializerOptions json)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint)
    {
        Content = new FormUrlEncodedContent(form),
    };
    request.Headers.Authorization = new AuthenticationHeaderValue(
        "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}")));

    using var response = await http.SendAsync(request);
    var body = await response.Content.ReadAsStringAsync();
    if (!response.IsSuccessStatusCode)
        throw new InvalidOperationException($"Token request failed ({(int)response.StatusCode}): {body}");

    return JsonSerializer.Deserialize<TokenResponse>(body, json)
        ?? throw new InvalidOperationException("Empty token response.");
}

record Discovery(string Issuer, string TokenEndpoint);
record TokenResponse(string AccessToken, string TokenType, int ExpiresIn, string? Scope, string? IssuedTokenType);

/// <summary>Decodes a JWT payload for display. NOT validation — never trust a token you didn't verify.</summary>
static class Jwt
{
    public static string? Claim(string jwt, string name) =>
        DecodeClaims(jwt).Where(c => c.Name == name).Select(c => c.Value).FirstOrDefault();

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
