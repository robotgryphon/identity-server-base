using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityServer.Data;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.IdentityModel.Tokens;

namespace IdentityServer.IntegrationTests;

/// <summary>Helpers that drive the OAuth flows over the test HTTP client.</summary>
internal static class Flows
{
    public static (string verifier, string challenge) Pkce()
    {
        var verifier = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return (verifier, challenge);
    }

    public static HttpClient NoRedirectClient(WebApplicationFactory<Program> factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    public static async Task<(HttpResponseMessage response, JsonElement body)> PostFormAsync(
        HttpClient client, string path, IDictionary<string, string> form)
    {
        var response = await client.PostAsync(path, new FormUrlEncodedContent(form));
        var text = await response.Content.ReadAsStringAsync();
        var body = string.IsNullOrWhiteSpace(text) ? default : JsonSerializer.Deserialize<JsonElement>(text);
        return (response, body);
    }

    /// <summary>POSTs a form to the token endpoint with HTTP Basic client authentication.</summary>
    public static async Task<(HttpResponseMessage response, JsonElement body)> PostFormWithBasicAsync(
        HttpClient client, string clientId, string secret, IDictionary<string, string> form)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));
        var response = await client.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        var body = string.IsNullOrWhiteSpace(text) ? default : JsonSerializer.Deserialize<JsonElement>(text);
        return (response, body);
    }

    public static async Task<HttpResponseMessage> ClientCredentialsAsync(
        HttpClient client, string clientId, string secret, string? scope, string resource)
    {
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["resource"] = resource };
        if (scope is not null) form["scope"] = scope;

        var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new FormUrlEncodedContent(form),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));
        return await client.SendAsync(request);
    }

    /// <summary>Runs the full authorization code + PKCE flow for the seeded demo user and returns
    /// the token response (access_token, refresh_token, ...).</summary>
    public static async Task<JsonElement> AuthorizationCodeAsync(
        WebApplicationFactory<Program> factory, string scope = "orders.read offline_access")
    {
        var client = NoRedirectClient(factory);

        // 1. fetch the login page and its antiforgery token
        var loginHtml = await client.GetStringAsync("/account/login");
        var token = Regex.Match(loginHtml,
            "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"").Groups[1].Value;

        // 2. sign in (session cookie is captured automatically)
        await client.PostAsync("/account/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token,
            ["username"] = DbSeeder.DemoUsername,
            ["password"] = DbSeeder.DemoUserPassword,
            ["returnUrl"] = "/",
        }));

        // 3. authorize -> 302 back to redirect_uri with a code
        var (verifier, challenge) = Pkce();
        var authorizeUrl = "/connect/authorize?response_type=code"
            + $"&client_id={DbSeeder.WebClientId}"
            + $"&redirect_uri={Uri.EscapeDataString(DbSeeder.WebRedirectUri)}"
            + $"&scope={Uri.EscapeDataString(scope)}"
            + $"&resource={Uri.EscapeDataString(DbSeeder.DemoAudience)}"
            + $"&code_challenge={challenge}&code_challenge_method=S256&state=xyz";
        var authorizeResponse = await client.GetAsync(authorizeUrl);
        var location = authorizeResponse.Headers.Location!.ToString();
        var code = Regex.Match(location, "[?&]code=([^&]+)").Groups[1].Value;

        // 4. redeem the code (public client -> PKCE, no secret)
        var (_, body) = await PostFormAsync(client, "/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = DbSeeder.WebRedirectUri,
            ["client_id"] = DbSeeder.WebClientId,
            ["code_verifier"] = verifier,
        });
        return body;
    }
}
