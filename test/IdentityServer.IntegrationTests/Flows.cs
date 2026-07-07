using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace IdentityServer.IntegrationTests;

/// <summary>Helpers that drive the service-to-service token flows over the test HTTP client.</summary>
internal static class Flows
{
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

        var (response, _) = await PostFormWithBasicAsync(client, clientId, secret, form);
        return response;
    }

    /// <summary>Obtains an access token via client_credentials and returns just the token string.</summary>
    public static async Task<string> GetAccessTokenAsync(
        HttpClient client, string clientId, string secret, string scope, string resource)
    {
        var (_, body) = await PostFormWithBasicAsync(client, clientId, secret,
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = scope,
                ["resource"] = resource,
            });
        return body.GetProperty("access_token").GetString()!;
    }
}
