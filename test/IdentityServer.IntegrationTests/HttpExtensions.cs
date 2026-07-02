using System.Text.Json;

namespace IdentityServer.IntegrationTests;

internal static class HttpExtensions
{
    public static async Task<JsonElement> GetFromJsonElementAsync(this HttpClient client, string path)
    {
        var text = await client.GetStringAsync(path);
        return JsonSerializer.Deserialize<JsonElement>(text);
    }
}
