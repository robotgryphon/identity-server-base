using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using IdentityServer.Data;

namespace IdentityServer.IntegrationTests;

[Collection("identity")]
public class DiscoveryTests(IdentityAppFactory factory)
{
    [Fact]
    public async Task Discovery_advertises_the_supported_grants()
    {
        var client = factory.CreateClient();

        var doc = await client.GetFromJsonElementAsync("/.well-known/openid-configuration");

        Assert.False(string.IsNullOrEmpty(doc.GetProperty("issuer").GetString()));
        Assert.EndsWith("/connect/token", doc.GetProperty("token_endpoint").GetString());
        var grants = doc.GetProperty("grant_types_supported").EnumerateArray().Select(g => g.GetString()).ToList();
        Assert.Contains("client_credentials", grants);
        Assert.Contains("urn:ietf:params:oauth:grant-type:token-exchange", grants);
        // No interactive user flows on a service-to-service token service.
        Assert.DoesNotContain("authorization_code", grants);
        Assert.DoesNotContain("refresh_token", grants);
    }

    [Fact]
    public async Task Jwks_publishes_an_EC_signing_key()
    {
        var client = factory.CreateClient();

        var jwks = await client.GetFromJsonElementAsync("/.well-known/jwks.json");
        var key = jwks.GetProperty("keys")[0];

        Assert.Equal("EC", key.GetProperty("kty").GetString());
        Assert.Equal("ES256", key.GetProperty("alg").GetString());
    }
}

[Collection("identity")]
public class ClientCredentialsTests(IdentityAppFactory factory)
{
    [Fact]
    public async Task Valid_client_gets_a_scoped_token_for_its_audience()
    {
        var client = factory.CreateClient();

        var response = await Flows.ClientCredentialsAsync(
            client, DbSeeder.DemoClientId, DbSeeder.DemoClientSecret, "orders.read", DbSeeder.DemoAudience);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());
        var token = body.GetProperty("access_token").GetString()!;
        Assert.Equal(DbSeeder.DemoClientId, Jwt.Claim(token, "sub"));
        Assert.Contains(DbSeeder.DemoAudience, Jwt.Audiences(token));
        Assert.Equal("orders.read", Jwt.Claim(token, "scope"));
    }

    [Fact]
    public async Task Wrong_secret_is_rejected_401()
    {
        var client = factory.CreateClient();

        var response = await Flows.ClientCredentialsAsync(
            client, DbSeeder.DemoClientId, "wrong-secret", "orders.read", DbSeeder.DemoAudience);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Disallowed_scope_is_rejected_invalid_scope()
    {
        var client = factory.CreateClient();

        var response = await Flows.ClientCredentialsAsync(
            client, DbSeeder.DemoClientId, DbSeeder.DemoClientSecret, "admin.super", DbSeeder.DemoAudience);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());
        Assert.Equal("invalid_scope", body.GetProperty("error").GetString());
    }
}

[Collection("identity")]
public class ResourceServerTests(IdentityAppFactory factory)
{
    [Fact]
    public async Task Protected_resource_rejects_calls_without_a_token()
    {
        var client = factory.CreateClient();
        var response = await client.GetAsync("/api/whoami");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Protected_resource_accepts_a_valid_audience_token()
    {
        var client = factory.CreateClient();
        var tokenResponse = await Flows.ClientCredentialsAsync(
            client, DbSeeder.DemoClientId, DbSeeder.DemoClientSecret, "orders.read", DbSeeder.DemoAudience);
        var token = JsonSerializer.Deserialize<JsonElement>(await tokenResponse.Content.ReadAsStringAsync())
            .GetProperty("access_token").GetString();

        var request = new HttpRequestMessage(HttpMethod.Get, "/api/whoami");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());
        Assert.Equal(DbSeeder.DemoClientId, body.GetProperty("subject").GetString());
    }
}
