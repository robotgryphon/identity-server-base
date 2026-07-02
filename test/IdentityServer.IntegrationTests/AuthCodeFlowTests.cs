using System.Net;
using System.Text.Json;
using IdentityServer.Data;

namespace IdentityServer.IntegrationTests;

[Collection("identity")]
public class AuthCodeFlowTests(IdentityAppFactory factory)
{
    [Fact]
    public async Task Anonymous_authorize_redirects_to_login()
    {
        var client = Flows.NoRedirectClient(factory);
        var (verifier, challenge) = Flows.Pkce();

        var response = await client.GetAsync(
            "/connect/authorize?response_type=code"
            + $"&client_id={DbSeeder.WebClientId}"
            + $"&redirect_uri={Uri.EscapeDataString(DbSeeder.WebRedirectUri)}"
            + $"&scope=orders.read&resource={Uri.EscapeDataString(DbSeeder.DemoAudience)}"
            + $"&code_challenge={challenge}&code_challenge_method=S256");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/account/login", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task Full_flow_issues_a_user_token_and_refresh_token()
    {
        var body = await Flows.AuthorizationCodeAsync(factory);

        var accessToken = body.GetProperty("access_token").GetString()!;
        Assert.Equal(DbSeeder.DemoUserId, Jwt.Claim(accessToken, "sub"));       // the logged-in user
        Assert.Equal(DbSeeder.WebClientId, Jwt.Claim(accessToken, "client_id")); // the public client
        Assert.Contains(DbSeeder.DemoAudience, Jwt.Audiences(accessToken));
        Assert.True(body.TryGetProperty("refresh_token", out _));               // offline_access requested
    }

    [Fact]
    public async Task Refresh_rotates_and_a_reused_token_is_rejected()
    {
        var client = Flows.NoRedirectClient(factory);
        var first = await Flows.AuthorizationCodeAsync(factory);
        var refresh = first.GetProperty("refresh_token").GetString()!;

        // 1st refresh succeeds and returns a rotated token
        var (ok, rotated) = await Flows.PostFormAsync(client, "/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refresh,
            ["client_id"] = DbSeeder.WebClientId,
        });
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.NotEqual(refresh, rotated.GetProperty("refresh_token").GetString());

        // replaying the original (now consumed) token is refused
        var (reuse, body) = await Flows.PostFormAsync(client, "/connect/token", new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refresh,
            ["client_id"] = DbSeeder.WebClientId,
        });
        Assert.Equal(HttpStatusCode.BadRequest, reuse.StatusCode);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task User_token_is_accepted_by_the_resource_server()
    {
        var body = await Flows.AuthorizationCodeAsync(factory, scope: "orders.read");
        var token = body.GetProperty("access_token").GetString();

        var client = factory.CreateClient();
        var request = new HttpRequestMessage(HttpMethod.Get, "/api/whoami");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var who = JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync());
        Assert.Equal(DbSeeder.DemoUserId, who.GetProperty("subject").GetString());
    }
}
