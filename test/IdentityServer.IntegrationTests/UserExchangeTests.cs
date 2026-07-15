using System.Net;
using IdentityServer;
using IdentityServer.Data;
using IdentityServer.Infrastructure.Users;

namespace IdentityServer.IntegrationTests;

[Collection("identity")]
public class UserExchangeTests(IdentityAppFactory factory)
{
    private static Dictionary<string, string> UserKeyExchange(string userKey, string scope = "orders.read") => new()
    {
        ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
        ["subject_token"] = userKey,
        ["subject_token_type"] = TokenTypes.UserKey,
        ["resource"] = DbSeeder.DemoAudience,
        ["scope"] = scope,
    };

    [Fact]
    public async Task Trusted_client_mints_a_token_on_behalf_of_a_user_from_a_key()
    {
        var client = factory.CreateClient();

        var (response, body) = await Flows.PostFormWithBasicAsync(client,
            DbSeeder.GatewayClientId, DbSeeder.GatewayClientSecret,
            UserKeyExchange(DemoUserValidator.DemoUserKey));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var token = body.GetProperty("access_token").GetString()!;

        // sub is the resolved user; act names the trusted client that vouched.
        Assert.Equal(DemoUserValidator.DemoSubject, Jwt.Claim(token, "sub"));
        Assert.Contains(DbSeeder.GatewayClientId, Jwt.Claim(token, "act"));
        Assert.Contains(DbSeeder.DemoAudience, Jwt.Audiences(token));
        Assert.Equal("urn:ietf:params:oauth:token-type:access_token",
            body.GetProperty("issued_token_type").GetString());
    }

    [Fact]
    public async Task Client_without_the_capability_is_refused()
    {
        var client = factory.CreateClient();

        // svc-orders can do token-exchange, but is not permitted to impersonate users.
        var (response, body) = await Flows.PostFormWithBasicAsync(client,
            DbSeeder.DemoClientId, DbSeeder.DemoClientSecret,
            UserKeyExchange(DemoUserValidator.DemoUserKey));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("unauthorized_client", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Unknown_user_key_is_rejected()
    {
        var client = factory.CreateClient();

        var (response, body) = await Flows.PostFormWithBasicAsync(client,
            DbSeeder.GatewayClientId, DbSeeder.GatewayClientSecret,
            UserKeyExchange("nobody"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }
}
