using System.Net;
using IdentityServer.Data;

namespace IdentityServer.IntegrationTests;

[Collection("identity")]
public class TokenExchangeTests(IdentityAppFactory factory)
{
    [Fact]
    public async Task Service_exchanges_a_subject_token_to_act_on_behalf_of_the_caller()
    {
        var client = factory.CreateClient();

        // The subject token stands in for an upstream caller's token (here obtained by another
        // service via client_credentials). svc-orders will act on its behalf.
        var subjectToken = await Flows.GetAccessTokenAsync(
            client, DbSeeder.AdminClientId, DbSeeder.AdminClientSecret, "identity.admin", "identity-admin-api");

        // svc-orders exchanges it for a token targeting the downstream API.
        var (response, body) = await Flows.PostFormWithBasicAsync(client,
            DbSeeder.DemoClientId, DbSeeder.DemoClientSecret, new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
                ["subject_token"] = subjectToken,
                ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
                ["resource"] = DbSeeder.DownstreamAudience,
                ["scope"] = "orders.read",
            });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var exchanged = body.GetProperty("access_token").GetString()!;

        // Subject is preserved (the caller); audience is the downstream; actor names the delegate.
        Assert.Equal(DbSeeder.AdminClientId, Jwt.Claim(exchanged, "sub"));
        Assert.Contains(DbSeeder.DownstreamAudience, Jwt.Audiences(exchanged));
        Assert.Contains(DbSeeder.DemoClientId, Jwt.Claim(exchanged, "act"));
        Assert.Equal("urn:ietf:params:oauth:token-type:access_token",
            body.GetProperty("issued_token_type").GetString());
    }

    [Fact]
    public async Task Exchange_rejects_a_subject_token_this_server_did_not_issue()
    {
        var client = factory.CreateClient();

        var (response, body) = await Flows.PostFormWithBasicAsync(client,
            DbSeeder.DemoClientId, DbSeeder.DemoClientSecret, new Dictionary<string, string>
            {
                ["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange",
                ["subject_token"] = "not.a.valid.token",
                ["subject_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
                ["resource"] = DbSeeder.DownstreamAudience,
            });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }
}
