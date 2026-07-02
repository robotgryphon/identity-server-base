namespace IdentityServer.Admin;

public static class ClientAdminEndpoints
{
    public static void MapClientAdminEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/admin/clients")
            .RequireAuthorization(AdminApi.Policy)
            .WithTags("Client administration");

        group.MapGet("/", async (ClientAdminService svc, CancellationToken ct) =>
            Results.Ok(await svc.ListAsync(ct)));

        group.MapGet("/{clientId}", async (string clientId, ClientAdminService svc, CancellationToken ct) =>
            await svc.GetAsync(clientId, ct) is { } client
                ? Results.Ok(client)
                : NotFound($"Client '{clientId}' not found."));

        group.MapPost("/", async (CreateClientRequest req, ClientAdminService svc, CancellationToken ct) =>
            Map(await svc.CreateAsync(req, ct),
                resp => Results.Created($"/admin/clients/{resp.Client.ClientId}", resp)));

        group.MapMethods("/{clientId}", ["PATCH"],
            async (string clientId, UpdateClientRequest req, ClientAdminService svc, CancellationToken ct) =>
                Map(await svc.UpdateAsync(clientId, req, ct), Results.Ok));

        group.MapDelete("/{clientId}", async (string clientId, ClientAdminService svc, CancellationToken ct) =>
            await svc.DeleteAsync(clientId, ct)
                ? Results.NoContent()
                : NotFound($"Client '{clientId}' not found."));

        // Secret lifecycle
        group.MapPost("/{clientId}/secrets",
            async (string clientId, AddSecretRequest req, ClientAdminService svc, CancellationToken ct) =>
                Map(await svc.AddSecretAsync(clientId, req, ct),
                    resp => Results.Created($"/admin/clients/{clientId}/secrets/{resp.Id}", resp)));

        group.MapDelete("/{clientId}/secrets/{secretId:int}",
            async (string clientId, int secretId, ClientAdminService svc, CancellationToken ct) =>
                Map(await svc.RevokeSecretAsync(clientId, secretId, ct), _ => Results.NoContent()));
    }

    private static IResult Map<T>(AdminResult<T> result, Func<T, IResult> onOk) => result.Status switch
    {
        AdminStatus.Ok => onOk(result.Value!),
        AdminStatus.NotFound => NotFound(result.Error),
        AdminStatus.Invalid => Results.Problem(result.Error, statusCode: StatusCodes.Status400BadRequest),
        AdminStatus.Conflict => Results.Problem(result.Error, statusCode: StatusCodes.Status409Conflict),
        _ => Results.Problem("Unexpected error.", statusCode: StatusCodes.Status500InternalServerError),
    };

    private static IResult NotFound(string? detail) =>
        Results.Problem(detail ?? "Not found.", statusCode: StatusCodes.Status404NotFound);
}
