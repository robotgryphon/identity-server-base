namespace IdentityServer.Endpoints;

using IdentityServer;

/// <summary>Builds RFC 6749 §5.2 error responses and resolves the token issuer.</summary>
public static class OAuthHelpers
{
    public static IResult Error(string error, string? description, int status = StatusCodes.Status400BadRequest)
    {
        var body = new Dictionary<string, object?> { ["error"] = error };
        if (description is not null)
            body["error_description"] = description;
        return Results.Json(body, statusCode: status);
    }

    /// <summary>invalid_client is returned as 401 per the spec.</summary>
    public static IResult InvalidClient(string? description) =>
        Error(OAuthErrors.InvalidClient, description, StatusCodes.Status401Unauthorized);

    /// <summary>
    /// The issuer value stamped into tokens and discovery. A fixed configured issuer is
    /// strongly preferred; falling back to the request origin is a dev convenience only.
    /// </summary>
    public static string ResolveIssuer(HttpRequest request, IdentityServerOptions options) =>
        !string.IsNullOrWhiteSpace(options.Issuer)
            ? options.Issuer.TrimEnd('/')
            : $"{request.Scheme}://{request.Host}";

    public static string[] ParseSpaceList(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Target resource/audience for the token, per RFC 8707 (resource) or RFC 8693 (audience).</summary>
    public static string? ResolveRequestedAudience(IFormCollection form)
    {
        var resource = form["resource"].ToString();
        if (!string.IsNullOrWhiteSpace(resource)) return resource;
        var audience = form["audience"].ToString();
        return string.IsNullOrWhiteSpace(audience) ? null : audience;
    }
}
