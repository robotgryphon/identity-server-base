using System.Security.Claims;
using System.Text.Encodings.Web;
using IdentityServer.Services;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;

namespace IdentityServer.Endpoints;

using IdentityServer;

/// <summary>
/// Minimal interactive login backing the authorization code flow. Renders a bare HTML form and
/// issues a session cookie on success. The form is CSRF-protected with an antiforgery token.
/// This is intentionally plain — swap in your own UI/branding and add MFA for production
/// (see SecurityNotes.md).
/// </summary>
public static class AccountEndpoints
{
    public static void MapAccountEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/account/login", (HttpContext ctx, IAntiforgery antiforgery, string? returnUrl) =>
            RenderLogin(ctx, antiforgery, returnUrl, error: null));

        app.MapPost("/account/login",
            async (HttpContext ctx, IAntiforgery antiforgery, UserStore users, CancellationToken ct) =>
            {
                try
                {
                    await antiforgery.ValidateRequestAsync(ctx);
                }
                catch (AntiforgeryValidationException)
                {
                    return RenderLogin(ctx, antiforgery, returnUrl: null,
                        "Your session expired. Please try again.", StatusCodes.Status400BadRequest);
                }

                var form = await ctx.Request.ReadFormAsync(ct);
                var returnUrl = form["returnUrl"].ToString();

                var user = await users.ValidateCredentialsAsync(
                    form["username"].ToString(), form["password"].ToString(), ct);
                if (user is null)
                    return RenderLogin(ctx, antiforgery, returnUrl, "Invalid username or password.");

                var identity = new ClaimsIdentity(
                    [new Claim(JwtClaims.Subject, user.Id), new Claim("name", user.DisplayName)],
                    AuthSchemes.InteractiveCookie);
                await ctx.SignInAsync(AuthSchemes.InteractiveCookie, new ClaimsPrincipal(identity));

                return Results.Redirect(SafeReturnUrl(returnUrl));
            });

        // Logout only clears the caller's own session cookie; antiforgery is not required.
        app.MapPost("/account/logout", async (HttpContext ctx) =>
        {
            await ctx.SignOutAsync(AuthSchemes.InteractiveCookie);
            return Results.Redirect("/account/login");
        }).DisableAntiforgery();
    }

    /// <summary>Only permit local redirect targets — blocks open-redirect via returnUrl.</summary>
    internal static string SafeReturnUrl(string? returnUrl) =>
        !string.IsNullOrEmpty(returnUrl)
        && returnUrl.StartsWith('/')
        && !returnUrl.StartsWith("//")
        && !returnUrl.StartsWith("/\\")
            ? returnUrl
            : "/";

    private static IResult RenderLogin(
        HttpContext ctx, IAntiforgery antiforgery, string? returnUrl, string? error,
        int statusCode = StatusCodes.Status200OK)
    {
        var tokens = antiforgery.GetAndStoreTokens(ctx);
        var html = LoginPage(returnUrl, error, tokens.FormFieldName!, tokens.RequestToken!);
        return Results.Content(html, "text/html", statusCode: statusCode);
    }

    private static string LoginPage(string? returnUrl, string? error, string antiforgeryField, string antiforgeryToken)
    {
        var enc = HtmlEncoder.Default;
        var errorHtml = error is null ? "" : $"<p style=\"color:#b00\">{enc.Encode(error)}</p>";
        return $$"""
            <!doctype html><html><head><meta charset="utf-8"><title>Sign in</title></head>
            <body style="font-family:sans-serif;max-width:20rem;margin:4rem auto">
              <h1>Sign in</h1>
              {{errorHtml}}
              <form method="post" action="/account/login">
                <input type="hidden" name="{{enc.Encode(antiforgeryField)}}" value="{{enc.Encode(antiforgeryToken)}}">
                <input type="hidden" name="returnUrl" value="{{enc.Encode(returnUrl ?? "")}}">
                <p><label>Username<br><input name="username" autofocus></label></p>
                <p><label>Password<br><input name="password" type="password"></label></p>
                <button type="submit">Sign in</button>
              </form>
            </body></html>
            """;
    }
}
