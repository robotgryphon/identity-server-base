# Sample client applications

Two standalone console apps showing how to consume the identity API from a plain `HttpClient`.
They have **no project reference** to the server — they talk pure HTTP + JSON, exactly like a
real external client would. Each one: discovers the token endpoint, authenticates, and calls the
protected `GET /api/whoami` resource.

| Sample | Flow | Demonstrates |
|--------|------|--------------|
| [`ClientCredentialsSample`](ClientCredentialsSample/Program.cs) | Client Credentials (RFC 6749 §4.4) | Service-to-service auth, Basic client auth, token **caching**, calling a protected API |
| [`OnBehalfOfSample`](OnBehalfOfSample/Program.cs) | Token Exchange / OBO (RFC 8693) | Middle-tier **delegation** — exchanging a caller's token to act on their behalf downstream |

## Running

Start the identity server, then run a sample (both take an optional base-URL argument, default
`http://localhost:5080`):

```bash
# terminal 1 — the identity server
dotnet run --project src/IdentityServer --urls http://localhost:5080

# terminal 2
dotnet run --project samples/ClientCredentialsSample
dotnet run --project samples/OnBehalfOfSample
```

Both also accept the URL via the `IDENTITY_URL` environment variable — handy when the server is
running under the Aspire AppHost on a dynamic port (copy its URL from the dashboard).

## What you'll see

**ClientCredentialsSample** acquires a token for `svc-orders`, prints its claims, and calls the
resource twice (the second call reuses the cached token):

```
  -> {"subject":"svc-orders","client_id":"svc-orders","scope":"orders.read","acting_as":null}
```

**OnBehalfOfSample** takes a caller's token and exchanges it as `svc-orders`. The delegated token
keeps `sub` = the caller and gains an `act` claim; the resource sees both:

```
  sub         admin-console          <- still the caller
  act         {"sub":"svc-orders"}   <- the delegating service
  -> {"subject":"admin-console","client_id":"svc-orders","scope":"orders.read","acting_as":"{\"sub\":\"svc-orders\"}"}
```

By default it mints a stand-in caller token via client credentials so it runs non-interactively.
To exchange a **real user token** (e.g. one obtained from the authorization-code flow), pass it in:

```bash
SUBJECT_TOKEN="<a user access token>" dotnet run --project samples/OnBehalfOfSample
```

> The seeded demo credentials these samples use (`svc-orders` / `demo-secret-change-me`, etc.) are
> listed in the root [README](../README.md). Rotate them before any real deployment.
