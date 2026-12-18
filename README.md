# redis-oauth

Secure token-based authentication for [redis-py](https://github.com/redis/redis-py)
using any OAuth 2.0 authorization server.

## Features

- Token-based authentication using the OAuth 2.0 Client Credentials flow (client
  ID and client secret)
- Not tied to a single identity provider: works with any authorization server
  that publishes OpenID Connect discovery metadata
- Automatic token refresh before expiration
- Automatic re-authentication of all connections after a token refresh
- Retries for transient failures
- Works with both the sync and the asyncio client

## Requirements

- Python `>= 3.11`
- redis-py `>= 8.3.0b1`
- A Redis server configured to accept access tokens from your authorization
  server
- A client (application) registered with the authorization server that is
  allowed to use the Client Credentials flow and has a client secret

`redis-oauth` is built on [Authlib](https://github.com/authlib/authlib) and
uses [requests](https://github.com/psf/requests) for HTTP.

## Installation

```bash
pip install redis-oauth
```

## Getting started

`create_from_client_credentials()` creates a credential provider for
service-to-service authentication: the application authenticates as itself with
a client secret, and no user is involved.

It takes the issuer URL of your authorization server (for example
`https://idp.example.com/realms/my-realm`), which is used to discover the
server's token endpoint, and your application's client ID and client secret. It
returns an `OAuthCredentialsProvider`, which you pass to the client as
`credential_provider`.

### Supported OAuth 2.0 flows

| | OAuth 2.0 flow | Grant type | Who authenticates |
| --- | --- | --- | --- |
| `create_from_client_credentials()` | Client Credentials | `client_credentials` | The application, with its client secret |

For Okta and Microsoft Entra ID, including flows where a user signs in, see
[`redis-okta`](https://github.com/redis/redis-py-okta) and
[`redis-entraid`](https://github.com/redis/redis-py-entraid).

## Usage

### Client Credentials flow with a client secret

A runnable example is available in
[examples/client_credentials.py](./examples/client_credentials.py).

```python
from redis import Redis
from redis_oauth import create_from_client_credentials

credential_provider = create_from_client_credentials(
    issuer="https://idp.example.com/realms/my-realm",
    client_id="your-client-id",
    client_secret="your-client-secret",
)

client = Redis(host="your-host", ssl=True, credential_provider=credential_provider)
client.ping()
```

This flow has no refresh token. The first access token and every renewal are
requested with the client ID and the client secret, so the client secret must
remain available to the application.

### Options

```python
from redis_oauth import CLIENT_SECRET_BASIC, create_from_client_credentials

credential_provider = create_from_client_credentials(
    issuer="https://idp.example.com/realms/my-realm",
    client_id="your-client-id",
    client_secret="your-client-secret",
    # Scopes to request. If omitted, the server issues its default scopes for
    # the client.
    scopes=["redis"],
    # Additional parameters for the token request, for servers that require them.
    token_parameters={"audience": "https://redis.example.com"},
    # How the client secret is sent: in the request body (the default) or in the
    # Authorization header.
    client_authentication=CLIENT_SECRET_BASIC,
    # Timeout in seconds for each HTTPS request to the server.
    http_timeout=5,
)
```

| Option | Default | When to use it |
| --- | --- | --- |
| `scopes` | none | The server issues a suitable access token only when specific scopes are requested |
| `token_parameters` | none | The server requires an additional parameter, such as `audience` or `resource` |
| `client_authentication` | `client_secret_post` | The server accepts the client secret only in the `Authorization` header |
| `http_timeout` | 10 | The server needs longer to respond, or you want requests to fail sooner |

With `client_secret_basic`, the client ID and the client secret are sent as they
are, without URL-encoding. If your server expects them to be URL-encoded and
they contain characters such as `%`, `+` or `:`, use the default instead.

### Issuer

The issuer must be an `https` URL. The provider discovers the token endpoint
from `<issuer>/.well-known/openid-configuration` once, on the first token
request. It verifies that the document belongs to this issuer and that the token
endpoint is also an `https` URL. `http` is accepted only for `localhost` and
loopback addresses, unless the `AUTHLIB_INSECURE_TRANSPORT` environment variable
is set, which disables the check.

If the authorization server's certificate is signed by a private certificate
authority, set the
[`REQUESTS_CA_BUNDLE`](https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification)
environment variable to the path of that authority's certificate. Note that this
replaces the default certificate authorities for every use of `requests` in the
process.

### asyncio

The same provider works with `redis.asyncio.Redis`:

```python
from redis.asyncio import Redis

client = Redis(host="your-host", ssl=True, credential_provider=credential_provider)
await client.ping()
```

See [Limitations](#limitations) for how token requests affect the event loop.

### Stopping the provider

The provider renews the token in the background until it is stopped. Call
`credential_provider.stop()` when you close the client.

## Username

By default, the provider authenticates with the access token's `sub` claim as
the username and the access token as the password. With the Client Credentials
flow, `sub` identifies the application, not a user. This requires the access
token to be a JWT.

Pass a `credentials_mapper` if your Redis server expects something else:

```python
credential_provider = create_from_client_credentials(
    # ... other arguments ...
    credentials_mapper=lambda token: ("default", token.get_value()),
)
```

The mapper receives a `redis.auth.token.TokenInterface` and returns
`(password,)` or `(username, password)`. Use `token.try_get(name)` to read a
claim from the access token. An access token that is not a JWT has no claims,
but `token.get_value()` still returns it.

## Token renewal and retries

`token_manager_config` controls when the token is renewed and how failed
requests are retried. By default, the token is renewed after 70% of its lifetime
and a failed request is retried up to 3 times, one second apart:

```python
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

credential_provider = create_from_client_credentials(
    # ... other arguments ...
    token_manager_config=TokenManagerConfig(
        expiration_refresh_ratio=0.8,
        lower_refresh_bound_millis=0,
        # Required by redis-py, but not used
        token_request_execution_timeout_in_ms=100,
        retry_policy=RetryPolicy(max_attempts=5, delay_in_ms=500),
    ),
)
```

A token's lifetime is taken from `expires_in` in the server's response. A
response without `expires_in` is rejected, because renewal could not be
scheduled.

## Timeouts

`http_timeout` is the timeout in seconds for each HTTPS request to the
authorization server. The default is 10, and `None` disables it.

A token request is one HTTPS request. The first one is preceded by a request
for the discovery document, so the first attempt can take up to twice
`http_timeout`. When the server is unavailable, the attempt is repeated
according to the retry policy, so with the defaults a token request can take up
to four attempts, plus one second between them.

## Error handling

A token request can fail in one of two ways:

- **Retryable**: the request could not be sent, timed out, or the server
  responded with HTTP 429 (rate limited) or 5xx. The identity provider raises
  `redis.auth.err.RequestTokenErr`, and the token manager retries the request
  according to the retry policy.
- **Final**: the server rejected the request and would reject it again. The
  request is not retried.

The final errors are:

| Error | When it is raised |
| --- | --- |
| `authlib.integrations.requests_client.OAuthError` | The server responded with an OAuth error. `error` is the OAuth error code, for example `invalid_client`, and `description` is the server's explanation. |
| `requests.HTTPError` | The server responded with another HTTP error, for example 404 for an issuer it does not know. |
| `ValueError` | The response cannot be used: the discovery document names a different issuer or has no `https` token endpoint, or the token response has no `access_token` or `expires_in`. |

```python
from authlib.integrations.requests_client import OAuthError

try:
    client.ping()
except OAuthError as e:
    print(e.error, e.description)
```

If the first token request fails, the error is raised by the command that opens
the connection.

If a renewal fails, redis-py logs a warning and tries again: first after about
one second, then after longer waits of up to 30 seconds, until a renewal
succeeds. This applies to final errors too. Existing connections keep their
current token in the meantime.

Each failed renewal is also passed to the callback registered on the credential
provider:

```python
credential_provider.on_error(lambda error: print("Token renewal failed:", error))
```

With the asyncio client, the callback must be a coroutine function.

## Limitations

### Token requests are blocking

redis-py calls identity providers synchronously, and the caller waits for the
authorization server to respond:

- With the sync client, the thread that opens the first connection waits.
  Renewals run in the token manager's background thread.
- With the asyncio client, **the event loop is blocked** for the duration of
  each token request, as it is with redis-py's other credential providers.

A token request is a single HTTPS request. The first one is preceded by a
request for the discovery document.

### RESP2 Pub/Sub

With RESP2, a connection in Pub/Sub mode cannot be re-authenticated, so the
server closes it when its token expires. Use RESP3 (`protocol=3`), where Pub/Sub
connections are re-authenticated like any other connection.

### Unsupported features

- Other client authentication methods, such as a signed JWT (`private_key_jwt`)
  or a client certificate.
- Flows where a user signs in.
- Authorization servers that do not publish OpenID Connect discovery metadata:
  the token endpoint cannot be configured directly.

## Running the tests

```bash
pip install -r dev_requirements.txt
pip install -e .
pytest
```

The unit tests run Authlib and `requests` against a stand-in for an
authorization server and need no network access. The tests in
`tests/test_integration.py` require a real authorization server and a Redis
database that accepts its tokens. They are skipped unless the environment
variables described in that file are set.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) for how to
set up a development environment, run the tests and submit a pull request. To
report a security vulnerability, follow the [security policy](./SECURITY.md).

## License

redis-oauth is released under the [MIT license](./LICENSE).
