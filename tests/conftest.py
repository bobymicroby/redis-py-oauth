import base64
import json
import time
import uuid
from urllib.parse import parse_qsl, urlsplit

import pytest
import requests
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

ISSUER = "https://idp.test/realms/redis"
TOKEN_ENDPOINT = f"{ISSUER}/protocol/openid-connect/token"
CLIENT_ID = "service-client"
CLIENT_SECRET = "service-client-secret"
# The `sub` claim of the client's tokens: the ID of its service account
SUB = "8f14e45f-ceea-467f-a9d1-0c1b2d3e4f50"

# Two retries, 10 ms apart
TOKEN_MANAGER_CONFIG = TokenManagerConfig(0.7, 0, 100, RetryPolicy(2, 10))

INVALID_CLIENT = "Invalid client or Invalid client credentials"


class FakeAuthorizationServer:
    """
    Stands in for an OAuth 2.0 authorization server that supports the Client
    Credentials flow with a client secret. It replaces the network layer of
    `requests`, so `authlib` and `requests` themselves run in the tests.

    Its responses are modelled on Keycloak's: the same fields, status codes, errors
    and error descriptions, and access tokens with the claims of a service account.
    """

    def __init__(self):
        # The URLs of the requests, in the order they arrived
        self.urls: list[str] = []
        self.discovery_requests = 0
        # The forms of the token requests, in the order they arrived, with how the
        # client authenticated: "body", "header" or "none"
        self.token_requests: list[dict[str, str]] = []
        # The `timeout` every request was sent with
        self.timeouts: list[float | None] = []
        # The access tokens that were issued, in the order they were issued
        self.access_tokens: list[str] = []
        # Answers to the next requests, before the server answers itself: a
        # (status, body) pair, a (status, body, headers) triple, or an exception that
        # the network raises
        self.discovery_failures: list[tuple | Exception] = []
        self.token_failures: list[tuple | Exception] = []
        # Fields that replace the ones of the discovery document and the token reply.
        # A field that is set to None is left out.
        self.metadata: dict = {}
        self.token_reply: dict = {}
        self.expires_in: float = 300
        self.default_scopes = ["profile", "email"]
        # Other scopes the client may request, issued in addition to the default ones
        self.optional_scopes = ["redis"]

    def send(self, request: requests.PreparedRequest, **kwargs) -> requests.Response:
        self.urls.append(request.url)
        self.timeouts.append(kwargs.get("timeout"))
        path = urlsplit(request.url).path
        if path.endswith("/.well-known/openid-configuration"):
            self.discovery_requests += 1
            return _reply(request, *self._discovery())
        if request.url == TOKEN_ENDPOINT and request.method == "POST":
            body = request.body or ""
            if isinstance(body, bytes):
                body = body.decode()
            return _reply(request, *self._token(request, dict(parse_qsl(body))))
        return _reply(request, 404, {"error": "not_found"})

    def _discovery(self) -> tuple:
        if self.discovery_failures:
            return _fail(self.discovery_failures.pop(0))
        return 200, _without_none(
            {
                "issuer": ISSUER,
                "token_endpoint": TOKEN_ENDPOINT,
                "jwks_uri": f"{ISSUER}/protocol/openid-connect/certs",
                "grant_types_supported": ["client_credentials"],
                "token_endpoint_auth_methods_supported": [
                    "client_secret_basic",
                    "client_secret_post",
                ],
                **self.metadata,
            }
        )

    def _token(self, request: requests.PreparedRequest, form: dict) -> tuple:
        client_id, client_secret, authentication = _client_of(request, form)
        self.token_requests.append({**form, "authentication": authentication})
        if self.token_failures:
            return _fail(self.token_failures.pop(0))

        if client_id != CLIENT_ID:
            return _oauth_error(401, "invalid_client", INVALID_CLIENT)
        if client_secret != CLIENT_SECRET:
            return _oauth_error(401, "unauthorized_client", INVALID_CLIENT)
        if form.get("grant_type") != "client_credentials":
            return _oauth_error(400, "unsupported_grant_type", "Unsupported grant_type")
        requested = form.get("scope", "").split()
        unknown = [
            scope
            for scope in requested
            if scope not in self.default_scopes + self.optional_scopes
        ]
        if unknown:
            return _oauth_error(
                400, "invalid_scope", f"Invalid scopes: {' '.join(unknown)}"
            )
        scope = " ".join(dict.fromkeys([*requested, *self.default_scopes]))

        now = int(time.time())
        self.access_tokens.append(
            _jwt(
                {
                    "exp": now + 3600,
                    "iat": now,
                    "jti": str(uuid.uuid4()),
                    "iss": ISSUER,
                    "aud": form.get("audience", "https://redis.example.com"),
                    "sub": SUB,
                    "typ": "Bearer",
                    "azp": CLIENT_ID,
                    "scope": scope,
                    "preferred_username": f"service-account-{CLIENT_ID}",
                }
            )
        )
        return 200, _without_none(
            {
                "access_token": self.access_tokens[-1],
                "expires_in": self.expires_in,
                "refresh_expires_in": 0,
                "token_type": "Bearer",
                "not-before-policy": 0,
                "scope": scope,
                **self.token_reply,
            }
        )


def _client_of(request: requests.PreparedRequest, form: dict) -> tuple:
    """The client's credentials, from the `Authorization` header or from the body."""
    authorization = request.headers.get("Authorization", "")
    if authorization.startswith("Basic "):
        client_id, _, client_secret = (
            base64.b64decode(authorization[6:]).decode().partition(":")
        )
        return client_id, client_secret, "header"
    if "client_id" in form:
        return form["client_id"], form.get("client_secret"), "body"
    return None, None, "none"


def _fail(failure: tuple | Exception) -> tuple:
    if isinstance(failure, Exception):
        raise failure
    return failure


def _oauth_error(status: int, error: str, description: str) -> tuple:
    return status, {"error": error, "error_description": description}


def _without_none(fields: dict) -> dict:
    return {name: value for name, value in fields.items() if value is not None}


def _jwt(claims: dict) -> str:
    """A JWT-shaped token with the given claims. Nothing here verifies a signature."""

    def part(value: dict) -> str:
        return (
            base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()
        )

    return f"{part({'alg': 'RS256', 'typ': 'JWT'})}.{part(claims)}.signature"


def _reply(
    request: requests.PreparedRequest,
    status: int,
    body: dict | str,
    headers: dict | None = None,
) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.url = request.url
    response.request = request
    if isinstance(body, str):
        # What a proxy in front of the server answers when the server is down
        response.headers["Content-Type"] = "text/html"
        response._content = body.encode()
    else:
        response.headers["Content-Type"] = "application/json"
        response._content = json.dumps(body).encode()
    response.headers.update(headers or {})
    return response


@pytest.fixture
def server(monkeypatch):
    server = FakeAuthorizationServer()
    monkeypatch.setattr(
        requests.adapters.HTTPAdapter,
        "send",
        lambda adapter, request, **kwargs: server.send(request, **kwargs),
    )
    return server


@pytest.fixture
def managed():
    """Returns the credential provider it is given, and stops it after the test."""
    providers = []

    def manage(provider):
        providers.append(provider)
        return provider

    yield manage
    for provider in providers:
        provider.stop()
