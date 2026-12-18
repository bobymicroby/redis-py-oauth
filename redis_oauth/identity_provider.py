import base64
import json
import time
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlencode

import requests
from authlib.common.security import is_secure_transport
from authlib.integrations.requests_client import OAuth2Session
from authlib.oauth2.rfc8414 import AuthorizationServerMetadata
from authlib.oidc.discovery import get_well_known_url
from redis.auth.err import RequestTokenErr
from redis.auth.idp import IdentityProviderInterface
from redis.auth.token import SimpleToken, TokenInterface

# How the client secret is sent to the token endpoint: in the request body, or in the
# `Authorization` header.
CLIENT_SECRET_POST = "client_secret_post"
CLIENT_SECRET_BASIC = "client_secret_basic"

# Errors that mean the request could not be sent, timed out, or lost its connection
# before the response was complete.
_NOT_ANSWERED = (
    requests.ConnectionError,
    requests.Timeout,
    requests.exceptions.ChunkedEncodingError,
)


class OAuthIdentityProvider(IdentityProviderInterface):
    """
    Identity provider that obtains access tokens from an OAuth 2.0 authorization
    server using the Client Credentials flow: the application authenticates as
    itself with its client ID and client secret, and no user is involved.

    The flow has no refresh token. Every token is requested with the client ID and
    the client secret.
    """

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        scopes: Sequence[str] | None = None,
        token_parameters: Mapping[str, str] | None = None,
        client_authentication: str = CLIENT_SECRET_POST,
        http_timeout: float | None = None,
    ):
        """
        Initialize a new OAuthIdentityProvider.

        Args:
            issuer: The issuer URL of the authorization server, for example
                ``https://idp.example.com/realms/my-realm``. The token endpoint is
                discovered from ``<issuer>/.well-known/openid-configuration``.
            client_id: The application's client ID.
            client_secret: The application's client secret.
            scopes: Scopes to request. Defaults to none, in which case the server
                issues its default scopes for the client.
            token_parameters: Additional parameters to send with every token
                request, for example ``{"audience": "https://api.example.com"}``.
            client_authentication: ``client_secret_post`` sends the client secret in
                the request body; ``client_secret_basic`` sends it in the
                ``Authorization`` header.
            http_timeout: Timeout in seconds for each HTTPS request to the
                server. ``None`` disables the timeout.
        """
        if not is_secure_transport(issuer):
            raise ValueError(f'The issuer must be an "https" URL, got "{issuer}"')
        if client_authentication not in (CLIENT_SECRET_POST, CLIENT_SECRET_BASIC):
            raise ValueError(
                f'client_authentication must be "{CLIENT_SECRET_POST}" or '
                f'"{CLIENT_SECRET_BASIC}", got "{client_authentication}"'
            )
        self._issuer = issuer
        self._client_id = client_id
        self._client_secret = client_secret
        self._scopes = list(scopes or ())
        self._token_parameters = dict(token_parameters or {})
        self._client_authentication = client_authentication
        self._http_timeout = http_timeout
        # Discovered on the first token request. A failed discovery is not cached, so
        # the next request tries again.
        self._token_endpoint: str | None = None

    def request_token(self, force_refresh=False) -> TokenInterface:
        """
        Request a token from the authorization server.

        Every call requests a new token, so ``force_refresh`` has no effect.

        Raises:
            RequestTokenErr: The request could not be sent, or the server reported
                that it is temporarily unavailable. The request can be retried.
            authlib.integrations.requests_client.OAuthError: The server rejected
                the request.
            requests.HTTPError: The server responded with an HTTP error that is
                not an OAuth error.
            ValueError: The server's response cannot be used.
        """
        try:
            # Use a new session for every request: requests are a renewal interval
            # apart, so there is nothing worth keeping and nothing is left open.
            with self._create_session() as session:
                if self._token_endpoint is None:
                    self._token_endpoint = self._discover_token_endpoint(session)
                reply = session.fetch_token(
                    self._token_endpoint,
                    grant_type="client_credentials",
                    body=urlencode(self._token_parameters),
                    # The request carries the client secret, so it must only ever
                    # be sent to the token endpoint
                    allow_redirects=False,
                )
        except _NOT_ANSWERED as e:
            raise RequestTokenErr(e) from e
        return _to_token(reply)

    def _create_session(self) -> OAuth2Session:
        session = OAuth2Session(
            self._client_id,
            self._client_secret,
            token_endpoint_auth_method=self._client_authentication,
            scope=self._scopes,
            default_timeout=self._http_timeout,
        )
        session.register_compliance_hook(
            "access_token_response", _raise_when_unavailable
        )
        return session

    def _discover_token_endpoint(self, session: OAuth2Session) -> str:
        response = session.get(
            get_well_known_url(self._issuer, external=True), withhold_token=True
        )
        _raise_when_unavailable(response)
        response.raise_for_status()
        try:
            document = response.json()
        except ValueError:
            document = None
        if not isinstance(document, dict):
            raise ValueError(
                f'The discovery document for "{self._issuer}" is not a JSON object'
            )

        metadata = AuthorizationServerMetadata(document)
        metadata.validate_issuer()
        # The document must belong to this issuer, not to another server
        if metadata["issuer"].rstrip("/") != self._issuer.rstrip("/"):
            raise ValueError(
                f'The discovery document for "{self._issuer}" names a different '
                f'issuer: "{metadata["issuer"]}"'
            )
        metadata.validate_token_endpoint()
        return metadata["token_endpoint"]


def _raise_when_unavailable(response: requests.Response) -> requests.Response:
    """
    Raise ``RequestTokenErr`` for a response that is worth retrying: HTTP 429 (rate
    limited) or 5xx (server error).

    Authlib's own errors do not include the HTTP status for every such response. At
    this point the status is always available.
    """
    status = response.status_code
    if status == 429 or status >= 500:
        raise RequestTokenErr(f"The authorization server responded with HTTP {status}")
    return response


def _to_token(reply: Mapping[str, Any]) -> TokenInterface:
    access_token = reply.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise ValueError('The token response has no "access_token"')
    try:
        expires_in = float(reply["expires_in"])
    except (KeyError, TypeError, ValueError):
        # `expires_in` is optional in OAuth 2.0, but renewal cannot be scheduled
        # without it
        raise ValueError('The token response has no "expires_in"') from None

    received_at_ms = time.time() * 1000
    return SimpleToken(
        access_token,
        # Use the lifetime the server returned, counted from now. The `exp` claim is
        # not used because it is based on the server's clock, which may differ from
        # the local clock.
        received_at_ms + expires_in * 1000,
        received_at_ms,
        _claims_of(access_token),
    )


def _claims_of(access_token: str) -> dict:
    """
    Return the claims of a JWT access token.

    The claims are read without verifying the token; Redis verifies it. An access
    token that is not a JWT has no claims.
    """
    parts = access_token.split(".")
    if len(parts) != 3:
        return {}
    payload = parts[1]
    try:
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
    except ValueError:
        return {}
    return claims if isinstance(claims, dict) else {}
