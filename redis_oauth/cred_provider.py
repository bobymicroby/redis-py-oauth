from collections.abc import Mapping, Sequence

from redis.auth.idp import IdentityProviderInterface
from redis.auth.token_credential_provider import (
    CredentialsMapper,
    TokenCredentialProvider,
    claim_credentials_mapper,
)
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

from redis_oauth.identity_provider import CLIENT_SECRET_POST, OAuthIdentityProvider

DEFAULT_EXPIRATION_REFRESH_RATIO = 0.7
DEFAULT_LOWER_REFRESH_BOUND_MILLIS = 0
DEFAULT_TOKEN_REQUEST_EXECUTION_TIMEOUT_IN_MS = 100
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_DELAY_IN_MS = 1000
DEFAULT_REQUEST_TIMEOUT_IN_SEC = 10

DEFAULT_TOKEN_MANAGER_CONFIG = TokenManagerConfig(
    DEFAULT_EXPIRATION_REFRESH_RATIO,
    DEFAULT_LOWER_REFRESH_BOUND_MILLIS,
    DEFAULT_TOKEN_REQUEST_EXECUTION_TIMEOUT_IN_MS,
    RetryPolicy(DEFAULT_MAX_ATTEMPTS, DEFAULT_DELAY_IN_MS),
)

# The username is the access token's `sub` claim and the password is the access
# token. Redis identifies the caller by `sub` unless the server is configured
# otherwise. This requires the access token to be a JWT.
SUB_CREDENTIALS_MAPPER = claim_credentials_mapper("sub")


class OAuthCredentialsProvider(TokenCredentialProvider):
    """
    A streaming credential provider that obtains its tokens from an OAuth 2.0
    authorization server.

    Use ``create_from_client_credentials()`` to create an instance for the Client
    Credentials flow.
    """

    def __init__(
        self,
        identity_provider: IdentityProviderInterface,
        token_manager_config: TokenManagerConfig = DEFAULT_TOKEN_MANAGER_CONFIG,
        credentials_mapper: CredentialsMapper = SUB_CREDENTIALS_MAPPER,
    ):
        """
        Initialize a new OAuthCredentialsProvider.

        Args:
            identity_provider: The identity provider to request tokens from.
            token_manager_config: Controls when tokens are renewed and how failed
                requests are retried.
            credentials_mapper: Maps a token to the credentials used to
                authenticate with Redis. By default, the access token's ``sub``
                claim is the username and the access token is the password.
        """
        super().__init__(identity_provider, token_manager_config, credentials_mapper)


def create_from_client_credentials(
    issuer: str,
    client_id: str,
    client_secret: str,
    scopes: Sequence[str] | None = None,
    token_parameters: Mapping[str, str] | None = None,
    client_authentication: str = CLIENT_SECRET_POST,
    timeout: float | None = DEFAULT_REQUEST_TIMEOUT_IN_SEC,
    token_manager_config: TokenManagerConfig = DEFAULT_TOKEN_MANAGER_CONFIG,
    credentials_mapper: CredentialsMapper = SUB_CREDENTIALS_MAPPER,
) -> OAuthCredentialsProvider:
    """
    Create a credential provider for the OAuth 2.0 Client Credentials flow with a
    client secret: the application authenticates as itself, and no user is
    involved.

    The flow has no refresh token. The first access token and every renewal are
    requested with the client ID and the client secret.

    Args:
        issuer: The issuer URL of the authorization server, for example
            ``https://idp.example.com/realms/my-realm``. The token endpoint is
            discovered from ``<issuer>/.well-known/openid-configuration``.
        client_id: The application's client ID.
        client_secret: The application's client secret.
        scopes: Scopes to request. Defaults to none, in which case the server
            issues its default scopes for the client.
        token_parameters: Additional parameters to send with every token request,
            for servers that require them. For example
            ``{"audience": "https://api.example.com"}``.
        client_authentication: How the client secret is sent to the token endpoint:
            ``client_secret_post`` in the request body, or ``client_secret_basic``
            in the ``Authorization`` header.
        timeout: Timeout in seconds for each request to the server. ``None``
            disables the timeout.
        token_manager_config: Controls when tokens are renewed and how failed
            requests are retried.
        credentials_mapper: Maps a token to the credentials used to authenticate
            with Redis. By default, the ``sub`` claim is the username.

    Returns:
        An ``OAuthCredentialsProvider`` instance.
    """
    idp = OAuthIdentityProvider(
        issuer,
        client_id,
        client_secret,
        scopes=scopes,
        token_parameters=token_parameters,
        client_authentication=client_authentication,
        timeout=timeout,
    )
    return OAuthCredentialsProvider(idp, token_manager_config, credentials_mapper)
