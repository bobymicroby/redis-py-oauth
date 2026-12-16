"""
These tests require a real authorization server and a Redis database that accepts
its tokens. They are skipped unless the following environment variables are set:

  OAUTH_ISSUER          issuer URL, e.g. https://idp.example.com/realms/redis
  OAUTH_CLIENT_ID       client ID of a client that is allowed to use the Client
                        Credentials flow
  OAUTH_CLIENT_SECRET   its client secret
  OAUTH_USERNAME        the `sub` claim of the client's access tokens
  REDIS_HOST            default: localhost
  REDIS_PORT            default: 12000
  REDIS_CA_CERT         path to the database's CA certificate (PEM). If unset, the
                        server certificate is not verified.

If the authorization server's certificate is signed by a private CA, run the tests
with REQUESTS_CA_BUNDLE set to the path of that CA certificate.
"""

import asyncio
import os
import time

import pytest
import redis
import redis.asyncio
from authlib.integrations.requests_client import OAuthError
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

from redis_oauth import (
    CLIENT_SECRET_BASIC,
    OAuthIdentityProvider,
    create_from_client_credentials,
)

ENV = os.environ
pytestmark = pytest.mark.skipif(
    not all(
        ENV.get(name)
        for name in (
            "OAUTH_ISSUER",
            "OAUTH_CLIENT_ID",
            "OAUTH_CLIENT_SECRET",
            "OAUTH_USERNAME",
        )
    ),
    reason="needs an authorization server and a Redis database, see above",
)


@pytest.fixture(scope="module")
def renewing_often():
    """Makes the token manager renew about every two seconds."""
    # Request one token first to learn the lifetime of the server's tokens
    token = OAuthIdentityProvider(
        ENV["OAUTH_ISSUER"], ENV["OAUTH_CLIENT_ID"], ENV["OAUTH_CLIENT_SECRET"]
    ).request_token()
    lifetime_ms = token.get_expires_at_ms() - token.get_received_at_ms()
    return TokenManagerConfig(2000 / lifetime_ms, 0, 100, RetryPolicy(3, 1000))


@pytest.fixture
def create_provider(renewing_often):
    providers = []

    def create(**kwargs):
        kwargs.setdefault("client_secret", ENV["OAUTH_CLIENT_SECRET"])
        provider = create_from_client_credentials(
            ENV["OAUTH_ISSUER"],
            ENV["OAUTH_CLIENT_ID"],
            token_manager_config=renewing_often,
            **kwargs,
        )
        providers.append(provider)
        return provider

    yield create
    for provider in providers:
        provider.stop()


def client_kwargs(provider, protocol=3):
    kwargs = dict(
        host=ENV.get("REDIS_HOST", "localhost"),
        port=int(ENV.get("REDIS_PORT", 12000)),
        protocol=protocol,
        credential_provider=provider,
        decode_responses=True,
        ssl=True,
    )
    if ENV.get("REDIS_CA_CERT"):
        # A local test cluster's certificate is not issued for the host name
        kwargs.update(ssl_ca_certs=ENV["REDIS_CA_CERT"], ssl_check_hostname=False)
    else:
        kwargs.update(ssl_cert_reqs="none", ssl_check_hostname=False)
    return kwargs


@pytest.fixture
def auth_commands(monkeypatch):
    """The arguments of every AUTH command that a connection sends."""
    sent = []
    send = redis.connection.AbstractConnection.send_command
    send_async = redis.asyncio.connection.AbstractConnection.send_command

    def send_command(self, *args, **kwargs):
        if args[0] == "AUTH":
            sent.append(args[1:])
        return send(self, *args, **kwargs)

    async def send_command_async(self, *args, **kwargs):
        if args[0] == "AUTH":
            sent.append(args[1:])
        return await send_async(self, *args, **kwargs)

    monkeypatch.setattr(
        redis.connection.AbstractConnection, "send_command", send_command
    )
    monkeypatch.setattr(
        redis.asyncio.connection.AbstractConnection, "send_command", send_command_async
    )
    return sent


def assert_renewed_tokens_were_sent(auth_commands):
    usernames = {username for username, token in auth_commands}
    tokens = {token for username, token in auth_commands}
    assert usernames == {ENV["OAUTH_USERNAME"]}
    assert len(tokens) == len(auth_commands), "a token was sent twice"


@pytest.mark.parametrize("protocol", [3, 2])
def test_authenticates_and_re_authenticates_on_the_same_connection(
    protocol, create_provider, auth_commands
):
    client = redis.Redis(**client_kwargs(create_provider(), protocol))
    try:
        # The server may append to the username
        assert client.acl_whoami().startswith(ENV["OAUTH_USERNAME"])
        connection_id = client.client_id()
        # What follows the handshake is a re-authentication
        auth_commands.clear()

        deadline = time.monotonic() + 20
        while len(auth_commands) < 2 and time.monotonic() < deadline:
            assert client.ping() is True
            time.sleep(0.1)

        assert len(auth_commands) >= 2
        assert_renewed_tokens_were_sent(auth_commands)
        assert client.client_id() == connection_id, "the connection was replaced"
        assert client.acl_whoami().startswith(ENV["OAUTH_USERNAME"])
    finally:
        client.close()


@pytest.mark.parametrize("protocol", [3, 2])
async def test_async_authenticates_and_re_authenticates_on_the_same_connection(
    protocol, create_provider, auth_commands
):
    client = redis.asyncio.Redis(**client_kwargs(create_provider(), protocol))
    try:
        assert (await client.acl_whoami()).startswith(ENV["OAUTH_USERNAME"])
        connection_id = await client.client_id()
        auth_commands.clear()

        deadline = time.monotonic() + 20
        while len(auth_commands) < 2 and time.monotonic() < deadline:
            assert await client.ping() is True
            await asyncio.sleep(0.1)

        assert len(auth_commands) >= 2
        assert_renewed_tokens_were_sent(auth_commands)
        assert await client.client_id() == connection_id, "the connection was replaced"
        assert (await client.acl_whoami()).startswith(ENV["OAUTH_USERNAME"])
    finally:
        await client.aclose()


def test_uses_the_sub_claim_as_the_username_by_default(create_provider):
    username, password = create_provider().get_credentials()

    assert username == ENV["OAUTH_USERNAME"]


def test_authenticates_with_the_client_secret_in_the_authorization_header(
    create_provider,
):
    provider = create_provider(client_authentication=CLIENT_SECRET_BASIC)
    client = redis.Redis(**client_kwargs(provider))
    try:
        assert client.acl_whoami().startswith(ENV["OAUTH_USERNAME"])
    finally:
        client.close()


def test_authenticates_with_the_token_alone(create_provider):
    provider = create_provider(credentials_mapper=lambda token: (token.get_value(),))
    client = redis.Redis(**client_kwargs(provider))
    try:
        assert client.acl_whoami().startswith(ENV["OAUTH_USERNAME"])
    finally:
        client.close()


def test_authenticates_with_the_username_default(create_provider):
    provider = create_provider(
        credentials_mapper=lambda token: ("default", token.get_value())
    )
    client = redis.Redis(**client_kwargs(provider))
    try:
        assert client.acl_whoami().startswith(ENV["OAUTH_USERNAME"])
    finally:
        client.close()


def test_is_refused_with_a_username_other_than_the_sub_claim(create_provider):
    provider = create_provider(
        credentials_mapper=lambda token: ("someone-else", token.get_value())
    )
    client = redis.Redis(**client_kwargs(provider))
    try:
        with pytest.raises(redis.AuthenticationError):
            client.ping()
    finally:
        client.close()


def test_wrong_client_secret_fails_with_the_error_of_the_server(create_provider):
    provider = create_provider(client_secret="not-the-secret")

    with pytest.raises(OAuthError) as raised:
        provider.get_credentials()

    assert raised.value.error in ("invalid_client", "unauthorized_client")
