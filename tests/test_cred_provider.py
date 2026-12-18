import asyncio
import time

import pytest
import requests
from authlib.integrations.requests_client import OAuthError
from redis.auth.err import InvalidTokenSchemaErr, RequestTokenErr

from redis_oauth import (
    CLIENT_SECRET_BASIC,
    DEFAULT_MAX_ATTEMPTS,
    OAuthIdentityProvider,
    create_from_client_credentials,
)
from tests.conftest import (
    CLIENT_ID,
    CLIENT_SECRET,
    ISSUER,
    SUB,
    TOKEN_MANAGER_CONFIG,
)

# Replies and network errors that say "try again later"
UNAVAILABLE = [
    pytest.param((429, {"error": "too_many_requests"}), id="429 with an OAuth error"),
    pytest.param((429, {"message": "Too Many Requests"}), id="429 with other JSON"),
    pytest.param((503, {"error": "temporarily_unavailable"}), id="503"),
    pytest.param((502, "<html>Bad Gateway</html>"), id="502 that is not JSON"),
    pytest.param(requests.ConnectionError("connection reset"), id="connection error"),
    pytest.param(requests.ReadTimeout("timed out"), id="timeout"),
]


def from_client_credentials(**kwargs):
    kwargs.setdefault("token_manager_config", TOKEN_MANAGER_CONFIG)
    kwargs.setdefault("client_secret", CLIENT_SECRET)
    return create_from_client_credentials(ISSUER, CLIENT_ID, **kwargs)


def wait_for(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


class TestClientCredentials:
    def test_first_token_is_requested_with_the_client_secret(self, server, managed):
        provider = managed(from_client_credentials())

        assert provider.get_credentials() == (SUB, server.access_tokens[0])
        # The secret is in the body, and no scope is requested, so that the server
        # issues its default scopes
        assert server.token_requests[0] == {
            "grant_type": "client_credentials",
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
            "authentication": "body",
        }

    async def test_first_token_is_requested_from_a_running_event_loop(
        self, server, managed
    ):
        provider = managed(from_client_credentials())

        assert await provider.get_credentials_async() == (SUB, server.access_tokens[0])

    def test_identity_provider_works_on_its_own(self, server):
        identity_provider = OAuthIdentityProvider(ISSUER, CLIENT_ID, CLIENT_SECRET)

        token = identity_provider.request_token()

        assert token.get_value() == server.access_tokens[0]
        assert token.try_get("sub") == SUB
        assert server.token_requests[0]["authentication"] == "body"

    def test_client_secret_is_sent_in_the_authorization_header(self, server, managed):
        provider = managed(
            from_client_credentials(client_authentication=CLIENT_SECRET_BASIC)
        )

        assert provider.get_credentials() == (SUB, server.access_tokens[0])
        assert server.token_requests[0] == {
            "grant_type": "client_credentials",
            "authentication": "header",
        }

    def test_scopes_are_requested(self, server, managed):
        provider = managed(from_client_credentials(scopes=["redis", "profile"]))

        provider.get_credentials()

        assert server.token_requests[0]["scope"] == "redis profile"

    def test_token_parameters_are_sent(self, server, managed):
        provider = managed(
            from_client_credentials(
                token_parameters={"audience": "https://redis.example.com/db"}
            )
        )

        provider.get_credentials()

        assert server.token_requests[0]["audience"] == "https://redis.example.com/db"

    def test_credentials_mapper_decides_the_credentials(self, server, managed):
        provider = managed(
            from_client_credentials(
                credentials_mapper=lambda token: ("default", token.get_value())
            )
        )

        assert provider.get_credentials() == ("default", server.access_tokens[0])

    def test_access_token_that_is_not_a_jwt_is_passed_to_the_mapper(
        self, server, managed
    ):
        server.token_reply = {"access_token": "opaque-token"}
        provider = managed(
            from_client_credentials(
                credentials_mapper=lambda token: (token.get_value(),)
            )
        )

        assert provider.get_credentials() == ("opaque-token",)

    def test_access_token_that_is_not_a_jwt_has_no_sub_claim(self, server, managed):
        server.token_reply = {"access_token": "opaque-token"}
        provider = managed(from_client_credentials())

        with pytest.raises(InvalidTokenSchemaErr):
            provider.get_credentials()

    def test_token_lives_as_long_as_the_server_answered(self, server, managed):
        # The `exp` claim of the access token is an hour away
        server.expires_in = 120
        tokens = []
        provider = managed(
            from_client_credentials(
                credentials_mapper=lambda token: tokens.append(token) or ("token",)
            )
        )

        provider.get_credentials()

        lifetime_ms = tokens[0].get_expires_at_ms() - tokens[0].get_received_at_ms()
        assert lifetime_ms == 120_000

    def test_renewed_credentials_are_passed_to_the_callback(self, server, managed):
        server.expires_in = 0.2
        renewed = []
        provider = managed(from_client_credentials())
        provider.on_next(renewed.append)

        username, password = provider.get_credentials()
        wait_for(lambda: renewed)

        assert renewed[0][0] == SUB
        assert renewed[0][1] in server.access_tokens
        assert renewed[0][1] != password
        # Every token is requested with the client secret, and the server is
        # discovered once
        assert {request["grant_type"] for request in server.token_requests} == {
            "client_credentials"
        }
        assert server.discovery_requests == 1

    async def test_renewed_credentials_are_passed_to_the_async_callback(
        self, server, managed
    ):
        server.expires_in = 0.2
        renewed = asyncio.Event()
        credentials = []

        async def on_next(renewed_credentials):
            credentials.append(renewed_credentials)
            renewed.set()

        provider = managed(from_client_credentials())
        provider.on_next(on_next)

        username, password = await provider.get_credentials_async()
        await asyncio.wait_for(renewed.wait(), 5)

        assert credentials[0][0] == SUB
        assert credentials[0][1] in server.access_tokens
        assert credentials[0][1] != password

    def test_requests_wait_for_ten_seconds_by_default(self, server, managed):
        provider = managed(from_client_credentials())

        provider.get_credentials()

        assert set(server.timeouts) == {10}

    def test_requests_wait_for_the_given_time(self, server, managed):
        provider = managed(from_client_credentials(http_timeout=3))

        provider.get_credentials()

        assert set(server.timeouts) == {3}


class TestDefaultTokenManagerConfig:
    def test_every_provider_has_its_own_config(self, managed):
        first = managed(create_from_client_credentials(ISSUER, CLIENT_ID, "secret"))
        second = managed(create_from_client_credentials(ISSUER, CLIENT_ID, "secret"))

        first._token_mgr._config.get_retry_policy().max_attempts = 7

        retry_policy = second._token_mgr._config.get_retry_policy()
        assert retry_policy.get_max_attempts() == DEFAULT_MAX_ATTEMPTS


class TestRefusedRequests:
    def test_refused_client_secret_is_not_sent_again(self, server, managed):
        provider = managed(from_client_credentials(client_secret="not-the-secret"))

        with pytest.raises(OAuthError, match="Invalid client credentials") as raised:
            provider.get_credentials()

        assert raised.value.error == "unauthorized_client"
        assert len(server.token_requests) == 1

    def test_refused_scope_is_not_requested_again(self, server, managed):
        provider = managed(from_client_credentials(scopes=["nope"]))

        with pytest.raises(OAuthError, match="Invalid scopes: nope") as raised:
            provider.get_credentials()

        assert raised.value.error == "invalid_scope"
        assert len(server.token_requests) == 1

    @pytest.mark.parametrize("field", ["access_token", "expires_in"])
    def test_token_reply_without_a_token_or_a_lifetime_is_refused(
        self, server, managed, field
    ):
        server.token_reply = {field: None}
        provider = managed(from_client_credentials())

        with pytest.raises(ValueError, match=field):
            provider.get_credentials()

        assert len(server.token_requests) == 1

    def test_redirect_of_the_token_request_is_not_followed(self, server, managed):
        elsewhere = "https://elsewhere.test/token"
        server.token_failures = [(307, "", {"Location": elsewhere})]
        provider = managed(from_client_credentials())

        with pytest.raises(ValueError, match="HTTP 307"):
            provider.get_credentials()

        assert elsewhere not in server.urls

    def test_issuer_without_https_is_refused(self):
        with pytest.raises(ValueError, match="https"):
            from_client_credentials_of("http://idp.test/realms/redis")

    def test_unknown_client_authentication_is_refused(self):
        with pytest.raises(ValueError, match="client_authentication"):
            from_client_credentials(client_authentication="private_key_jwt")


class TestDiscovery:
    def test_discovery_document_of_another_issuer_is_refused(self, server, managed):
        server.metadata = {"issuer": "https://other.test/realms/redis"}
        provider = managed(from_client_credentials())

        with pytest.raises(ValueError, match="other.test"):
            provider.get_credentials()

        assert server.token_requests == []

    def test_issuer_with_a_slash_at_the_end_is_the_same_issuer(self, server, managed):
        provider = managed(from_client_credentials_of(f"{ISSUER}/"))

        assert provider.get_credentials() == (SUB, server.access_tokens[0])

    def test_token_endpoint_without_https_is_refused(self, server, managed):
        server.metadata = {"token_endpoint": "http://idp.test/token"}
        provider = managed(from_client_credentials())

        with pytest.raises(ValueError, match="token_endpoint"):
            provider.get_credentials()

        # The client secret was never sent
        assert server.urls == [f"{ISSUER}/.well-known/openid-configuration"]

    def test_discovery_document_that_is_not_json_is_refused(self, server, managed):
        server.discovery_failures = [(200, "<html>Welcome</html>")]
        provider = managed(from_client_credentials())

        with pytest.raises(ValueError, match="not a JSON object"):
            provider.get_credentials()

    def test_issuer_is_discovered_again_after_a_failed_discovery(self, server, managed):
        server.discovery_failures = [(404, {"error": "not_found"})]
        provider = managed(from_client_credentials())

        with pytest.raises(requests.HTTPError, match="404"):
            provider.get_credentials()

        assert provider.get_credentials() == (SUB, server.access_tokens[0])
        assert server.discovery_requests == 2


class TestUnavailableServer:
    @pytest.mark.parametrize("failure", UNAVAILABLE)
    def test_token_request_is_repeated(self, server, managed, failure):
        server.token_failures = [failure, failure]
        provider = managed(from_client_credentials())

        assert provider.get_credentials() == (SUB, server.access_tokens[0])
        # Two failed requests, the one for the credentials, and one when the token
        # manager starts
        assert len(server.token_requests) == 4

    @pytest.mark.parametrize("failure", UNAVAILABLE)
    def test_token_request_fails_when_the_server_stays_unavailable(
        self, server, managed, failure
    ):
        server.token_failures = [failure, failure, failure]
        provider = managed(from_client_credentials())

        with pytest.raises(RequestTokenErr):
            provider.get_credentials()

        assert len(server.token_requests) == 3

    @pytest.mark.parametrize("failure", UNAVAILABLE)
    def test_discovery_is_repeated(self, server, managed, failure):
        server.discovery_failures = [failure, failure]
        provider = managed(from_client_credentials())

        assert provider.get_credentials() == (SUB, server.access_tokens[0])
        assert server.discovery_requests == 3


def from_client_credentials_of(issuer):
    return create_from_client_credentials(
        issuer, CLIENT_ID, CLIENT_SECRET, token_manager_config=TOKEN_MANAGER_CONFIG
    )
