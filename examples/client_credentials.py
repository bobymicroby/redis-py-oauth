"""
A Redis connection that authenticates with an access token from an OAuth 2.0
authorization server. The application obtains the token for itself, using its
client ID and client secret (Client Credentials flow).

Environment:
  OAUTH_ISSUER          issuer of the authorization server,
                        e.g. https://idp.example.com/realms/my-realm
  OAUTH_CLIENT_ID       client ID of the application
  OAUTH_CLIENT_SECRET   its client secret
  REDIS_HOST, REDIS_PORT   the database, default localhost:6379
  REDIS_CA_CERT         optional, path of the CA certificate of the database
  REQUESTS_CA_BUNDLE    optional, path of the CA certificate for the authorization
                        server, if its certificate is signed by a private CA

Run `python examples/client_credentials.py`
"""

import os

import redis

from redis_oauth import create_from_client_credentials

credential_provider = create_from_client_credentials(
    os.environ["OAUTH_ISSUER"],
    os.environ["OAUTH_CLIENT_ID"],
    os.environ["OAUTH_CLIENT_SECRET"],
)

kwargs = {}
if os.environ.get("REDIS_CA_CERT"):
    # A local test cluster's certificate is not issued for "localhost"
    kwargs = dict(ssl_ca_certs=os.environ["REDIS_CA_CERT"], ssl_check_hostname=False)

client = redis.Redis(
    host=os.environ.get("REDIS_HOST", "localhost"),
    port=int(os.environ.get("REDIS_PORT", 6379)),
    ssl=True,
    decode_responses=True,
    credential_provider=credential_provider,
    **kwargs,
)

try:
    print("Connected to Redis as", client.acl_whoami())
    print("PING ->", client.ping())
finally:
    client.close()
    # Stop token renewal
    credential_provider.stop()
