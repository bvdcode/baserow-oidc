import hashlib
import time
from base64 import urlsafe_b64encode
from dataclasses import replace
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
import requests
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.http import HttpResponse
from django.test import RequestFactory, override_settings

from baserow_oidc.client import Authorization, Endpoints, LoginRejected, OidcClient
from baserow_oidc.configuration import Configuration
from baserow_oidc.flow import LANDING_PAGE, LoginContext, LoginFlow, return_path
from baserow_oidc.tickets import BrowserTicket

ISSUER = "https://id.example.org/realm"
CALLBACK = "https://tables.example.org/api/oidc/callback/"


@pytest.fixture
def config() -> Configuration:
    return Configuration(ISSUER, "tables", "test")


@pytest.fixture
def client(config: Configuration) -> OidcClient:
    return OidcClient(
        config,
        Endpoints(ISSUER + "/auth", ISSUER + "/token", ISSUER + "/keys", None),
        CALLBACK,
    )


@pytest.fixture(scope="module")
def key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign(key: rsa.RSAPrivateKey, changes: dict[str, object]) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "opaque-id",
        "aud": "tables",
        "exp": now + 60,
        "iat": now,
        "nonce": "expected",
        "name": "Tester",
        "email": "Test@Example.org",
        "email_verified": True,
        **changes,
    }
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "test"})


def response(**data: object) -> requests.Response:
    result = Mock(spec=requests.Response, status_code=200)
    result.json.return_value = data
    return result


def test_disabled_and_partial_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ISSUER", "CLIENT_ID", "CLIENT_SECRET"):
        monkeypatch.delenv("BASEROW_OIDC_" + name, raising=False)
    assert Configuration.load(CALLBACK, CALLBACK) is None
    monkeypatch.setenv("BASEROW_OIDC_ISSUER", ISSUER)
    with pytest.raises(ImproperlyConfigured):
        Configuration.load(CALLBACK, CALLBACK)


@pytest.mark.parametrize(
    "issuer", ["http://id.example.org", "https://id.example.org?q=x", "file:///local"]
)
def test_issuer_must_be_secure(issuer: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BASEROW_OIDC_ISSUER", issuer)
    monkeypatch.setenv("BASEROW_OIDC_CLIENT_ID", "test")
    monkeypatch.setenv("BASEROW_OIDC_CLIENT_SECRET", "test")
    with pytest.raises(ImproperlyConfigured):
        Configuration.load(CALLBACK, CALLBACK)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
def test_discovery_is_pinned_and_cached(config: Configuration) -> None:
    metadata = dict(
        issuer=ISSUER,
        authorization_endpoint=ISSUER + "/auth",
        token_endpoint=ISSUER + "/token",
        jwks_uri=ISSUER + "/keys",
    )
    with patch("requests.get") as get:
        get.return_value = response(issuer="https://other.example.org")
        with pytest.raises(LoginRejected):
            Endpoints.discover(config)
        get.return_value = response(**metadata)
        assert Endpoints.discover(config).token == ISSUER + "/token"
        assert Endpoints.discover(config).jwks == ISSUER + "/keys"
        assert get.call_count == 2


def test_pkce_and_state(client: OidcClient) -> None:
    auth = Authorization.create()
    query = parse_qs(urlsplit(client.authorization_url("state", auth)).query)
    assert query["redirect_uri"] == [CALLBACK]
    assert query["nonce"] == [auth.nonce]
    assert query["state"] == ["state"]
    assert query["code_challenge_method"] == ["S256"]
    digest = hashlib.sha256(auth.verifier.encode()).digest()
    assert query["code_challenge"] == [urlsafe_b64encode(digest).decode().rstrip("=")]
    assert "code_verifier" not in query
    assert "client_secret" not in query


@pytest.mark.parametrize(
    "change",
    [
        {"iss": "https://other.example.org"},
        {"aud": "other"},
        {"aud": ["tables", "other"]},
        {"azp": "other"},
        {"nonce": "other"},
        {"nonce": None},
        {"sub": None},
        {"exp": 1},
        {"exp": []},
        {"iat": {}},
        {"iat": None},
    ],
)
def test_invalid_id_tokens(
    client: OidcClient, key: rsa.RSAPrivateKey, change: dict[str, object]
) -> None:
    with patch("baserow_oidc.client.key_client") as keys:
        keys.return_value.get_signing_key_from_jwt.return_value = key.public_key()
        with pytest.raises((jwt.PyJWTError, LoginRejected)):
            client.verify(sign(key, change), "expected")


def test_wrong_signing_key(client: OidcClient, key: rsa.RSAPrivateKey) -> None:
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with patch("baserow_oidc.client.key_client") as keys:
        keys.return_value.get_signing_key_from_jwt.return_value = other.public_key()
        with pytest.raises(jwt.InvalidSignatureError):
            client.verify(sign(key, {}), "expected")


@pytest.mark.parametrize("verified", [False, "false", "true", 1, None])
def test_email_requires_boolean_verification(verified: object) -> None:
    with pytest.raises(LoginRejected):
        OidcClient.profile(
            "subject", {"email": "test@example.org", "email_verified": verified}
        )
    with pytest.raises(ValidationError):
        OidcClient.profile("subject", {"email": "invalid", "email_verified": True})


def test_exchange_and_userinfo_subject(
    client: OidcClient, key: rsa.RSAPrivateKey
) -> None:
    auth = Authorization.create()
    token = sign(key, {"nonce": auth.nonce})
    with (
        patch("baserow_oidc.client.key_client") as keys,
        patch(
            "requests.post", return_value=response(id_token=token, access_token="local")
        ) as post,
        patch("requests.get") as get,
    ):
        keys.return_value.get_signing_key_from_jwt.return_value = key.public_key()
        user = client.exchange("code", auth)
        assert user.email == "test@example.org"
        assert user.subject == "opaque-id"
        assert post.call_args.kwargs["data"]["code_verifier"] == auth.verifier
        assert post.call_args.kwargs["allow_redirects"] is False
        get.assert_not_called()
        endpoints = replace(client.endpoints, userinfo=ISSUER + "/profile")
        with_userinfo = replace(client, endpoints=endpoints)
        get.return_value = response(
            sub="someone-else", email="other@example.org", email_verified=True
        )
        with pytest.raises(LoginRejected):
            with_userinfo.exchange("code", auth)
        get.return_value = response(
            sub="opaque-id", email="other@example.org", email_verified=True
        )
        assert with_userinfo.exchange("code", auth).email == "other@example.org"


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    PUBLIC_BACKEND_URL="https://tables.example.org",
)
def test_login_is_browser_bound_and_single_use(config: Configuration) -> None:
    factory = RequestFactory()
    request = factory.get(
        "/", {"original": "/workspace/2", "workspace_invitation_token": "invite"}
    )
    flow = LoginFlow(LoginContext.start(request, config))
    assert flow.context.invitation == "invite"
    assert flow.context.original == "/workspace/2"
    ticket = BrowserTicket()
    response = HttpResponse()
    ticket.issue(request, response, flow)
    name, cookie = next(iter(response.cookies.items()))
    assert name.startswith("__Host-")
    assert cookie["secure"] and cookie["httponly"] and cookie["samesite"] == "Lax"
    callback = factory.get("/", {"state": ticket.handle})
    with pytest.raises(LoginRejected):
        BrowserTicket.read(callback, "state")
    callback.COOKIES[name] = BrowserTicket().secret
    with pytest.raises(LoginRejected):
        BrowserTicket.read(callback, "state").consume(LoginFlow)
    callback.COOKIES[name] = cookie.value
    assert BrowserTicket.read(callback, "state").consume(LoginFlow) == flow
    with pytest.raises(LoginRejected):
        BrowserTicket.read(callback, "state").consume(LoginFlow)


@pytest.mark.parametrize(
    "path",
    [
        "//outside.example.org",
        "https://other.example.org",
        "/\\other.example.org",
        "/\n/foo",
        "/?token=test",
        "/?user_session=x",
        "/?%74oken=bad",
    ],
)
def test_unsafe_return_path(path: str) -> None:
    assert return_path(path) == LANDING_PAGE
    assert return_path("/workspace/42?q=value") == "/workspace/42?q=value"
