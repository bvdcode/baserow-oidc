import hashlib
import secrets
from base64 import urlsafe_b64encode
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import quote_plus, urlencode

import jwt
import requests
from baserow.core.user.utils import normalize_email_address
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.validators import validate_email

from .configuration import Configuration, validate_url
from .provider import OidcUserInfo

HTTP_TIMEOUT = 10
DISCOVERY_LIFETIME = 3600


class LoginRejected(Exception):
    """The provider or browser response cannot authenticate a user."""


class LoginInterrupted(LoginRejected):
    """Authorization was cancelled or the provider is temporarily unavailable."""


def required_text(data: Mapping[str, object], field: str) -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise LoginRejected(f"Missing or invalid {field}")
    return value


def document(response: requests.Response) -> dict[str, object]:
    """Reject redirects and malformed or unsuccessful protocol responses."""
    if response.status_code in (408, 429) or 500 <= response.status_code < 600:
        raise LoginInterrupted("Provider unavailable")
    if response.status_code != 200:
        raise LoginRejected("Unexpected provider response")
    data = response.json()
    if not isinstance(data, dict) or "error" in data:
        raise LoginRejected("Invalid provider response")
    return data


@dataclass(frozen=True)
class Endpoints:
    authorization: str
    token: str
    jwks: str
    userinfo: str | None

    @classmethod
    def discover(cls, config: Configuration) -> Endpoints:
        """Pin discovery to the configured issuer and cache only validated URLs."""
        digest = hashlib.sha256(config.issuer.encode()).hexdigest()
        endpoints = cache.get_or_set(
            f"oidc:discovery:{digest}:{config.use_userinfo}",
            lambda: cls._fetch(config),
            timeout=DISCOVERY_LIFETIME,
        )
        if not isinstance(endpoints, cls):
            raise LoginRejected("Invalid discovery cache entry")
        return endpoints

    @classmethod
    def _fetch(cls, config: Configuration) -> Endpoints:
        url = config.issuer.rstrip("/") + "/.well-known/openid-configuration"
        data = document(requests.get(url, timeout=HTTP_TIMEOUT, allow_redirects=False))
        if data.get("issuer") != config.issuer:
            raise LoginRejected("Unexpected discovery issuer")

        def endpoint(field: str) -> str:
            value = required_text(data, field)
            validate_url(value)
            if config.issuer.lower().startswith(
                "https:"
            ) and not value.lower().startswith("https:"):
                raise LoginRejected("Endpoint requires TLS")
            return value

        return cls(
            authorization=endpoint("authorization_endpoint"),
            token=endpoint("token_endpoint"),
            jwks=endpoint("jwks_uri"),
            userinfo=endpoint("userinfo_endpoint") if config.use_userinfo else None,
        )


@lru_cache(maxsize=4)
def key_client(url: str) -> jwt.PyJWKClient:
    """Reuse PyJWT's expiring key set and key rotation handling."""
    return jwt.PyJWKClient(url, timeout=HTTP_TIMEOUT)


@dataclass(frozen=True)
class Authorization:
    nonce: str
    verifier: str

    @classmethod
    def create(cls) -> Authorization:
        return cls(secrets.token_urlsafe(32), secrets.token_urlsafe(48))

    @property
    def challenge(self) -> str:
        digest = hashlib.sha256(self.verifier.encode("ascii")).digest()
        return urlsafe_b64encode(digest).decode("ascii").rstrip("=")


@dataclass(frozen=True)
class OidcClient:
    config: Configuration
    endpoints: Endpoints
    callback_url: str

    def authorization_url(self, state: str, auth: Authorization) -> str:
        """Start the authorization code flow with S256 and a per-login nonce."""
        params = {
            "client_id": self.config.client_id,
            "redirect_uri": self.callback_url,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": auth.nonce,
            "code_challenge": auth.challenge,
            "code_challenge_method": "S256",
        }
        url = self.endpoints.authorization
        return url + ("&" if "?" in url else "?") + urlencode(params)

    def exchange(self, code: str, auth: Authorization) -> OidcUserInfo:
        """Exchange a code and accept profile data only for the verified subject."""
        tokens = document(
            requests.post(
                self.endpoints.token,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.callback_url,
                    "code_verifier": auth.verifier,
                },
                auth=(
                    quote_plus(self.config.client_id),
                    quote_plus(self.config.secret),
                ),
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
        )
        claims = self.verify(required_text(tokens, "id_token"), auth.nonce)
        subject = required_text(claims, "sub")
        if not subject.isascii() or len(subject) > 255 or "\x00" in subject:
            raise LoginRejected("Invalid subject")
        if self.endpoints.userinfo:
            token = required_text(tokens, "access_token")
            claims = document(
                requests.get(
                    self.endpoints.userinfo,
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            )
            if claims.get("sub") != subject:
                raise LoginRejected("Unexpected UserInfo subject")
        return self.profile(subject, claims)

    def verify(self, token: str, nonce: str) -> dict[str, object]:
        """Verify the signed ID token for this client and browser transaction."""
        try:
            key = key_client(self.endpoints.jwks).get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key=key,
                algorithms=["RS256"],
                issuer=self.config.issuer,
                audience=self.config.client_id,
                options={"require": ["iss", "sub", "aud", "exp", "iat", "nonce"]},
            )
        except (TypeError, OverflowError) as exc:
            raise LoginRejected("Invalid ID token claim type") from exc
        if claims["aud"] not in (self.config.client_id, [self.config.client_id]):
            raise LoginRejected("Untrusted audience")
        if claims.get("azp", self.config.client_id) != self.config.client_id:
            raise LoginRejected("Unexpected authorized party")
        if not secrets.compare_digest(
            required_text(claims, "nonce").encode(), nonce.encode()
        ):
            raise LoginRejected("Invalid nonce")
        return claims

    @staticmethod
    def profile(subject: str, claims: Mapping[str, object]) -> OidcUserInfo:
        """Require an explicitly verified email that fits the Baserow username."""
        if claims.get("email_verified") is not True:
            raise LoginRejected("Verified email required")
        email = normalize_email_address(required_text(claims, "email"))
        validate_email(email)
        max_length = User._meta.get_field("username").max_length
        if max_length is not None and len(email) > max_length:
            raise LoginRejected("Email address too long")
        name = claims.get("name")
        display_name = name.strip() if isinstance(name, str) else ""
        if "\x00" in display_name:
            raise LoginRejected("Invalid display name")
        return OidcUserInfo(
            subject=subject,
            email=email,
            name=(display_name or email)[
                : User._meta.get_field("first_name").max_length
            ],
            email_verified=True,
        )
