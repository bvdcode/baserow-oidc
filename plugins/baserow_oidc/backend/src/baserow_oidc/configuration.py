from dataclasses import dataclass, field
from os import environ
from urllib.parse import urlsplit

from django.core.exceptions import ImproperlyConfigured


def validate_url(url: str, *, issuer: bool = False) -> None:
    """Accept TLS endpoints and loopback HTTP for local development."""
    parsed = urlsplit(url)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        not parsed.hostname
        or parsed.username is not None
        or "#" in url
        or parsed.port == 0
        or "\\" in url
        or any(c.isspace() for c in url)
        or (issuer and "?" in url)
        or not (parsed.scheme == "https" or (local and parsed.scheme == "http"))
    ):
        raise ValueError("Invalid OIDC endpoint")


@dataclass(frozen=True)
class Configuration:
    """A single confidential client configured by the instance operator."""

    issuer: str
    client_id: str
    secret: str = field(repr=False)
    name: str = "OpenID Connect"
    use_userinfo: bool = False

    @classmethod
    def load(cls, backend: str, frontend: str) -> Configuration | None:
        """Validate deployment settings before serving login requests."""
        issuer = environ.get("BASEROW_OIDC_ISSUER", "").strip()
        client = environ.get("BASEROW_OIDC_CLIENT_ID", "").strip()
        secret = environ.get("BASEROW_OIDC_CLIENT_SECRET", "")
        if not (issuer or client or secret):
            return None
        if not (issuer and client and secret):
            raise ImproperlyConfigured("OIDC requires issuer, client ID and secret.")
        try:
            validate_url(issuer, issuer=True)
            for origin in (backend, frontend):
                validate_url(origin)
                if urlsplit(origin).path not in {"", "/"} or "?" in origin:
                    raise ValueError("A public origin must omit paths and queries")
        except ValueError as exc:
            raise ImproperlyConfigured(
                "Check the issuer and public Baserow URLs."
            ) from exc
        api, web = urlsplit(backend), urlsplit(frontend)
        if api.hostname != web.hostname or api.scheme != web.scheme:
            raise ImproperlyConfigured("OIDC requires a shared public host and scheme.")
        mode = environ.get("BASEROW_OIDC_USE_USERINFO", "false").strip().lower()
        if mode not in {"true", "false"}:
            raise ImproperlyConfigured(
                "BASEROW_OIDC_USE_USERINFO must be true or false."
            )
        name = environ.get("BASEROW_OIDC_NAME", cls.name).strip()
        if not name or len(issuer) > 512:
            raise ImproperlyConfigured("Check the provider name and issuer length.")
        return cls(issuer, client, secret, name, mode == "true")
