import hashlib
import re
import secrets
import time
from dataclasses import dataclass, field

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse

from .client import LoginRejected

LOGIN_TTL = 600
MAX_PENDING_LOGINS = 6
TOKEN_FORMAT = re.compile(r"[A-Za-z0-9_-]{43}")
COOKIE_FORMAT = re.compile(r"[0-9]{20}\.[A-Za-z0-9_-]{43}")


def _token() -> str:
    return secrets.token_urlsafe(32)


def _binding() -> str:
    return f"{time.time_ns():020d}.{_token()}"


def _secure() -> bool:
    return settings.PUBLIC_BACKEND_URL.lower().startswith("https:")


def _prefix() -> str:
    host = "__Host-" if _secure() else ""
    return f"{host}{settings.FRONTEND_COOKIE_PREFIX}oidc_"


@dataclass(frozen=True)
class BrowserTicket:
    """Bind a single cache entry to its own short-lived browser cookie."""

    handle: str = field(default_factory=_token)
    secret: str = field(default_factory=_binding, repr=False)

    @property
    def cache_key(self) -> str:
        digest = hashlib.sha256(f"{self.handle}:{self.secret}".encode()).hexdigest()
        return f"oidc:ticket:{digest}"

    @classmethod
    def read(cls, request: HttpRequest, parameter: str) -> BrowserTicket:
        """Require one handle and a matching browser secret."""
        handles = request.GET.getlist(parameter)
        if len(handles) != 1 or not TOKEN_FORMAT.fullmatch(handles[0]):
            raise LoginRejected("Invalid login handle")
        secret = request.COOKIES.get(_prefix() + handles[0], "")
        if not COOKIE_FORMAT.fullmatch(secret):
            raise LoginRejected("Missing browser binding")
        return cls(handles[0], secret)

    def issue(
        self, request: HttpRequest, response: HttpResponse, payload: object
    ) -> None:
        """Keep independent in-flight requests bounded without shared session writes."""
        prefix = _prefix()
        pending = sorted(
            (value, name)
            for name, value in request.COOKIES.items()
            if name.startswith(prefix)
            and name not in response.cookies
            and TOKEN_FORMAT.fullmatch(name[len(prefix) :])
            and COOKIE_FORMAT.fullmatch(value)
        )
        for value, name in pending[: max(0, len(pending) + 1 - MAX_PENDING_LOGINS)]:
            cache.delete(BrowserTicket(name[len(prefix) :], value).cache_key)
            response.delete_cookie(name)
        cache.set(self.cache_key, payload, timeout=LOGIN_TTL)
        response.set_cookie(
            prefix + self.handle,
            self.secret,
            max_age=LOGIN_TTL,
            secure=_secure(),
            httponly=True,
            samesite="Lax",
        )

    def consume[T](self, expected: type[T]) -> T:
        """Only the worker that deletes the validated entry can use it."""
        payload = cache.get(self.cache_key)
        if not isinstance(payload, expected) or not cache.delete(self.cache_key):
            raise LoginRejected("Expired or invalid login")
        return payload

    def clear(self, response: HttpResponse) -> None:
        response.delete_cookie(_prefix() + self.handle)
