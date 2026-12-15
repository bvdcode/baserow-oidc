from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from django.http import HttpRequest

from .client import Authorization, LoginRejected
from .configuration import Configuration

LANDING_PAGE = "/all-workspaces"


def return_path(original: str) -> str:
    """Allow local destinations without accepting session data from the caller."""
    if (
        not original.startswith("/")
        or original.startswith("//")
        or "\\" in original
        or any(ord(char) < 32 for char in original)
    ):
        return LANDING_PAGE
    params = parse_qsl(urlsplit(original).query, keep_blank_values=True)
    if any(key in {"token", "user_session"} for key, _ in params):
        return LANDING_PAGE
    return original


@dataclass(frozen=True)
class LoginContext:
    """The destination and invitation that may survive a cancelled login."""

    issuer: str
    client_id: str
    original: str
    invitation: str | None
    invitation_link: str | None

    @classmethod
    def start(cls, request: HttpRequest, config: Configuration) -> LoginContext:
        """Capture the local destination and invitation before leaving Baserow."""
        return cls(
            issuer=config.issuer,
            client_id=config.client_id,
            original=return_path(request.GET.get("original", "")),
            invitation=request.GET.get("workspace_invitation_token"),
            invitation_link=request.GET.get("workspace_invitation_link_slug"),
        )

    def validate(self, request: HttpRequest, config: Configuration) -> None:
        """Reject callbacks for an unexpected provider or changed client."""
        if (
            self.issuer != config.issuer
            or self.client_id != config.client_id
            or request.GET.getlist("iss") not in ([], [config.issuer])
        ):
            raise LoginRejected("Client or issuer changed during login")

    def needs_retry(self) -> bool:
        return bool(
            self.invitation or self.invitation_link or self.original != LANDING_PAGE
        )


@dataclass(frozen=True)
class LoginFlow:
    """A single authorization request with fresh proof keys."""

    context: LoginContext
    auth: Authorization = field(default_factory=Authorization.create)
