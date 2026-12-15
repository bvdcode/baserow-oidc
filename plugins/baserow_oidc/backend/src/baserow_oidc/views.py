import logging
from collections.abc import Callable
from functools import wraps

from baserow.core.auth_provider.exceptions import DifferentAuthProvider
from baserow.core.exceptions import (
    WorkspaceInvitationDoesNotExist,
    WorkspaceInvitationEmailMismatch,
    WorkspaceInvitationLinkDoesNotExist,
)
from baserow.core.registries import auth_provider_type_registry
from baserow.core.user.exceptions import (
    DeactivatedUserException,
    DisabledSignupError,
    UserAlreadyExist,
    UserNotFound,
)
from baserow.core.user.utils import generate_session_tokens_for_user
from django.conf import settings
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.http import Http404, HttpRequest, HttpResponseRedirect
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET
from itsdangerous import BadSignature
from jwt import PyJWKClientConnectionError, PyJWTError
from requests import RequestException

from .client import Endpoints, LoginInterrupted, LoginRejected, OidcClient
from .configuration import Configuration
from .flow import LoginContext, LoginFlow
from .provider import OidcProviderType, public_url
from .tickets import BrowserTicket

logger = logging.getLogger(__name__)


LOGIN_ERRORS = (
    BadSignature,
    DeactivatedUserException,
    DifferentAuthProvider,
    DisabledSignupError,
    LoginRejected,
    PyJWTError,
    RequestException,
    UserAlreadyExist,
    UserNotFound,
    ValidationError,
    ValueError,
    WorkspaceInvitationDoesNotExist,
    WorkspaceInvitationEmailMismatch,
    WorkspaceInvitationLinkDoesNotExist,
)


def login_error(
    request: HttpRequest,
    error: Exception,
    context: LoginContext | None = None,
    consumed: BrowserTicket | None = None,
) -> HttpResponseRedirect:
    """Expose only the error flag and an optional browser-bound retry handle."""
    logger.warning("OIDC login failed (%s)", type(error).__name__)
    url = (
        settings.PUBLIC_WEB_FRONTEND_URL.rstrip("/") + "/login?noredirect&oidc_error=1"
    )
    retry = None
    if (
        context
        and context.needs_retry()
        and isinstance(
            error, (LoginInterrupted, RequestException, PyJWKClientConnectionError)
        )
    ):
        retry = BrowserTicket()
        url += "&oidc_retry=" + retry.handle
    response = HttpResponseRedirect(url)
    if consumed:
        consumed.clear(response)
    if retry and context:
        retry.issue(request, response, context)
    return response


def oidc_view(
    view: Callable[
        [HttpRequest, Configuration, OidcProviderType], HttpResponseRedirect
    ],
) -> Callable[[HttpRequest], HttpResponseRedirect]:
    """Handle expected login failures without reflecting IdP responses or secrets."""

    @wraps(view)
    def wrapped(request: HttpRequest) -> HttpResponseRedirect:
        provider = auth_provider_type_registry.get(OidcProviderType.type)
        config = provider.config
        if config is None:
            raise Http404
        try:
            response = view(request, config, provider)
        except LOGIN_ERRORS as exc:
            response = login_error(request, exc)
        response["Referrer-Policy"] = "no-referrer"
        return response

    return wrapped


@never_cache
@require_GET
@oidc_view
def login(
    request: HttpRequest, config: Configuration, provider: OidcProviderType
) -> HttpResponseRedirect:
    """Redirect to the configured OpenID Provider."""
    if not provider.is_enabled(config):
        raise LoginRejected("Provider disabled")
    retry = None
    if "oidc_retry" in request.GET:
        retry = BrowserTicket.read(request, "oidc_retry")
        context = retry.consume(LoginContext)
    else:
        context = LoginContext.start(request, config)
    try:
        context.validate(request, config)
        endpoints = Endpoints.discover(config)
    except LOGIN_ERRORS as exc:
        return login_error(request, exc, context, retry)
    client = OidcClient(config, endpoints, public_url("oidc_callback"))
    flow = LoginFlow(context)
    ticket = BrowserTicket()
    response = HttpResponseRedirect(client.authorization_url(ticket.handle, flow.auth))
    if retry:
        retry.clear(response)
    ticket.issue(request, response, flow)
    return response


@never_cache
@require_GET
@oidc_view
def callback(
    request: HttpRequest, config: Configuration, provider: OidcProviderType
) -> HttpResponseRedirect:
    """Validate the authorization response and issue a native Baserow session."""
    ticket = BrowserTicket.read(request, "state")
    flow = ticket.consume(LoginFlow)
    try:
        flow.context.validate(request, config)
        response = finish_login(request, config, provider, flow)
    except LOGIN_ERRORS as exc:
        return login_error(request, exc, flow.context, ticket)
    ticket.clear(response)
    return response


def finish_login(
    request: HttpRequest,
    config: Configuration,
    provider: OidcProviderType,
    flow: LoginFlow,
) -> HttpResponseRedirect:
    """Exchange the authorization code for a Baserow session."""
    codes = request.GET.getlist("code")
    if request.GET.get("error") in {
        "access_denied",
        "temporarily_unavailable",
        "server_error",
    }:
        raise LoginInterrupted("Authorization interrupted")
    if "error" in request.GET or len(codes) != 1 or not codes[0]:
        raise LoginRejected("Authorization failed")
    client = OidcClient(config, Endpoints.discover(config), public_url("oidc_callback"))
    profile = client.exchange(codes[0], flow.auth)
    profile.workspace_invitation_token = flow.context.invitation
    profile.workspace_invitation_link_slug = flow.context.invitation_link
    user = provider.sign_in(config, profile)
    return session_redirect(user, flow.context.original)


def session_redirect(user: User, original: str) -> HttpResponseRedirect:
    """Set the two Nuxt session cookies directly, keeping JWTs out of URLs."""
    frontend = settings.PUBLIC_WEB_FRONTEND_URL.rstrip("/")
    response = HttpResponseRedirect(frontend + original)
    tokens = generate_session_tokens_for_user(user, include_refresh_token=True)
    for name, value in (
        ("jwt_token", tokens["refresh_token"]),
        ("user_session", tokens["user_session"]),
    ):
        response.set_cookie(
            settings.FRONTEND_COOKIE_PREFIX + name,
            value,
            max_age=int(settings.REFRESH_TOKEN_LIFETIME.total_seconds()),
            secure=frontend.lower().startswith("https:"),
            samesite="Lax",
        )
    return response
