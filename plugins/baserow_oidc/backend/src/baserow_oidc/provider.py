from dataclasses import dataclass

from baserow.api.utils import ExceptionMappingType
from baserow.core.auth_provider.auth_provider_types import AuthProviderType
from baserow.core.auth_provider.exceptions import (
    AuthProviderDisabled,
    DifferentAuthProvider,
)
from baserow.core.auth_provider.models import PasswordAuthProviderModel
from baserow.core.auth_provider.types import AuthProviderModelSubClass, UserInfo
from baserow.core.psycopg import is_unique_violation_error
from baserow.core.user.exceptions import UserAlreadyExist
from baserow.core.user.utils import normalize_email_address
from django.conf import settings
from django.contrib.auth.models import AbstractUser, User
from django.core.signals import request_started
from django.db import IntegrityError, transaction
from django.urls import URLPattern, path, reverse

from .configuration import Configuration
from .models import OidcIdentity, OidcProvider


@dataclass(kw_only=True)
class OidcUserInfo(UserInfo):
    """Verified profile and immutable subject returned by the configured issuer."""

    subject: str


def public_url(route: str) -> str:
    """Build the absolute API URL from deployment settings."""
    return settings.PUBLIC_BACKEND_URL.rstrip("/") + reverse("api:" + route)


class OidcProviderType(AuthProviderType):
    """Expose an operator-managed login option in the native provider registry."""

    type = "baserow_oidc"
    model_class = OidcProvider
    api_exceptions_map: ExceptionMappingType = {
        AuthProviderDisabled: "ERROR_OIDC_ISSUER_NOT_CONFIGURED"
    }

    def __init__(self) -> None:
        super().__init__()
        self.config = Configuration.load(
            settings.PUBLIC_BACKEND_URL, settings.PUBLIC_WEB_FRONTEND_URL
        )

    def synchronize_configuration(self, **kwargs: object) -> None:
        """Reconcile providers before the first request in each worker."""
        issuer = self.config.issuer if self.config else None
        OidcProvider.synchronize(issuer)
        request_started.disconnect(self.synchronize_configuration)

    def can_create_new_providers(self, **kwargs: object) -> bool:
        return False

    def can_delete_existing_providers(self) -> bool:
        return False

    def before_update(
        self,
        user: AbstractUser,
        auth_provider: AuthProviderModelSubClass,
        **values: object,
    ) -> None:
        """Keep administrator choices separate from automatic issuer retirement."""
        super().before_update(user, auth_provider, **values)
        if isinstance(auth_provider, OidcProvider) and "enabled" in values:
            if values["enabled"] and (
                self.config is None or auth_provider.issuer != self.config.issuer
            ):
                raise AuthProviderDisabled()
            auth_provider.disabled_by_configuration = False

    def get_api_urls(self) -> list[URLPattern]:
        from .views import callback, login

        return [
            path("oidc/login/", login, name="oidc_login"),
            path("oidc/callback/", callback, name="oidc_callback"),
        ]

    def is_enabled(self, config: Configuration) -> bool:
        """Offer OIDC only after initial account setup and for an active issuer."""
        return (
            User.objects.exists()
            and not OidcProvider.objects.filter(
                issuer=config.issuer, enabled=False
            ).exists()
        )

    def get_login_options(self, **kwargs: object) -> dict[str, object] | None:
        config = self.config
        if not config or not self.is_enabled(config):
            return None
        url = public_url("oidc_login")
        return {
            "type": self.type,
            "use_login_action": PasswordAuthProviderModel.objects.filter(
                enabled=False
            ).exists(),
            "items": [{"type": self.type, "name": config.name, "redirect_url": url}],
            "default_redirect_url": url,
        }

    @transaction.atomic
    def sign_in(self, config: Configuration, profile: OidcUserInfo) -> User:
        """Create an account once, never linking an existing user by email alone."""
        provider, _ = OidcProvider.objects.get_or_create(issuer=config.issuer)
        if not provider.enabled or not profile.email_verified:
            raise DifferentAuthProvider()
        identities = OidcIdentity.objects.select_related("user").filter(
            provider=provider, subject=profile.subject
        )
        identity = identities.first()
        email = normalize_email_address(profile.email)
        if identity is None:
            if not User.objects.exists():
                raise DifferentAuthProvider()
            try:
                with transaction.atomic():
                    user: User = provider.get_type().create_user(provider, profile)
                    OidcIdentity.objects.create(
                        provider=provider, subject=profile.subject, user=user
                    )
                    return user
            except (UserAlreadyExist, IntegrityError) as exc:
                if isinstance(exc, IntegrityError) and not is_unique_violation_error(
                    exc
                ):
                    raise
                identity = identities.first()
                if identity is None:
                    if (
                        isinstance(exc, IntegrityError)
                        and User.objects.filter(username=email).exists()
                    ):
                        raise UserAlreadyExist() from exc
                    raise

        if identity.user.username != email:
            raise DifferentAuthProvider()
        user = provider.get_type().get_user_and_sign_in(provider, profile)
        if user.pk != identity.user_id:
            raise DifferentAuthProvider()
        return user
