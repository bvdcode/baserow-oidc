import pytest
from baserow.core.registries import auth_provider_type_registry
from baserow.core.user.handler import UserHandler
from django.contrib.auth.models import User

from baserow_oidc.configuration import Configuration
from baserow_oidc.provider import OidcProviderType, OidcUserInfo


@pytest.fixture
def config() -> Configuration:
    return Configuration("https://login.example.org", "baserow", "test")


@pytest.fixture
def profile() -> OidcUserInfo:
    return OidcUserInfo(
        subject="unique-subject", name="Example", email="user@example.org"
    )


@pytest.fixture
def admin() -> User:
    return UserHandler().force_create_user(
        name="Admin", email="admin@example.org", password=None, is_staff=True
    )


@pytest.fixture
def provider(
    config: Configuration, monkeypatch: pytest.MonkeyPatch
) -> OidcProviderType:
    registered: OidcProviderType = auth_provider_type_registry.get(
        OidcProviderType.type
    )
    monkeypatch.setattr(registered, "config", config)
    return registered
