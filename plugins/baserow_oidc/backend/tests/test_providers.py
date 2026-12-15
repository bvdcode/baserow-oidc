from dataclasses import replace
from unittest.mock import patch

import pytest
from baserow.api.auth_provider.serializers import AuthProviderSerializer
from baserow.api.utils import validate_data
from baserow.core.auth_provider.exceptions import (
    AuthProviderDisabled,
    CannotDisableLastAuthProvider,
)
from baserow.core.auth_provider.handler import (
    AuthProviderHandler,
    PasswordProviderHandler,
)
from baserow.core.auth_provider.models import PasswordAuthProviderModel
from django.contrib.auth.models import User
from django.core.signals import request_started
from django.test import Client
from django.urls import reverse

from baserow_oidc.client import Endpoints
from baserow_oidc.configuration import Configuration
from baserow_oidc.models import OidcIdentity, OidcProvider
from baserow_oidc.provider import OidcProviderType, OidcUserInfo

pytestmark = pytest.mark.django_db


def test_retiring_issuer_protects_last_login_and_keeps_bindings(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
    client: Client,
) -> None:
    user = provider.sign_in(config, profile)
    password = PasswordProviderHandler.get()
    provider.config = None
    request_started.connect(provider.synchronize_configuration)
    assert set(client.get(reverse("api:auth_provider:login_options")).json()) == {
        "password"
    }
    assert not OidcProvider.objects.get().enabled
    with pytest.raises(CannotDisableLastAuthProvider):
        password.get_type().before_update(admin, password, enabled=False)

    provider.config = config
    provider.synchronize_configuration()
    assert provider.sign_in(config, profile).pk == user.pk
    assert OidcIdentity.objects.count() == 1


def test_issuer_switch_keeps_manual_disablement(config: Configuration) -> None:
    retired = OidcProvider.objects.create(issuer=config.issuer)
    disabled = OidcProvider.objects.create(
        issuer="https://new.example.org", enabled=False
    )
    OidcProvider.synchronize(disabled.issuer)
    OidcProvider.synchronize(disabled.issuer)
    assert not OidcProvider.objects.filter(enabled=True).exists()
    OidcProvider.synchronize(config.issuer)
    retired.refresh_from_db()
    disabled.refresh_from_db()
    assert retired.enabled
    assert not disabled.enabled
    assert not disabled.disabled_by_configuration


def test_login_options_do_not_create_password_provider(
    provider: OidcProviderType, admin: User
) -> None:
    assert not PasswordAuthProviderModel.objects.exists()
    options = provider.get_login_options()
    assert options and options["use_login_action"] is False
    assert not PasswordAuthProviderModel.objects.exists()


def test_login_options_are_public_but_do_not_include_secrets(
    client: Client, provider: OidcProviderType, admin: User
) -> None:
    url = reverse("api:auth_provider:login_options")
    options = client.get(url).json()
    assert "password" in options
    assert options[provider.type]["use_login_action"] is False
    item = options[provider.type]["items"][0]
    assert set(item) == {"name", "type", "redirect_url"}
    assert item["redirect_url"].endswith("/api/oidc/login/")
    password = PasswordProviderHandler.get()
    password.enabled = False
    password.save(update_fields=["enabled"])
    options = client.get(url).json()
    assert "password" not in options
    assert options[provider.type]["use_login_action"] is True
    provider.config = None
    assert provider.type not in client.get(url).json()
    assert client.get(reverse("api:oidc_login")).status_code == 404


def test_empty_instance_offers_only_password_signup(
    client: Client, provider: OidcProviderType
) -> None:
    assert not User.objects.exists()
    assert set(client.get(reverse("api:auth_provider:login_options")).json()) == {
        "password"
    }
    with patch.object(Endpoints, "discover") as discover:
        result = client.get(reverse("api:oidc_login"))
        assert "oidc_error" in result["Location"]
        discover.assert_not_called()


def set_enabled(admin: User, provider_id: int, enabled: bool) -> None:
    stored = AuthProviderHandler.get_auth_provider_by_id(provider_id)
    data = validate_data(
        AuthProviderSerializer,
        {"enabled": enabled},
        partial=True,
        return_validated=True,
    )
    AuthProviderHandler.update_auth_provider(admin, stored, **data)


@pytest.mark.parametrize("other_issuer", [False, True])
def test_admin_cannot_enable_a_retired_provider(
    provider: OidcProviderType, config: Configuration, admin: User, other_issuer: bool
) -> None:
    password = PasswordProviderHandler.get()
    stored = OidcProvider.objects.create(issuer=config.issuer)
    provider.config = (
        replace(config, issuer="https://else.example.org") if other_issuer else None
    )
    provider.synchronize_configuration()
    with pytest.raises(AuthProviderDisabled):
        set_enabled(admin, stored.pk, enabled=True)
    stored.refresh_from_db()
    assert not stored.enabled and stored.disabled_by_configuration
    with pytest.raises(CannotDisableLastAuthProvider):
        set_enabled(admin, password.pk, enabled=False)


def test_explicit_disablement_while_retired_survives_restore(
    provider: OidcProviderType, config: Configuration, admin: User
) -> None:
    PasswordProviderHandler.get()
    stored = OidcProvider.objects.create(issuer=config.issuer)
    provider.config = None
    provider.synchronize_configuration()
    set_enabled(admin, stored.pk, enabled=False)
    provider.config = config
    provider.synchronize_configuration()
    stored.refresh_from_db()
    assert not stored.enabled and not stored.disabled_by_configuration
    assert provider.get_login_options() is None
    set_enabled(admin, stored.pk, enabled=True)
    assert provider.get_login_options() is not None
