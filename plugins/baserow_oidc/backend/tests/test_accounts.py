from dataclasses import replace
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from baserow.core.auth_provider.exceptions import DifferentAuthProvider
from baserow.core.handler import CoreHandler
from baserow.core.models import WorkspaceInvitation, WorkspaceUser
from baserow.core.user.exceptions import (
    DisabledSignupError,
    UserAlreadyExist,
    UserNotFound,
)
from django.contrib.auth.models import User
from django.test import Client, override_settings
from django.urls import reverse

from baserow_oidc.client import Endpoints, OidcClient
from baserow_oidc.configuration import Configuration
from baserow_oidc.models import OidcIdentity, OidcProvider
from baserow_oidc.provider import OidcProviderType, OidcUserInfo

pytestmark = pytest.mark.django_db


def test_automatic_provisioning_cannot_create_first_admin(
    provider: OidcProviderType, config: Configuration, profile: OidcUserInfo
) -> None:
    with pytest.raises(DifferentAuthProvider):
        provider.sign_in(config, profile)
    assert not User.objects.exists()
    assert not OidcProvider.objects.exists()


def test_repeat_sign_in_uses_existing_identity(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
) -> None:
    user = provider.sign_in(config, profile)
    assert user.profile.email_verified
    assert not user.is_staff
    assert user != admin
    assert provider.sign_in(config, profile).pk == user.pk
    identity = OidcIdentity.objects.get()
    assert identity.user_id == user.pk
    assert identity.provider.issuer == config.issuer
    assert identity.provider.users.filter(pk=user.pk).exists()
    assert User.objects.count() == 2


def test_account_collision_is_not_a_link(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
) -> None:
    with pytest.raises(UserAlreadyExist):
        provider.sign_in(config, replace(profile, email=admin.email))
    assert not OidcIdentity.objects.exists()
    provider.sign_in(config, profile)
    with pytest.raises(UserAlreadyExist):
        provider.sign_in(config, replace(profile, subject="other"))
    with pytest.raises(UserAlreadyExist):
        provider.sign_in(replace(config, issuer="https://else.example.org"), profile)
    with pytest.raises(DifferentAuthProvider):
        provider.sign_in(config, replace(profile, email="changed@example.org"))
    assert OidcIdentity.objects.count() == 1


@pytest.mark.parametrize("conflict_at_save", [False, True])
def test_concurrent_first_login_rechecks_identity(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
    conflict_at_save: bool,
) -> None:
    winner = provider.sign_in(config, profile)
    identity = OidcIdentity.objects.get()
    with patch.object(OidcIdentity.objects, "select_related") as lookup:
        lookup.return_value.filter.return_value.first.side_effect = [None, identity]
        if conflict_at_save:
            with patch.object(
                OidcProviderType,
                "create_user",
                side_effect=lambda *_: User.objects.create(username=winner.username),
            ):
                assert provider.sign_in(config, profile).pk == winner.pk
        else:
            assert provider.sign_in(config, profile).pk == winner.pk
    assert OidcIdentity.objects.count() == 1
    assert User.objects.count() == 2


def test_concurrent_first_login_does_not_link_by_email(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
) -> None:
    winner = provider.sign_in(config, profile)
    with (
        patch.object(
            OidcProviderType,
            "create_user",
            side_effect=lambda *_: User.objects.create(username=winner.username),
        ),
        pytest.raises(UserAlreadyExist),
    ):
        provider.sign_in(config, replace(profile, subject="other"))
    assert OidcIdentity.objects.get().subject == profile.subject
    assert User.objects.count() == 2


def test_disabled_user_and_provider_cannot_sign_in(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
) -> None:
    user = provider.sign_in(config, profile)
    user.is_active = False
    user.save(update_fields=["is_active"])
    with pytest.raises(UserNotFound):
        provider.sign_in(config, profile)
    OidcProvider.objects.update(enabled=False)
    provider.config = config
    assert provider.get_login_options() is None
    with pytest.raises(DifferentAuthProvider):
        provider.sign_in(config, profile)


@override_settings(BASEROW_CACHE_TTL_SECONDS=0)
def test_registration_policy(
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
) -> None:
    existing = replace(profile, subject="existing", email="existing@example.org")
    user = provider.sign_in(config, existing)
    settings = CoreHandler().get_settings()
    settings.allow_new_signups = False
    settings.save(update_fields=["allow_new_signups"])
    assert not CoreHandler().get_settings().allow_new_signups
    with pytest.raises(DisabledSignupError):
        provider.sign_in(config, profile)
    assert provider.sign_in(config, existing).pk == user.pk
    assert OidcIdentity.objects.count() == 1


@override_settings(
    BASEROW_CACHE_TTL_SECONDS=0,
    PUBLIC_WEB_FRONTEND_URL="https://tables.example.org",
    PUBLIC_BACKEND_URL="https://tables.example.org",
    FRONTEND_COOKIE_PREFIX="app_",
)
def test_invitation_callback_and_session(
    client: Client,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
    provider: OidcProviderType,
) -> None:
    handler = CoreHandler()
    settings = handler.get_settings()
    settings.allow_new_signups = False
    settings.allow_signups_via_workspace_invitations = True
    settings.save()
    workspace = handler.create_workspace(admin, "Test").workspace
    invitation = WorkspaceInvitation.objects.create(
        workspace=workspace, email=profile.email, invited_by=admin
    )
    token = handler.get_workspace_invitation_signer().dumps(invitation.pk)
    endpoints = Endpoints(config.issuer + "/authorize", "", "", None)
    original = "/workspace/42?q=1"
    with (
        patch.object(Endpoints, "discover", return_value=endpoints),
        patch.object(OidcClient, "exchange", return_value=profile) as exchange,
    ):
        start = client.get(
            reverse("api:oidc_login"),
            {"original": original, "workspace_invitation_token": token},
        )
        query = parse_qs(urlsplit(start["Location"]).query)
        assert "workspace_invitation_token" not in query
        callback = reverse("api:oidc_callback")
        params = {"code": "example", "state": query["state"][0]}
        success = client.get(callback, params)
        assert success["Location"] == "https://tables.example.org" + original
        assert "no-store" in success["Cache-Control"]
        for name in ("app_jwt_token", "app_user_session"):
            assert success.cookies[name]["secure"]
            assert success.cookies[name]["samesite"] == "Lax"
        assert WorkspaceUser.objects.filter(
            workspace=workspace, user=OidcIdentity.objects.get().user
        ).exists()
        replay = client.get(callback, params)
        assert replay["Location"].endswith("/login?noredirect&oidc_error=1")
        assert "app_jwt_token" not in replay.cookies
        exchange.assert_called_once()
