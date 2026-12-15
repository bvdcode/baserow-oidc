from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import pytest
from baserow.core.handler import CoreHandler
from baserow.core.models import WorkspaceInvitation, WorkspaceUser
from django.contrib.auth.models import User
from django.test import Client, override_settings
from django.urls import reverse
from requests import Timeout

from baserow_oidc.client import Endpoints, OidcClient
from baserow_oidc.configuration import Configuration
from baserow_oidc.provider import OidcProviderType, OidcUserInfo
from baserow_oidc.tickets import MAX_PENDING_LOGINS

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def configure(
    config: Configuration,
    provider: OidcProviderType,
    admin: User,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    endpoints = Endpoints(config.issuer + "/authorize", "", "", None)
    monkeypatch.setattr(Endpoints, "discover", lambda _: endpoints)


def begin(client: Client, **params: str) -> dict[str, str]:
    response = client.get(reverse("api:oidc_login"), params)
    return {k: v[0] for k, v in parse_qs(urlsplit(response["Location"]).query).items()}


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_independent_tabs(
    client: Client, profile: OidcUserInfo, admin: User, order: tuple[int, int]
) -> None:
    paths = ["/workspace/1", "/workspace/2"]
    tabs = [begin(client, original=path) for path in paths]
    with patch.object(OidcClient, "exchange", return_value=profile) as exchange:
        for index in order:
            result = client.get(
                reverse("api:oidc_callback"),
                {"state": tabs[index]["state"], "code": "example"},
            )
            assert result["Location"].endswith(paths[index])
        assert exchange.call_count == 2


def test_pending_logins_are_bounded(client: Client) -> None:
    first = begin(client)
    for _ in range(MAX_PENDING_LOGINS):
        begin(client)
    assert (
        sum(bool(cookie.value) for cookie in client.cookies.values())
        == MAX_PENDING_LOGINS
    )
    with patch.object(OidcClient, "exchange") as exchange:
        response = client.get(
            reverse("api:oidc_callback"), {"state": first["state"], "code": "example"}
        )
        assert response["Location"].endswith("/login?noredirect&oidc_error=1")
        exchange.assert_not_called()


def test_retry_replaces_only_the_cancelled_tab(
    client: Client, profile: OidcUserInfo
) -> None:
    paths = [f"/workspace/{i + 1}" for i in range(MAX_PENDING_LOGINS)]
    tabs = [begin(client, original=path) for path in paths]
    callback = reverse("api:oidc_callback")
    cancelled = client.get(
        callback, {"state": tabs[-1]["state"], "error": "access_denied"}
    )
    handle = parse_qs(urlsplit(cancelled["Location"]).query)["oidc_retry"][0]
    tabs[-1] = begin(client, oidc_retry=handle)
    with patch.object(OidcClient, "exchange", return_value=profile):
        for tab, path in zip(tabs, paths, strict=True):
            result = client.get(callback, {"state": tab["state"], "code": "example"})
            assert result["Location"].endswith(path)


@pytest.mark.parametrize("discovery_timeout", [True, False])
@override_settings(BASEROW_CACHE_TTL_SECONDS=0)
def test_invitation_can_be_retried_in_same_browser(
    client: Client, profile: OidcUserInfo, admin: User, discovery_timeout: bool
) -> None:
    core = CoreHandler()
    settings = core.get_settings()
    settings.allow_new_signups = False
    settings.allow_signups_via_workspace_invitations = True
    settings.save()
    workspace = core.create_workspace(admin, "Review").workspace
    invite = WorkspaceInvitation.objects.create(
        workspace=workspace, email=profile.email, invited_by=admin
    )
    token = core.get_workspace_invitation_signer().dumps(invite.pk)
    callback = reverse("api:oidc_callback")
    original = "/workspace/3?view=4"
    params = {"original": original, "workspace_invitation_token": token}
    if discovery_timeout:
        with patch.object(Endpoints, "discover", side_effect=Timeout):
            failure = client.get(reverse("api:oidc_login"), params)
            handle = parse_qs(urlsplit(failure["Location"]).query)["oidc_retry"][0]
            assert token not in failure["Location"]
            replacement = begin(client, oidc_retry=handle)
            assert replacement["oidc_retry"] != handle
        assert "state" not in begin(client, oidc_retry=handle)
        start = begin(client, oidc_retry=replacement["oidc_retry"])
    else:
        start = begin(client, **params)
    failure = client.get(callback, {"state": start["state"], "error": "access_denied"})
    location = failure["Location"]
    assert token not in location and start["state"] not in location
    handle = parse_qs(urlsplit(location).query)["oidc_retry"][0]
    assert "state" not in begin(Client(), oidc_retry=handle)
    retry = begin(
        client, oidc_retry=handle, original="/wrong", workspace_invitation_token="wrong"
    )
    for key in ("state", "nonce", "code_challenge"):
        assert retry[key] != start[key]
    assert "state" not in begin(client, oidc_retry=handle)
    with patch.object(OidcClient, "exchange", return_value=profile):
        success = client.get(callback, {"state": retry["state"], "code": "ok"})
    assert success["Location"].endswith(original)
    assert WorkspaceUser.objects.filter(
        workspace=workspace, user__email=profile.email
    ).exists()


def test_revoked_invitation_does_not_follow_user_to_next_login(
    client: Client,
    provider: OidcProviderType,
    config: Configuration,
    profile: OidcUserInfo,
    admin: User,
) -> None:
    user = provider.sign_in(config, profile)
    core = CoreHandler()
    workspace = core.create_workspace(admin, "Review").workspace
    invite = WorkspaceInvitation.objects.create(
        workspace=workspace, email=profile.email, invited_by=admin
    )
    token = core.get_workspace_invitation_signer().dumps(invite.pk)
    start = begin(client, workspace_invitation_token=token)
    invite.delete()
    callback = reverse("api:oidc_callback")
    with patch.object(OidcClient, "exchange", return_value=profile):
        failed = client.get(callback, {"state": start["state"], "code": "one"})
        assert failed["Location"].endswith("/login?noredirect&oidc_error=1")
        success = client.get(callback, {"state": begin(client)["state"], "code": "two"})
        assert success["Location"].endswith("/all-workspaces")
    assert not WorkspaceUser.objects.filter(workspace=workspace, user=user).exists()


def test_rejected_callback_cannot_create_retry_context(client: Client) -> None:
    start = begin(client, original="/workspace/42")
    result = client.get(
        reverse("api:oidc_callback"),
        {
            "state": start["state"],
            "iss": "https://different.example.org",
            "error": "access_denied",
        },
    )
    assert "oidc_retry" not in result["Location"]


def test_retry_keeps_invitation_link_slug(
    client: Client, profile: OidcUserInfo, admin: User
) -> None:
    start = begin(client, workspace_invitation_link_slug="staff")
    callback = reverse("api:oidc_callback")
    result = client.get(callback, {"state": start["state"], "error": "access_denied"})
    handle = parse_qs(urlsplit(result["Location"]).query)["oidc_retry"][0]
    retry = begin(client, oidc_retry=handle)
    with (
        patch.object(OidcClient, "exchange", return_value=profile),
        patch.object(OidcProviderType, "sign_in", return_value=admin) as sign_in,
    ):
        client.get(callback, {"state": retry["state"], "code": "ok"})
    assert sign_in.call_args.args[1].workspace_invitation_link_slug == "staff"
