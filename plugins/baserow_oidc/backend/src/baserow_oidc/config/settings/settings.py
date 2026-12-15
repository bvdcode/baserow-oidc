from typing import Protocol


class InstanceSettings(Protocol):
    BASEROW_OSS_ONLY: bool
    BASEROW_ALLOW_MULTIPLE_SSO_PROVIDERS_FOR_SAME_ACCOUNT: bool


def setup(settings: InstanceSettings) -> None:
    """Define the core sign-in policy when the commercial settings are absent."""
    if settings.BASEROW_OSS_ONLY:
        settings.BASEROW_ALLOW_MULTIPLE_SSO_PROVIDERS_FOR_SAME_ACCOUNT = False
