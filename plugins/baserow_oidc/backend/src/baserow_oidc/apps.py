from django.apps import AppConfig
from django.core.signals import request_started


class OidcConfig(AppConfig):
    """Register the provider in Baserow's instance login registry."""

    name = "baserow_oidc"

    def ready(self) -> None:
        from baserow.core.registries import auth_provider_type_registry

        from .provider import OidcProviderType

        provider = OidcProviderType()
        auth_provider_type_registry.register(provider)
        request_started.connect(provider.synchronize_configuration)
