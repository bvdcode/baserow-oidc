from baserow.core.auth_provider.models import AuthProviderModel
from django.conf import settings
from django.db import models, transaction


class OidcProvider(AuthProviderModel):
    """Keep a distinct native authentication provider for each issuer."""

    issuer = models.URLField(max_length=512, unique=True)
    disabled_by_configuration = models.BooleanField(default=False)

    @classmethod
    @transaction.atomic
    def synchronize(cls, issuer: str | None) -> None:
        """Retire unavailable issuers without overriding an administrator's choice."""
        providers = cls.objects.select_for_update().order_by("pk")
        for provider in providers:
            if provider.issuer != issuer and provider.enabled:
                provider.enabled = False
                provider.disabled_by_configuration = True
            elif provider.issuer == issuer and provider.disabled_by_configuration:
                provider.enabled = True
                provider.disabled_by_configuration = False
            else:
                continue
            provider.save(update_fields=["enabled", "disabled_by_configuration"])


class OidcIdentity(models.Model):
    """Bind one local user to an immutable issuer and subject pair."""

    provider = models.ForeignKey(OidcProvider, on_delete=models.PROTECT)
    subject = models.CharField(max_length=255)
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["provider", "subject"], name="oidc_unique_subject"
            )
        ]
