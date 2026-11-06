"""Saving a provider's settings page: the only writer of IdentityProviderConfig."""
from django.db import transaction
from django.utils import timezone

from dojo.pro.identity import providers
from dojo.utils import dojo_crypto_encrypt


def save_provider(spec, values, *, secret, enabled, claim_mapping=None, user=None):
    """
    Save one provider. ``values`` holds the non-secret fields by name (``key`` included). A non-empty ``secret``
    replaces the stored one and is bound to these values; an empty one keeps the stored secret, which then stays
    usable only while the bound values are unchanged (the form requires it again otherwise).
    """
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import, app registry

    with transaction.atomic():
        row = (IdentityProviderConfig.objects.select_for_update().filter(key=spec.key).first()
               or IdentityProviderConfig(key=spec.key))
        row.settings = {name: values.get(name, "") for name in ("key", *(f.name for f in spec.form_fields))}
        if secret:
            row.secret = dojo_crypto_encrypt(secret)
            row.secret_binding = providers.secret_binding(spec, row.settings)
            row.secret_updated_at = timezone.now()
        row.enabled = bool(enabled)
        if claim_mapping is not None:
            row.claim_mapping = [{"claim": m["claim"], "field": m["field"]} for m in claim_mapping]
        row.updated_by = user
        row.save()
    return row
