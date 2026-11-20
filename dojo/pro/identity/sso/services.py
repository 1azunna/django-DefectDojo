"""Saving a provider's settings page: the only writer of IdentityProviderConfig (SAML: the functions at the end)."""
from django.db import transaction
from django.utils import timezone

from dojo.celery_dispatch import dojo_dispatch_task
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


# ---------------------------------------------------------------------------
# SAML 2.0 (P4 4.6): the only writers of the saml row, of SamlIdpMetadata and of the SP key pair
# ---------------------------------------------------------------------------

SAML_KEPT = ("sp_certificate", "sp_key_source", "idp")  # settings only these writers change


def _saml_row():
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import, app registry

    return (IdentityProviderConfig.objects.select_for_update().filter(key="saml").first()
            or IdentityProviderConfig(key="saml"))


def idp_summary(facts):
    """What the registry, the page and sign-in read of the stored metadata (never the document itself)."""
    return {name: facts[name] for name in ("entity_id", "sso", "certificates", "valid_until", "sha256")}


def _store_metadata(row, xml, facts, *, source, url=""):
    from dojo.pro.identity.models import SamlIdpMetadata  # noqa: PLC0415 -- lazy import, app registry

    SamlIdpMetadata.objects.update_or_create(pk=1, defaults={
        "xml": xml, "sha256": facts["sha256"], "source": source, "url": url, "fetched_at": timezone.now(),
        "error": "", "error_at": None})
    row.settings = {**(row.settings or {}), "idp": idp_summary(facts)}


def save_saml(values, *, attribute_mapping, enabled, metadata=None, user=None):
    """
    Save the SAML page. ``values`` are its non-secret fields; ``metadata`` is ``(xml, facts)`` of a document just
    entered (Use Local SAML Metadata), already parsed. A change of metadata source or URL drops the stored metadata,
    so sign-in waits for the new one. With remote metadata, the fetch is dispatched to Celery after the commit.
    """
    from dojo.pro.identity import tasks  # noqa: PLC0415 -- lazy import, avoids circular dependency
    from dojo.pro.identity.models import SamlIdpMetadata  # noqa: PLC0415 -- lazy import, app registry

    with transaction.atomic():
        row = _saml_row()
        previous = row.settings or {}
        row.settings = {**{name: previous[name] for name in SAML_KEPT if name in previous}, **values}
        local = bool(values.get("use_local_metadata"))
        source_changed = (bool(previous.get("use_local_metadata")) != local
                          or (not local and previous.get("metadata_url") != values.get("metadata_url")))
        if metadata is not None:
            _store_metadata(row, *metadata, source="local")
        elif source_changed:
            SamlIdpMetadata.objects.filter(pk=1).delete()
            row.settings.pop("idp", None)
        row.enabled = bool(enabled)
        row.claim_mapping = [{"claim": m["claim"], "field": m["field"]} for m in attribute_mapping]
        row.updated_by = user
        row.save()
        if not local and values.get("metadata_url"):
            transaction.on_commit(lambda: dojo_dispatch_task(tasks.refresh_saml_metadata, force_async=True))
    return row


def store_fetched_saml_metadata(url, xml, facts):
    """The Celery fetch's result, stored only while the page still names that URL. True when stored."""
    with transaction.atomic():
        row = _saml_row()
        saved = row.settings or {}
        if row.pk is None or saved.get("use_local_metadata") or saved.get("metadata_url") != url:
            return False
        _store_metadata(row, xml, facts, source="remote", url=url)
        row.save(update_fields=["settings", "updated_at"])
    return True


def record_saml_metadata_error(url, message):
    from dojo.pro.identity.models import SamlIdpMetadata  # noqa: PLC0415 -- lazy import, app registry

    SamlIdpMetadata.objects.update_or_create(pk=1, defaults={"url": url, "error": str(message)[:512],
                                                              "error_at": timezone.now()})


def save_saml_key_pair(key_pem, certificate_pem, *, source, user=None):
    """Store the SP key pair: the key encrypted and bound to the certificate (sso/saml.py ``has_key_pair``)."""
    from dojo.pro.identity.sso import saml  # noqa: PLC0415 -- lazy import, saml.py imports providers

    with transaction.atomic():
        row = _saml_row()
        row.settings = {**(row.settings or {}), "sp_certificate": certificate_pem, "sp_key_source": source}
        row.secret = dojo_crypto_encrypt(key_pem)
        row.secret_binding = saml.certificate_binding(certificate_pem)
        row.secret_updated_at = timezone.now()
        row.updated_by = user
        row.save()
    return row


def remove_saml_key_pair(user=None):
    with transaction.atomic():
        row = _saml_row()
        if row.pk is None:
            return row
        row.settings = {k: v for k, v in (row.settings or {}).items() if k not in {"sp_certificate", "sp_key_source"}}
        row.secret = ""
        row.secret_binding = ""
        row.secret_updated_at = timezone.now()
        row.updated_by = user
        row.save()
    return row


# ---------------------------------------------------------------------------
# LDAP (P4 4.6, BETA): the only writers of the ldap row
# ---------------------------------------------------------------------------

LDAP_KEPT = ("connection_test",)  # settings only these writers change


def _ldap_row():
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import, app registry

    return (IdentityProviderConfig.objects.select_for_update().filter(key="ldap").first()
            or IdentityProviderConfig(key="ldap"))


def save_ldap(values, *, bind_password, attribute_mapping, enabled, user=None):
    """
    Save the LDAP page. A non-empty ``bind_password`` replaces the stored one, encrypted and bound to this server URI
    and bind DN; an empty one keeps the stored password, usable only while both are unchanged (the form requires it
    again otherwise). A changed server URI or bind DN drops the last Test Connection result.
    """
    from dojo.pro.identity.sso import ldap_auth  # noqa: PLC0415 -- lazy import, ldap_auth.py imports providers

    with transaction.atomic():
        row = _ldap_row()
        previous = row.settings or {}
        same_server = all(previous.get(name) == values.get(name) for name in ("server_uri", "bind_dn"))
        kept = {name: previous[name] for name in LDAP_KEPT if name in previous and same_server}
        row.settings = {**kept, **values}
        if bind_password:
            row.secret = dojo_crypto_encrypt(bind_password)
            row.secret_binding = ldap_auth.secret_binding(row.settings)
            row.secret_updated_at = timezone.now()
        row.enabled = bool(enabled)
        row.claim_mapping = [{"claim": m["claim"], "field": m["field"]} for m in attribute_mapping]
        row.updated_by = user
        row.save()
    return row


def store_ldap_connection_test(checks):
    """The Celery Test Connection's result, kept on the row until the server URI or bind DN changes."""
    with transaction.atomic():
        row = _ldap_row()
        if row.pk is None:
            return False
        row.settings = {**(row.settings or {}), "connection_test": {"at": timezone.now().isoformat(),
                                                                    "checks": list(checks)}}
        row.save(update_fields=["settings", "updated_at"])
    return True
