"""
Celery tasks of the identity app.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-identity-purge-login-attempts  dojo.pro.identity.tasks.purge_login_attempts  crontab(hour=5, minute=15)
  pro-identity-refresh-saml-metadata  dojo.pro.identity.tasks.refresh_saml_metadata  crontab(hour=4, minute=45)

check_ldap_connection has no beat entry: the LDAP page's Test Connection button dispatches it.

Every task uses ProTask: while read-only mode is on it is skipped (one Skipped Diagnostics event), so no attempt is
purged until the mode is off.
"""
import logging

from dojo.celery import app
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def purge_login_attempts(**kwargs):
    """
    Delete login attempts older than 90 days and clear details kept under an expired capture (beat: daily); also
    the expired entries of the SAML replay cache.
    """
    from django.utils import timezone  # noqa: PLC0415 -- kept beside the app-registry imports

    from dojo.pro.identity import ledger  # noqa: PLC0415 -- app registry
    from dojo.pro.identity.models import SamlAssertionUse  # noqa: PLC0415 -- app registry

    SamlAssertionUse.objects.filter(expires_at__lt=timezone.now()).delete()

    deleted = cleared = 0
    while True:
        removed, emptied = ledger.purge_attempts()
        deleted += removed
        cleared += emptied
        if not removed:
            break
    logger.info("Purged %s login attempts and cleared the details of %s", deleted, cleared)
    return {"deleted": deleted, "cleared": cleared}


@app.task(base=ProTask)
def refresh_saml_metadata(**kwargs):
    """
    Fetch the Remote SAML Metadata URL (beat: daily; dispatched on save): through dojo.utils_ssrf, parsed before it
    is stored. Nothing else fetches it; a failure keeps the stored metadata and records why (never the body).
    """
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- app registry
    from dojo.pro.identity.sso import saml_metadata, services  # noqa: PLC0415 -- app registry

    saved = IdentityProviderConfig.objects.filter(key="saml").values_list("settings", flat=True).first() or {}
    url = saved.get("metadata_url") or ""
    if saved.get("use_local_metadata") or not url:
        return {"fetched": False, "reason": "no remote metadata"}
    try:
        xml = saml_metadata.fetch(url)
        facts = saml_metadata.parse(xml)
    except (saml_metadata.FetchError, saml_metadata.MetadataError) as error:
        logger.warning("SAML metadata refresh failed: %s", type(error).__name__)
        services.record_saml_metadata_error(url, str(error))
        return {"fetched": False, "reason": str(error)}
    stored = services.store_fetched_saml_metadata(url, xml, facts)
    return {"fetched": stored, "sha256": facts["sha256"]}


@app.task(base=ProTask)
def check_ldap_connection(**kwargs):
    """
    Test Connection on the LDAP page (dispatched by the button, never run in the request): connect under the
    transport rule, bind as the bind DN and read the search base. Stores the checks on the ldap row.
    """
    from dojo.pro.identity.sso import ldap_auth, services  # noqa: PLC0415 -- app registry

    checks = ldap_auth.check_connection()
    services.store_ldap_connection_test(checks)
    return {"checks": checks}
