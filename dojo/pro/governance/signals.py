"""Hooks of the governance app into OSS flows (registered in apps.py)."""
from django.conf import settings
from django.contrib.auth.signals import user_logged_in
from django.db import transaction
from django.db.models.signals import post_delete, post_save
from django.dispatch import receiver
from django.utils import timezone

from dojo.caching import invalidate_dojo_settings_cache
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.governance.constants import EMAIL_SETTINGS_CACHE_KEY, LOGIN_SETTINGS_CACHE_KEY
from dojo.pro.governance.models import EmailSettings, LoginSettings
from dojo.pro.governance.services import effective_login_settings


def on_import(event):
    """Post-import hook: queue the usage record for this import/reimport. Only dispatches."""
    from dojo.pro.governance.tasks import record_import_usage  # noqa: PLC0415 -- celery app import order

    finished_at = timezone.now()
    started_at = getattr(event, "started_at", None)
    duration_ms = None
    if started_at is not None:
        duration_ms = max(int((finished_at - started_at).total_seconds() * 1000), 0)
    kwargs = {
        "test_id": event.test_id,
        "product_id": event.product_id,
        "test_import_id": event.test_import_id,
        "reimport": bool(event.reimport),
        "user_id": event.user_id,
        "counts": {
            "created": len(event.new_finding_ids),
            "closed": len(event.closed_finding_ids),
            "reactivated": len(event.reactivated_finding_ids),
            "untouched": len(event.untouched_finding_ids),
        },
        "timestamp": finished_at.isoformat(),
        "duration_ms": duration_ms,
    }
    transaction.on_commit(lambda: dojo_dispatch_task(record_import_usage, **kwargs))


@receiver(post_save, sender=LoginSettings, dispatch_uid="pro_governance_login_settings_saved")
@receiver(post_delete, sender=LoginSettings, dispatch_uid="pro_governance_login_settings_deleted")
def drop_cached_login_settings(sender, **kwargs):
    invalidate_dojo_settings_cache(LOGIN_SETTINGS_CACHE_KEY)


@receiver(post_save, sender=EmailSettings, dispatch_uid="pro_governance_email_settings_saved")
@receiver(post_delete, sender=EmailSettings, dispatch_uid="pro_governance_email_settings_deleted")
def drop_cached_email_settings(sender, **kwargs):
    invalidate_dojo_settings_cache(EMAIL_SETTINGS_CACHE_KEY)


@receiver(user_logged_in, dispatch_uid="pro_governance_session_age")
def apply_session_age(sender, request, user, **kwargs):
    """A saved Session Age applies from each sign-in; with no row the session keeps SESSION_COOKIE_AGE."""
    if request is None or not hasattr(request, "session") or settings.SESSION_EXPIRE_AT_BROWSER_CLOSE:
        return
    policy = effective_login_settings()
    if policy.saved:
        request.session.set_expiry(policy.session_age)
