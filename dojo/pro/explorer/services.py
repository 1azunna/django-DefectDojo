"""
Explorer business logic (no request, form or serializer objects).

* ``enrichment_status``: the Vulnerability Explorer's KEV/EPSS status line, read from the prioritization
  app's ``FindingEnrichmentSettings`` (the single owner of the feeds and their last-run status).
* ``set_priority_data``: the Needs Attention bulk edit. Saves each asset through ``Product.save()`` so the
  prioritization app's post_save handler re-scores its findings in the background.
* ``mute_root_cause`` / ``unmute_root_cause`` / ``set_edge_feedback``: the only root-cause state (membership itself
  is computed by ``dojo.pro.explorer.rootcauses``). Callers authorize first.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.pro.explorer.constants import FEEDBACK_CONFIRMED, FEEDBACK_REJECTED, PRIORITY_FIELDS

logger = logging.getLogger(__name__)


# --------------------------------------------------------------------------------------------------
# KEV / EPSS enrichment status
# --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class EnrichmentStatus:
    state: str              # not_configured | never | queued | done | failed
    message: str
    finished: object = None  # datetime of the last attempt, when there is one
    configured: bool = False


def enrichment_status() -> EnrichmentStatus:
    """Pro's status line copy, from the stored last-run status of the EPSS and CISA KEV feeds (reads only)."""
    from dojo.pro.prioritization.models import FindingEnrichmentSettings  # noqa: PLC0415 -- app registry

    config = FindingEnrichmentSettings.load()
    if not config.any_enabled:
        return EnrichmentStatus("not_configured", _("Last KEV/EPSS sync did not run: no lookup sources configured"))
    sources = [(label, getattr(config, f"{key}_last_attempt_at"), getattr(config, f"{key}_last_status"),
                getattr(config, f"{key}_last_detail"))
               for key, label, enabled in (("epss", "EPSS", config.epss_lookup_enabled),
                                           ("kev", "KEV", config.kev_lookup_enabled)) if enabled]
    attempts = [attempt for _label, attempt, _status, _detail in sources if attempt]
    last = max(attempts) if attempts else None
    if config.sync_queued_at and (last is None or config.sync_queued_at > last):
        return EnrichmentStatus("queued", _("KEV/EPSS sync is queued."), config.sync_queued_at, configured=True)
    if last is None:
        return EnrichmentStatus("never", _("KEV/EPSS data has not been synced yet."), configured=True)
    failed = [label for label, _attempt, status, _detail in sources if status and status != "success"]
    details = "; ".join(f"{label}: {detail}" for label, _attempt, _status, detail in sources if detail)
    if failed:
        message = _("Last KEV/EPSS sync failed for %(sources)s") % {"sources": ", ".join(failed)}
        state = "failed"
    else:
        message = _("Last KEV/EPSS sync completed")
        state = "done"
    if details:
        message = f"{message} ({details})"
    return EnrichmentStatus(state, message, last, configured=True)


# --------------------------------------------------------------------------------------------------
# Needs Attention: bulk "Set priority data"
# --------------------------------------------------------------------------------------------------

def set_priority_data(products, values: dict) -> list:
    """
    Apply the given priority fields to every asset; fields absent from ``values`` are left unchanged.

    ``products`` must already be authorized for editing by the caller. Each asset is saved with
    ``update_fields`` (one UPDATE per asset) so post_save handlers run: the prioritization app re-scores the
    asset's findings in the background. Returns the assets that changed.
    """
    changes = {field: value for field, value in values.items() if field in PRIORITY_FIELDS}
    if not changes:
        return []
    changed = []
    with transaction.atomic():
        for product in products:
            fields = [field for field, value in changes.items() if getattr(product, field) != value]
            if not fields:
                continue
            for field in fields:
                setattr(product, field, changes[field])
            product.save(update_fields=fields)
            changed.append(product)
    return changed


# --------------------------------------------------------------------------------------------------
# Root causes: mute and correlation feedback
# --------------------------------------------------------------------------------------------------

def mute_root_cause(identity_key: str, user, reason: str = ""):
    from dojo.pro.explorer.models import RootCauseState  # noqa: PLC0415 -- app registry

    state, _created = RootCauseState.objects.update_or_create(
        identity_key=identity_key,
        defaults={"muted": True, "mute_reason": (reason or "").strip()[:500], "muted_by": user,
                  "muted_at": timezone.now()},
    )
    return state


def unmute_root_cause(identity_key: str) -> None:
    from dojo.pro.explorer.models import RootCauseState  # noqa: PLC0415 -- app registry

    RootCauseState.objects.filter(identity_key=identity_key).update(muted=False, mute_reason="", muted_by=None,
                                                                     muted_at=None)


def set_edge_feedback(identity_key: str, finding, status: str, user):
    """Confirm or reject one finding's membership in a root cause (replaces any earlier verdict)."""
    from dojo.pro.explorer.models import RootCauseFeedback  # noqa: PLC0415 -- app registry

    if status not in {FEEDBACK_CONFIRMED, FEEDBACK_REJECTED}:
        msg = f"Unknown feedback status: {status}"
        raise ValueError(msg)
    feedback, _created = RootCauseFeedback.objects.update_or_create(
        identity_key=identity_key, finding=finding, defaults={"status": status, "user": user})
    return feedback
