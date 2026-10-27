"""
Celery tasks of the prioritization app. All heavy work (recalculation, feed downloads) runs here.

Beat entries this app needs (CELERY_BEAT_SCHEDULE):
  pro-enrichment-sync-nightly      dojo.pro.prioritization.tasks.sync_enrichment       crontab(hour=2, minute=0)
  pro-priority-recalculate-nightly dojo.pro.prioritization.tasks.recalculate_all       crontab(hour=3, minute=30)
"""
import logging
import time

from crum import get_current_user
from django.core.cache import cache
from django.utils import timezone

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.prioritization import enrichment, services

logger = logging.getLogger(__name__)

PRODUCT_DEBOUNCE_SECONDS = 30
ENRICHMENT_DEBOUNCE_SECONDS = 3600
SYNC_LOCK_KEY = "pro_prio_enrichment_sync_running"
SYNC_LOCK_SECONDS = 1800


def _product_key(product_id):
    return f"pro_prio_product_recalc:{product_id}"


_recently_scheduled: dict[int, float] = {}


def schedule_product_recalculation(product_id):
    """
    Queue one recalculation of an asset's findings per debounce window (finding/asset edits).

    A per-process memo skips the shared-cache round trip while this process already queued the asset in
    the current window, so a burst of saves (an import) costs one cache call per asset, not one per save.
    """
    if not product_id:
        return None
    now = time.monotonic()
    if _recently_scheduled.get(product_id, 0.0) > now:
        return None
    _recently_scheduled[product_id] = now + PRODUCT_DEBOUNCE_SECONDS
    if len(_recently_scheduled) > 10_000:
        _recently_scheduled.clear()
    if not cache.add(_product_key(product_id), value=True, timeout=PRODUCT_DEBOUNCE_SECONDS):
        return None
    return dojo_dispatch_task(recalculate_product_task, product_id, countdown=PRODUCT_DEBOUNCE_SECONDS,
                              force_async=True)


@app.task
def recalculate_product_task(product_id, **kwargs):
    cache.delete(_product_key(product_id))
    _recently_scheduled.pop(product_id, None)
    return services.recalculate_product(product_id)


@app.task
def recalculate_products_task(product_ids, **kwargs):
    stats = {}
    for product_id in product_ids:
        stats[product_id] = services.recalculate_product(product_id)
    return stats


@app.task
def recalculate_findings(finding_ids, **kwargs):
    return services.recalculate_finding_ids(finding_ids)


@app.task
def recalculate_engine(engine_id, trigger=Trigger.UI, **kwargs):
    from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry

    engine = PrioritizationEngine.objects.filter(id=engine_id).first()
    if engine is None:
        return None
    started = timezone.now()
    try:
        stats = services.recalculate_engine(engine)
    except Exception as exc:
        PrioritizationEngine.objects.filter(id=engine_id).update(async_updating=False)
        record_event(source=Source.SYSTEM, provider="Prioritization Engine", operation="recalculate", actor=get_current_user(),
                     status=Status.FAILED, trigger=trigger, summary=f"Recalculation of engine '{engine.name}' failed",
                     detail_message=f"{type(exc).__name__}: {exc}", related_object=engine, started_at=started)
        raise
    PrioritizationEngine.objects.filter(id=engine_id).update(async_updating=False, last_recalculated_at=timezone.now())
    record_event(source=Source.SYSTEM, provider="Prioritization Engine", operation="recalculate", actor=get_current_user(),
                 status=Status.SUCCESS, trigger=trigger, related_object=engine, started_at=started,
                 summary=(f"Recalculated engine '{engine.name}': {stats['scored']} findings scored, "
                          f"{stats['changed']} changed, {stats['overridden']} overridden"),
                 detail={"counts": stats})
    return stats


@app.task
def recalculate_all(trigger=Trigger.SCHEDULED, **kwargs):
    """Nightly safety net and the backfill behind ``manage.py pro_recalculate_priority``."""
    from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry

    started = timezone.now()
    stats = services.recalculate_all()
    PrioritizationEngine.objects.update(async_updating=False, last_recalculated_at=timezone.now())
    record_event(source=Source.SYSTEM, provider="Prioritization Engine", operation="recalculate", actor=get_current_user(),
                 status=Status.SUCCESS, trigger=trigger, started_at=started,
                 summary=(f"Recalculated all active findings: {stats['scored']} scored, {stats['changed']} changed, "
                          f"{stats['overridden']} overridden"),
                 detail={"counts": stats})
    return stats


@app.task
def process_import(finding_ids, **kwargs):
    """
    After an import: project the registry's EPSS/KEV onto the landed findings (no network), score them,
    and queue an enrichment sync (at most hourly) when they reference CVEs that were never looked up.
    """
    from dojo.pro.prioritization.models import FindingEnrichmentSettings  # noqa: PLC0415 -- app registry
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    if not finding_ids:
        return None
    enrichment.project_to_findings(finding_ids)
    stats = services.recalculate_finding_ids(finding_ids)
    config = FindingEnrichmentSettings.load()
    if config.any_enabled:
        unlooked = FindingVulnerabilityReference.objects.filter(
            finding_id__in=finding_ids, vulnerability__enrichment_updated__isnull=True,
            vulnerability__vulnerability_id__iregex=enrichment.CVE_REGEX,
        ).exists()
        if unlooked and cache.add("pro_prio_enrichment_after_import", value=True, timeout=ENRICHMENT_DEBOUNCE_SECONDS):
            dojo_dispatch_task(sync_enrichment, trigger=Trigger.AUTO, force_async=True)
    return stats


def _stamp(config, source, *, ok, records=None, detail="", when=None):
    when = when or timezone.now()
    setattr(config, f"{source}_last_attempt_at", when)
    setattr(config, f"{source}_last_status", "success" if ok else "failed")
    setattr(config, f"{source}_last_detail", detail[:2000])
    if ok:
        setattr(config, f"{source}_last_success_at", when)
        setattr(config, f"{source}_last_records", records)
    config.save(update_fields=[f"{source}_last_attempt_at", f"{source}_last_status", f"{source}_last_detail",
                               f"{source}_last_success_at", f"{source}_last_records"])


@app.task
def sync_enrichment(trigger=Trigger.SCHEDULED, **kwargs):
    """
    Download the enabled feeds, update the registry, project onto findings, rescore what changed.

    Each source succeeds or fails on its own; a failed source writes nothing and is recorded as a failed
    diagnostic event. Runs one at a time (cache lock).
    """
    from dojo.pro.prioritization.models import FindingEnrichmentSettings  # noqa: PLC0415 -- app registry

    config = FindingEnrichmentSettings.objects.filter(pk=1).first()
    if config is None or not config.any_enabled:
        logger.info("Enrichment sync skipped: no lookup source is enabled")
        return {"skipped": "no lookup sources configured"}
    if not cache.add(SYNC_LOCK_KEY, value=True, timeout=SYNC_LOCK_SECONDS):
        logger.info("Enrichment sync already running")
        return {"skipped": "already running"}
    try:
        FindingEnrichmentSettings.objects.filter(pk=1).update(sync_queued_at=None)
        return _run_sync(config, trigger)
    finally:
        cache.delete(SYNC_LOCK_KEY)


def _run_sync(config, trigger):
    registry = enrichment.cve_registry()
    sources = []
    if config.epss_lookup_enabled:
        sources.append(("epss", "EPSS", config.epss_url, enrichment.sync_epss))
    if config.kev_lookup_enabled:
        sources.append(("kev", "CISA KEV", config.kev_url, enrichment.sync_kev))
    outcome = {}
    for key, provider, url, runner in sources:
        started = timezone.now()
        try:
            result = runner(url, registry=registry)
        except enrichment.FeedError as exc:
            _stamp(config, key, ok=False, detail=str(exc))
            record_event(source=Source.SYSTEM, provider=provider, operation="sync", status=Status.FAILED,
                         actor=get_current_user(),
                         trigger=trigger, started_at=started, summary=f"{provider} sync failed: {exc}"[:500],
                         detail={"url": url})
            outcome[key] = {"ok": False, "detail": str(exc)}
            continue
        changed_findings = enrichment.project_to_findings(
            enrichment.findings_referencing(result.changed_vulnerability_ids),
            epss=(key == "epss"), kev=(key == "kev"),
        )
        rescored = services.recalculate_finding_ids(changed_findings) if changed_findings else {"changed": 0}
        result.findings_updated = len(changed_findings)
        _stamp(config, key, ok=True, records=result.records, detail=result.detail)
        record_event(
            source=Source.SYSTEM, provider=provider, operation="sync", status=Status.SUCCESS, trigger=trigger,
            actor=get_current_user(),
            started_at=started,
            summary=(f"{provider} sync completed: {result.records:,} records read, "
                     f"{result.vulnerabilities_updated:,} vulnerabilities updated, "
                     f"{result.findings_updated:,} findings updated"),
            detail={"url": url, "records": result.records, "registry_cves": len(registry),
                    "vulnerabilities_updated": result.vulnerabilities_updated,
                    "findings_updated": result.findings_updated, "priorities_changed": rescored.get("changed", 0),
                    "feed": result.detail},
        )
        outcome[key] = {"ok": True, "records": result.records, "vulnerabilities_updated": result.vulnerabilities_updated,
                        "findings_updated": result.findings_updated}
    return outcome
