"""
Celery tasks of the prioritization app. All heavy work (recalculation, feed downloads) runs here.

Beat entries this app needs (CELERY_BEAT_SCHEDULE):
  pro-enrichment-sync-nightly      dojo.pro.prioritization.tasks.sync_enrichment       crontab(hour=2, minute=0)
  pro-priority-recalculate-nightly dojo.pro.prioritization.tasks.recalculate_all       crontab(hour=3, minute=30)
  pro-reachability-staleness-daily dojo.pro.prioritization.tasks.sweep_reachability    crontab(hour=4, minute=45)
  pro-criticality-sla-nightly      dojo.pro.prioritization.tasks.apply_criticality_sla  crontab(hour=4, minute=30)
"""
import logging
import time

from crum import get_current_user
from django.core.cache import cache
from django.utils import timezone

from dojo.celery import app
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.pro import hooks
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.prioritization import enrichment, services, sla
from dojo.pro.prioritization import reachability as reach
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)

PRODUCT_DEBOUNCE_SECONDS = 30
MEMO_SAFETY_SECONDS = 5  # the memo ends before the queued task may start (clock skew between web and worker)
ENRICHMENT_DEBOUNCE_SECONDS = 3600
SYNC_LOCK_KEY = "pro_prio_enrichment_sync_running"
SYNC_LOCK_SECONDS = 1800


def _product_key(product_id):
    return f"pro_prio_product_recalc:{product_id}"


_recently_scheduled: dict[int, float] = {}


def schedule_product_recalculation(product_id):
    """
    Queue one recalculation of an asset's findings per debounce window (finding/asset edits).

    A per-process memo skips the shared-cache round trip while *this process' own* queued task has not run
    yet, so a burst of saves (an import) costs one cache call per asset, not one per save. The memo is only
    set when this process queued the task, and it expires before that task's countdown: a save covered by
    another process' task (whose run time this process does not know) always checks the shared marker.
    """
    if not product_id:
        return None
    now = time.monotonic()
    if _recently_scheduled.get(product_id, 0.0) > now:
        return None
    if not cache.add(_product_key(product_id), value=True, timeout=PRODUCT_DEBOUNCE_SECONDS):
        return None
    if len(_recently_scheduled) > 10_000:
        _recently_scheduled.clear()
    _recently_scheduled[product_id] = now + PRODUCT_DEBOUNCE_SECONDS - MEMO_SAFETY_SECONDS
    return dojo_dispatch_task(recalculate_product_task, product_id, countdown=PRODUCT_DEBOUNCE_SECONDS,
                              force_async=True)


@app.task(base=ProTask)
def recalculate_product_task(product_id, **kwargs):
    cache.delete(_product_key(product_id))
    _recently_scheduled.pop(product_id, None)
    changed_products: set[int] = set()
    stats = services.recalculate_product(product_id, changed_products=changed_products)
    hooks.run_risk_recalculated(changed_products)
    return stats


@app.task(base=ProTask)
def recalculate_products_task(product_ids, **kwargs):
    """Asset engine changes and engine delete: rescore the assets, then regroup those whose priorities changed."""
    stats = {}
    changed_products: set[int] = set()
    for product_id in product_ids:
        stats[product_id] = services.recalculate_product(product_id, changed_products=changed_products)
    hooks.run_risk_recalculated(changed_products)
    return stats


@app.task(base=ProTask)
def recalculate_findings(finding_ids, **kwargs):
    return services.recalculate_finding_ids(finding_ids)


@app.task(base=ProTask)
def recalculate_engine(engine_id, trigger=Trigger.UI, **kwargs):
    from dojo.pro.prioritization.models import PrioritizationEngine  # noqa: PLC0415 -- app registry

    engine = PrioritizationEngine.objects.filter(id=engine_id).first()
    if engine is None:
        return None
    started = timezone.now()
    changed_products: set[int] = set()
    try:
        stats = services.recalculate_engine(engine, changed_products=changed_products)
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
    # Only the assets whose priorities were rewritten; none when nothing changed.
    if changed_products:
        hooks.run_risk_recalculated(changed_products)
    return stats


@app.task(base=ProTask)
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


@app.task(base=ProTask)
def recalculate_reachability(finding_ids, **kwargs):
    """After an API verdict: resolve the findings' clusters, then rescore every finding whose input changed."""
    changed = reach.resolve_for(finding_ids)
    return services.recalculate_finding_ids({*finding_ids, *changed})


@app.task(base=ProTask)
def sweep_reachability(trigger=Trigger.SCHEDULED, **kwargs):
    """Daily: remove scanner and API verdicts not re-asserted within the staleness window, then re-resolve."""
    started = timezone.now()
    swept = reach.sweep_stale(started)
    changed = reach.resolve_for(swept) if swept else set()
    stats = services.recalculate_finding_ids(changed) if changed else {"scored": 0, "changed": 0}
    record_event(source=Source.SYSTEM, provider="Reachability", operation="sweep", status=Status.SUCCESS,
                 trigger=trigger, started_at=started, actor=get_current_user(),
                 summary=(f"Reachability sweep: verdicts removed from {len(swept)} findings, "
                          f"{len(changed)} resolved values changed, {stats['changed']} priorities changed"),
                 detail={"findings_swept": len(swept), "resolved_changed": len(changed), "counts": stats})
    return {"swept": len(swept), "resolved_changed": len(changed)}


@app.task(base=ProTask)
def process_import(finding_ids, *, test_id=None, scan_type="", reimport=False, reachability=None, **kwargs):
    """
    After an import: store the scanner's reachability verdicts and resolve them, project the registry's
    EPSS/KEV onto the landed findings (no network), score them, and queue an enrichment sync (at most hourly)
    when they reference CVEs that were never looked up.
    """
    from dojo.pro.prioritization.models import FindingEnrichmentSettings  # noqa: PLC0415 -- app registry
    from dojo.vulnerability.models import FindingVulnerabilityReference  # noqa: PLC0415 -- app registry

    if not finding_ids:
        return None
    to_score = set(finding_ids)
    if scan_type and reachability is not None:
        evidence = reach.evidence_for(scan_type, reachability)
        # Only the findings this chunk's evidence names were reported by the scan in this pass.
        touched = reach.ingest(test_id, scan_type, evidence, reachability.keys(), reimport=reimport)
        if touched:
            to_score |= reach.resolve_for(touched)
    enrichment.project_to_findings(finding_ids)
    stats = services.recalculate_finding_ids(to_score)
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


@app.task(base=ProTask)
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
        # The running sync covers this request: never leave the page saying "queued, not started yet".
        FindingEnrichmentSettings.objects.filter(pk=1).update(sync_queued_at=None)
        return {"skipped": "already running"}
    try:
        FindingEnrichmentSettings.objects.filter(pk=1).update(sync_queued_at=None)
        return _run_sync(config, trigger)
    finally:
        cache.delete(SYNC_LOCK_KEY)


def _run_sync(config, trigger):
    """
    Each source independently: download and parse first (a bad feed writes nothing), then update the
    registry one batch per transaction, projecting and rescoring each batch inside it. Any failure, expected
    (FeedError) or not (a database error part-way), is stamped and recorded, and the next source still runs.
    """
    registry = enrichment.cve_registry()
    sources = []
    if config.epss_lookup_enabled:
        sources.append(("epss", "EPSS", config.epss_url, enrichment.sync_epss))
    if config.kev_lookup_enabled:
        sources.append(("kev", "CISA KEV", config.kev_url, enrichment.sync_kev))
    outcome = {}
    # Shared by every source, including one that fails later: its committed batches stay committed. These are the
    # assets whose findings' EPSS/KEV columns changed, not only those whose priority changed: regroup reads
    # known_exploited directly, and an overridden finding's KEV flag changes no priority row.
    product_ids_updated: set[int] = set()
    for key, provider, url, runner in sources:
        started = timezone.now()
        findings_updated: set[int] = set()
        rescored = {"changed": 0}

        def on_batch(changed_ids, key=key, findings_updated=findings_updated, rescored=rescored,
                     product_ids_updated=product_ids_updated):
            from dojo.models import Finding  # noqa: PLC0415 -- app registry

            changed_findings = enrichment.project_to_findings(enrichment.findings_referencing(changed_ids),
                                                              epss=(key == "epss"), kev=(key == "kev"))
            if changed_findings:
                findings_updated.update(changed_findings)
                rescored["changed"] += services.recalculate_finding_ids(changed_findings)["changed"]
                sla.rewrite_findings_safely(changed_findings, reason=f"{key.upper()} updated")  # KEV cap; no-op while off
                product_ids = (Finding.objects.filter(id__in=changed_findings)
                               .values_list("test__engagement__product_id", flat=True)
                               .distinct())
                product_ids_updated.update(product_ids)

        try:
            result = runner(url, registry=registry, on_batch=on_batch)
        except Exception as exc:
            detail = str(exc) if isinstance(exc, enrichment.FeedError) else f"{type(exc).__name__}: {exc}"
            if not isinstance(exc, enrichment.FeedError):
                logger.exception("%s enrichment sync failed", provider)
            _stamp(config, key, ok=False, detail=detail)
            record_event(source=Source.SYSTEM, provider=provider, operation="sync", status=Status.FAILED,
                         actor=get_current_user(),
                         trigger=trigger, started_at=started, summary=f"{provider} sync failed: {detail}"[:500],
                         detail={"url": url, "findings_updated_before_failure": len(findings_updated)})
            outcome[key] = {"ok": False, "detail": detail}
            continue
        result.findings_updated = len(findings_updated)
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
                    "findings_updated": result.findings_updated, "priorities_changed": rescored["changed"],
                    "feed": result.detail},
        )
        outcome[key] = {"ok": True, "records": result.records, "vulnerabilities_updated": result.vulnerabilities_updated,
                        "findings_updated": result.findings_updated}
    if product_ids_updated:
        hooks.run_risk_recalculated(product_ids_updated)
    return outcome


@app.task(base=ProTask)
def recompute_sla_dates(configuration_ids, after_id=0, reason="", trigger=Trigger.SYSTEM, limit=None, **kwargs):
    """
    Recompute the SLA deadlines of the findings on these SLA configurations' assets (the setting was turned on or off,
    or a configuration's Risk fields changed). Bounded per run; an incomplete run queues the next one.
    """
    started = timezone.now()
    sla.publish_state()  # this worker computes with the committed setting, not a value it read moments ago
    limit = limit or sla.RECOMPUTE_MAX_FINDINGS
    outcome = sla.recompute_configurations(configuration_ids, after_id=after_id, reason=reason, limit=limit)
    record_event(source=Source.SYSTEM, provider="Risk-Based SLAs", operation="recompute_sla_dates",
                 status=Status.SUCCESS, trigger=trigger, started_at=started, actor=get_current_user(),
                 summary=(f"SLA deadlines recalculated ({reason or 'SLA change'}): {outcome['changed']:,} changed"
                          + ("" if outcome["complete"] else "; the rest follow in the next run")),
                 detail={"configuration_ids": list(configuration_ids), "after_id": after_id, **outcome})
    if not outcome["complete"]:
        dojo_dispatch_task(recompute_sla_dates, list(configuration_ids), after_id=outcome["last_id"], reason=reason,
                           trigger=trigger, limit=limit, force_async=True)
    return outcome


@app.task(base=ProTask)
def apply_criticality_sla(mapping_ids=None, product_ids=None, trigger=Trigger.SCHEDULED, **kwargs):
    """Criticality to SLA: move assets on the default SLA configuration onto their band's (beat, mapping save, asset save)."""
    started = timezone.now()
    outcome = sla.apply_criticality_mappings(mapping_ids=mapping_ids, product_ids=product_ids)
    if outcome.get("moved"):
        record_event(source=Source.SYSTEM, provider="Criticality to SLA", operation="apply_criticality_sla",
                     status=Status.SUCCESS, trigger=trigger, started_at=started, actor=get_current_user(),
                     summary=(f"{outcome['moved']:,} assets moved onto their criticality band's SLA configuration"
                              + ("" if outcome["complete"] else "; the rest follow in the next run")),
                     detail=outcome)
    return outcome
