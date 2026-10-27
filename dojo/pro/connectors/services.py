"""
Upstream connector business logic (no request, form or HTTP concerns).

Every pull goes through the OSS import pipeline, as the user who started it (the connector's creator for scheduled
runs) and only into assets that user may import into: a sync imports each mapped record with
``dojo.importers.services.import_scan`` the first time and reimports into the same test afterwards
(``reimport_scan``), passing the record's ``Product_API_Scan_Configuration`` so the OSS API parser
(``dojo/tools/api_*``) fetches the findings. Deduplication, close-old-findings, Test_Import history,
notifications and the Pro post-import hooks therefore behave exactly as for any other import.
Findings are never constructed here.

Credentials: the OSS ``Tool_Configuration`` keeps API keys in clear text, so a connector never writes one
there. Its secret is stored encrypted (``dojo_crypto_encrypt``) on ``UpstreamConnector`` and decrypted
only inside the Celery task, into an in-memory copy of the Tool_Configuration that refuses to be saved.

External calls (discovery, sync) run only in Celery (``tasks.run_operation``), queued through
``request_operation`` by an explicit admin action or by the scheduler (``dispatch_due``).
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

import crum
from celery.exceptions import SoftTimeLimitExceeded
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.celery_dispatch import dojo_dispatch_task
from dojo.importers.services import import_scan, reimport_scan
from dojo.models import Engagement, Product_API_Scan_Configuration, Test, Tool_Configuration, Tool_Type
from dojo.pro.connectors.constants import (
    MANAGED_DESCRIPTION,
    STALLED_AFTER,
    UNFINISHED_STATUSES,
    OperationStatus,
    OperationTrigger,
    OperationType,
    RecordState,
)
from dojo.pro.connectors.models import UpstreamConnector, UpstreamOperation, UpstreamOperationImport, UpstreamRecord
from dojo.pro.connectors.registry import ConnectorSpec, get_spec
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event, redact_text
from dojo.tool_config.factory import create_API
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from dojo.utils_ssrf import SSRFError, validate_url_for_ssrf

logger = logging.getLogger(__name__)

MAX_ERROR_LENGTH = 2000


class ConnectorError(Exception):

    """A connector action that cannot be carried out; the message is safe to show to the user."""


# --------------------------------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------------------------------

def spec_for(connector: UpstreamConnector) -> ConnectorSpec:
    spec = get_spec(connector.connector_key)
    if spec is None:
        raise ConnectorError(_("This connector type is not available in this edition."))
    return spec


@transaction.atomic
def save_connector(spec: ConnectorSpec, data: dict, *, user, connector: UpstreamConnector | None = None,
                   ) -> UpstreamConnector:
    """
    Create or update a connector from validated form data.

    ``data`` keys: label, location, secret (blank keeps the stored secret), minimum_severity, enabled,
    sync_interval_hours, sync_time, discovery_interval_hours, discovery_time, plus the spec's import fields.
    """
    if connector is None:
        tool_type = (Tool_Type.objects.filter(name=spec.tool_type_name).order_by("id").first()
                     or Tool_Type.objects.create(name=spec.tool_type_name,
                                                 description=f"{spec.display_name} (API import)"))
        tool = Tool_Configuration(tool_type=tool_type)
        connector = UpstreamConnector(connector_key=spec.key, created_by=user)
    else:
        tool = connector.tool_configuration
    tool.name = data["label"]
    tool.url = spec.location_default if spec.location_fixed else data["location"]
    tool.authentication_type = "API"
    tool.extras = spec.extras_for(data)
    tool.description = MANAGED_DESCRIPTION
    tool.api_key = None  # the connector holds the secret, encrypted
    tool.save()

    connector.tool_configuration = tool
    if data.get("secret"):
        connector.secret = dojo_crypto_encrypt(data["secret"])
    for name in ("minimum_severity", "enabled", "sync_interval_hours", "sync_time"):
        if name in data:
            setattr(connector, name, data[name])
    if spec.supports_discovery:
        for name in ("discovery_interval_hours", "discovery_time"):
            if name in data:
                setattr(connector, name, data[name])
    connector.save()
    return connector


@transaction.atomic
def delete_connector(connector: UpstreamConnector) -> None:
    """
    Delete the connector, its records, its API Scan Configurations and its Tool Configuration.

    Imported tests and findings are kept: they are detached from the configuration first, because the OSS
    foreign keys cascade (deleting an API Scan Configuration would delete every test imported through it).
    """
    tool = connector.tool_configuration
    Test.objects.filter(api_scan_configuration__tool_configuration=tool).update(api_scan_configuration=None)
    tool.delete()  # cascades: API Scan Configurations, the connector, its records and operations


# --------------------------------------------------------------------------------------------------
# Records
# --------------------------------------------------------------------------------------------------

def _detach_configuration(config: Product_API_Scan_Configuration | None) -> None:
    if config is None:
        return
    Test.objects.filter(api_scan_configuration=config).update(api_scan_configuration=None)
    config.delete()


@transaction.atomic
def map_record(record: UpstreamRecord, *, product, engagement=None) -> UpstreamRecord:
    """
    Map a record to an asset (and optionally an engagement of that asset): it becomes GOOD and gets the
    API Scan Configuration the OSS importer reads. The caller has checked Product_Edit on ``product``.
    """
    if engagement is not None and engagement.product_id != product.id:
        raise ConnectorError(_("The engagement does not belong to the selected asset."))
    connector = record.connector
    spec = spec_for(connector)
    config = record.api_scan_configuration
    if record.product_id and record.product_id != product.id and config is not None:
        raise ConnectorError(_("This record is already mapped to another asset. Delete it and map it again."))
    if config is None or config.product_id != product.id:
        config = Product_API_Scan_Configuration.objects.create(
            product=product,
            tool_configuration=connector.tool_configuration,
            service_key_1=record.vendor_id if spec.record_key_is_service_key else None,
            service_key_2=record.vendor_key_2 or None,
        )
    if record.engagement_id != getattr(engagement, "id", None):
        record.test = None  # a new engagement gets a new test on the next sync
    record.product = product
    record.engagement = engagement
    record.api_scan_configuration = config
    record.state = RecordState.GOOD
    record.mapped_at = timezone.now()
    record.save()
    return record


@transaction.atomic
def add_record(connector: UpstreamConnector, *, vendor_id: str, vendor_key_2: str = "", vendor_name: str = "",
               product, engagement=None) -> UpstreamRecord:
    vendor_id, vendor_key_2 = vendor_id.strip(), (vendor_key_2 or "").strip()
    if connector.records.filter(vendor_id=vendor_id, vendor_key_2=vendor_key_2).exists():
        raise ConnectorError(_("A record with this key already exists for this connector."))
    record = UpstreamRecord.objects.create(connector=connector, vendor_id=vendor_id, vendor_key_2=vendor_key_2,
                                           vendor_name=(vendor_name or "").strip())
    return map_record(record, product=product, engagement=engagement)


def set_record_state(record: UpstreamRecord, state: str) -> UpstreamRecord:
    """Ignore a record, or put an ignored one back: GOOD when it is still mapped, NEW otherwise."""
    if state == RecordState.IGNORED:
        record.state = RecordState.IGNORED
    elif state in {RecordState.GOOD, RecordState.NEW}:
        record.state = RecordState.GOOD if (record.api_scan_configuration_id and record.product_id) else RecordState.NEW
    else:
        raise ConnectorError(_("This state is set by discovery and syncs, not by hand."))
    record.save(update_fields=["state"])
    return record


@transaction.atomic
def delete_record(record: UpstreamRecord) -> None:
    """Delete the record and its API Scan Configuration; imported tests and findings are kept."""
    _detach_configuration(record.api_scan_configuration)
    record.delete()


# --------------------------------------------------------------------------------------------------
# Operations (queued here, executed by tasks.run_operation in Celery)
# --------------------------------------------------------------------------------------------------

def syncable_records(connector: UpstreamConnector):
    return connector.records.filter(state=RecordState.GOOD, api_scan_configuration__isnull=False,
                                    product__isnull=False)


def request_operation(connector: UpstreamConnector, operation: str, *, user=None,
                      trigger: str = OperationTrigger.MANUAL) -> UpstreamOperation:
    from dojo.pro.connectors import tasks  # noqa: PLC0415 -- lazy import, tasks imports this module

    spec = spec_for(connector)
    if operation == OperationType.DISCOVER and not spec.supports_discovery:
        raise ConnectorError(_("Discovery is not available for %(tool)s.") % {"tool": spec.display_name})
    if not connector.has_secret:
        raise ConnectorError(_("No secret is stored for this connector. Edit the configuration to add one."))
    if operation == OperationType.SYNC and not syncable_records(connector).exists():
        raise ConnectorError(_("There are no mapped records to sync. Map a record to an asset first."))
    # Lock the connector row so two overlapping requests (a beat and a click, or two beats) cannot both pass
    # the "already queued" check and queue the same sync twice.
    with transaction.atomic():
        UpstreamConnector.objects.select_for_update().only("pk").get(pk=connector.pk)
        if connector.operations.filter(operation=operation, status__in=UNFINISHED_STATUSES,
                                       queued_at__gte=timezone.now() - STALLED_AFTER).exists():
            raise ConnectorError(_("A run of this kind is already queued or in progress."))
        op = UpstreamOperation.objects.create(connector=connector, operation=operation, trigger=trigger,
                                              requested_by=user if getattr(user, "pk", None) else None)
    transaction.on_commit(lambda: dojo_dispatch_task(tasks.run_operation, op.id, force_async=True))
    return op


def check_location(connector: UpstreamConnector) -> None:
    """Refuse to contact a location that resolves to a private, loopback or link-local address (SSRF)."""
    try:
        validate_url_for_ssrf(connector.location)
    except SSRFError as exc:
        raise ConnectorError(_("The location was refused: %(reason)s") % {"reason": exc}) from exc


def _runtime_tool_configuration(connector: UpstreamConnector) -> Tool_Configuration:
    """An in-memory copy of the connector's Tool_Configuration carrying the decrypted secret. Never saved."""
    tool = Tool_Configuration.objects.select_related("tool_type").get(pk=connector.tool_configuration_id)
    tool.api_key = prepare_for_view(connector.secret) if connector.secret else None
    tool.authentication_type = "API"

    def refuse_save(*args, **kwargs):
        msg = "A Tool_Configuration carrying a decrypted secret must never be saved."
        raise RuntimeError(msg)

    tool.save = refuse_save
    return tool


def _runtime_api_scan_configuration(record: UpstreamRecord, tool: Tool_Configuration,
                                    ) -> Product_API_Scan_Configuration:
    config = Product_API_Scan_Configuration.objects.select_related("product").get(pk=record.api_scan_configuration_id)
    config.tool_configuration = tool  # cached on the instance: the OSS API client reads the in-memory secret
    return config


def _connector_engagement(connector: UpstreamConnector, spec: ConnectorSpec, record: UpstreamRecord, user,
                          ) -> Engagement:
    if record.engagement_id and record.engagement and record.engagement.product_id == record.product_id:
        return record.engagement
    name = f"{spec.display_name} Connector - {connector.label}"[:300]
    engagement = (Engagement.objects.filter(product_id=record.product_id, name=name).order_by("-id").first()
                  or Engagement.objects.create(
                      name=name, product_id=record.product_id, engagement_type="CI/CD", status="In Progress",
                      active=True, lead=user, target_start=timezone.now().date(),
                      target_end=(timezone.now() + timedelta(days=365)).date(),
                      description=_('Findings imported by the %(tool)s upstream connector "%(label)s".')
                      % {"tool": spec.display_name, "label": connector.label}))
    record.engagement = engagement
    record.save(update_fields=["engagement"])
    return engagement


def _preflight(tool: Tool_Configuration, config: Product_API_Scan_Configuration) -> None:
    """
    Check the record against the tool before importing, with the OSS client's own connection test.

    Some OSS API parsers (SonarQube) log a failed request and import nothing instead of raising, which would
    read as a successful sync with zero findings; the connection test raises instead.
    """
    api = create_API(tool)
    if api is not None and hasattr(api, "test_product_connection"):
        api.test_product_connection(config)


def _import_record(connector: UpstreamConnector, spec: ConnectorSpec, record: UpstreamRecord, tool, user):
    config = _runtime_api_scan_configuration(record, tool)
    _preflight(tool, config)
    engagement = _connector_engagement(connector, spec, record, user)
    test = record.test if record.test_id and record.test and record.test.engagement_id == engagement.id else None
    # auto_create_context only lets the facade create the "Development" environment when it is missing
    options = {"user": user, "scan_file": None, "scan_type": spec.scan_type, "api_scan_configuration": config,
               "minimum_severity": connector.minimum_severity, "environment": "Development",
               "auto_create_context": True}
    if test is not None:
        test.api_scan_configuration = config  # the reimporter keeps the test's instance when the pks match
        result = reimport_scan(test=test, close_old_findings=True, **options)
    else:
        result = import_scan(engagement=engagement, test_title=record.display_name[:255], **options)
    if record.test_id != result.test.id:
        record.test = result.test
        record.save(update_fields=["test"])
    return result


def _safe_error(exc: BaseException) -> str:
    text, _redacted = redact_text(str(exc) or exc.__class__.__name__)
    return text[:MAX_ERROR_LENGTH]


def _run_sync(op: UpstreamOperation, connector: UpstreamConnector, spec: ConnectorSpec) -> None:
    user = op.requested_by or connector.created_by
    if user is None:
        raise ConnectorError(_("No user to attribute the imports to: the connector's creator was deleted."))
    tool = _runtime_tool_configuration(connector)
    records = list(syncable_records(connector).select_related("product", "engagement", "test"))
    for record in records:
        outcome = UpstreamOperationImport(operation=op, record=record, record_label=record.display_name[:500])
        try:
            # The import runs as this user: it may only write where they could import by hand
            if not user_has_permission(user, record.product, Permissions.Import_Scan_Result):
                raise ConnectorError(_("%(user)s is not allowed to import findings into %(asset)s.")
                                     % {"user": user.username, "asset": record.product.name})
            with crum.impersonate(user):
                result = _import_record(connector, spec, record, tool, user)
        except SoftTimeLimitExceeded:
            raise
        except Exception as exc:
            logger.warning("Upstream connector %s: import of record %s failed", connector.id, record.id,
                           exc_info=True)
            outcome.error = _safe_error(exc)
            op.errors.append(f"{record.display_name}: {outcome.error}")
        else:
            outcome.succeeded = True
            outcome.reimport = result.mode_resolved == "reimport"
            outcome.test = result.test
            outcome.test_import = result.test_import
            outcome.findings_new = result.new
            outcome.findings_closed = result.closed
            outcome.findings_reactivated = result.reactivated
            outcome.findings_untouched = result.untouched
            op.findings_new += result.new
            op.findings_closed += result.closed
            op.findings_reactivated += result.reactivated
            op.findings_untouched += result.untouched
        outcome.save()
        op.records_processed += 1


def _run_discovery(op: UpstreamOperation, connector: UpstreamConnector, spec: ConnectorSpec) -> None:
    found = spec.discover(_runtime_tool_configuration(connector))
    now = timezone.now()
    existing = {(r.vendor_id, r.vendor_key_2): r for r in connector.records.all()}
    seen, created, updated = set(), [], []
    for item in found:
        key = (item.vendor_id[:200], item.vendor_key_2[:200])
        if key in seen:
            continue
        seen.add(key)
        record = existing.get(key)
        if record is None:
            created.append(UpstreamRecord(connector=connector, vendor_id=key[0], vendor_key_2=key[1],
                                          vendor_name=item.vendor_name[:500], state=RecordState.NEW,
                                          first_seen=now, last_seen=now))
            continue
        record.last_seen = now
        record.vendor_name = item.vendor_name[:500]
        if record.state == RecordState.MISSING:
            record.state = RecordState.GOOD
        updated.append(record)
    for key, record in existing.items():
        if key not in seen and record.state == RecordState.GOOD:
            record.state = RecordState.MISSING
            updated.append(record)
    UpstreamRecord.objects.bulk_create(created)
    UpstreamRecord.objects.bulk_update(updated, ["last_seen", "vendor_name", "state"])
    op.records_processed = len(seen)


def execute_operation(operation_id: int) -> UpstreamOperation | None:
    """Run a queued operation (Celery). Idempotent: an operation that is no longer queued is left alone."""
    claimed = UpstreamOperation.objects.filter(pk=operation_id, status=OperationStatus.QUEUED).update(
        status=OperationStatus.RUNNING, start_time=timezone.now())
    if not claimed:
        return None
    op = UpstreamOperation.objects.select_related("connector__tool_configuration", "requested_by",
                                                  "connector__created_by").get(pk=operation_id)
    connector = op.connector
    try:
        spec = spec_for(connector)
        check_location(connector)
        if op.operation == OperationType.DISCOVER:
            _run_discovery(op, connector, spec)
        else:
            _run_sync(op, connector, spec)
        op.status = OperationStatus.FAILED if op.errors else OperationStatus.SUCCESS
    except SoftTimeLimitExceeded:
        op.status = OperationStatus.TIMEOUT
        op.errors.append(_("The run exceeded the worker's time limit."))
    except Exception as exc:
        logger.warning("Upstream connector %s: %s failed", connector.id, op.operation, exc_info=True)
        op.status = OperationStatus.FAILED
        op.errors.append(_safe_error(exc))
    op.end_time = timezone.now()
    op.save()
    _record_diagnostic(op, connector)
    return op


def _record_diagnostic(op: UpstreamOperation, connector: UpstreamConnector) -> None:
    spec = get_spec(connector.connector_key)
    tool = spec.display_name if spec else connector.connector_key
    noun = "Sync" if op.operation == OperationType.SYNC else "Discovery"
    if op.status == OperationStatus.SUCCESS:
        if op.operation == OperationType.SYNC:
            summary = (f"{noun} completed: {op.records_processed} record(s), {op.findings_new} created, "
                       f"{op.findings_closed} closed, {op.findings_reactivated} reactivated, "
                       f"{op.findings_untouched} untouched")
        else:
            summary = f"{noun} completed: {op.records_processed} record(s) found"
    else:
        summary = f"{noun} failed: {op.errors[0] if op.errors else op.status}"
    status = {OperationStatus.SUCCESS: Status.SUCCESS, OperationStatus.TIMEOUT: Status.TIMEOUT}.get(op.status,
                                                                                                    Status.FAILED)
    record_event(
        source=Source.CONNECTOR, operation=op.operation.lower(), status=status, summary=summary, provider=tool,
        trigger=Trigger.SCHEDULED if op.trigger == OperationTrigger.SCHEDULED else Trigger.UI,
        detail={"operation_id": op.id, "records": op.records_processed, "errors": op.errors[:20]},
        actor=op.requested_by, config_label=connector.label, config_id=connector.id, related_object=connector,
        origin=op, started_at=op.start_time, finished_at=op.end_time,
    )


# --------------------------------------------------------------------------------------------------
# Scheduling
# --------------------------------------------------------------------------------------------------

def last_slot(now: datetime, at, interval_hours: int) -> datetime:
    """The most recent scheduled time at or before ``now``: ``at`` (local time) then every ``interval_hours``."""
    local = timezone.localtime(now)
    anchor = local.replace(hour=at.hour, minute=at.minute, second=0, microsecond=0)
    if anchor > local:
        anchor -= timedelta(days=1)
    step = timedelta(hours=interval_hours)
    return anchor + step * int((local - anchor) / step)


def dispatch_due(now: datetime | None = None) -> list[UpstreamOperation]:
    """Queue the scheduled syncs and discoveries whose slot has passed (Celery beat, every few minutes)."""
    now = now or timezone.now()
    queued = []
    for connector in UpstreamConnector.objects.filter(enabled=True).exclude(secret="").select_related(
            "tool_configuration", "created_by"):
        spec = get_spec(connector.connector_key)
        if spec is None:
            continue
        plans = [(OperationType.SYNC, connector.sync_interval_hours, connector.sync_time)]
        if spec.supports_discovery:
            plans.append((OperationType.DISCOVER, connector.discovery_interval_hours, connector.discovery_time))
        for operation, interval, at in plans:
            slot = last_slot(now, at, interval)
            if slot < connector.created:
                continue
            if connector.operations.filter(operation=operation, trigger=OperationTrigger.SCHEDULED,
                                           queued_at__gte=slot).exists():
                continue
            try:
                queued.append(request_operation(connector, operation, user=connector.created_by,
                                                trigger=OperationTrigger.SCHEDULED))
            except ConnectorError:
                continue  # nothing mapped yet, or a run is still in progress
    return queued
