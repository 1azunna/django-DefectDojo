"""
Celery tasks of the connectors app. Every call to an upstream tool runs here, never in a request.

Beat entries this app needs (CELERY_BEAT_SCHEDULE):
  pro-connectors-dispatch-due       dojo.pro.connectors.tasks.dispatch_due_connectors  timedelta(minutes=5)
  pro-connectors-purge-jira-errors  dojo.pro.connectors.tasks.purge_jira_push_errors   crontab(hour=3, minute=0)
"""
import logging
from datetime import timedelta

from django.utils import timezone

from dojo.celery import app
from dojo.pro.archived import is_live, live
from dojo.pro.connectors import services
from dojo.pro.connectors.constants import JIRA_ERROR_PURGE_BATCH, JIRA_ERROR_RETENTION_DAYS
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)


@app.task(base=ProTask)
def run_operation(operation_id, **kwargs):
    """Run one queued discovery or sync (queued by ``services.request_operation``)."""
    op = services.execute_operation(operation_id)
    return {"operation": operation_id, "status": op.status if op else "skipped"}


@app.task(base=ProTask)
def dispatch_due_connectors(**kwargs):
    """Queue the scheduled discoveries and syncs whose time has come."""
    queued = services.dispatch_due()
    return {"queued": [op.id for op in queued]}


@app.task(base=ProTask)
def purge_jira_push_errors(**kwargs):
    """
    Delete the Jira push errors not seen for JIRA_ERROR_RETENTION_DAYS (owner decision 2026-12-02: 30 days), by
    ``timestamp``, which every repeat of the error refreshes, in batches of JIRA_ERROR_PURGE_BATCH. Idempotent;
    ProTask skips it in read-only mode. Returns the number of rows deleted.
    """
    from dojo.pro.connectors.models import JiraPushError  # noqa: PLC0415 -- lazy import, app registry

    cutoff = timezone.now() - timedelta(days=JIRA_ERROR_RETENTION_DAYS)
    stale = JiraPushError.objects.filter(timestamp__lt=cutoff)
    deleted = 0
    while True:
        ids = list(stale.order_by().values_list("id", flat=True)[:JIRA_ERROR_PURGE_BATCH])
        if not ids:
            break
        # One DELETE that checks the cutoff again, so a repeat recorded since the SELECT keeps its refreshed row.
        # _raw_delete as dojo/auditlog/services.py does: QuerySet.delete() would first collect the rows with a SELECT
        # of its own (global delete signal receivers exist) and then delete by those ids alone. The model has no
        # reverse relations or delete receivers of its own, so the collector has nothing else to do.
        batch = JiraPushError.objects.filter(id__in=ids, timestamp__lt=cutoff)
        deleted += int(batch._raw_delete(batch.db))
    logger.info("Purged %s Jira push errors not seen for %s days", deleted, JIRA_ERROR_RETENTION_DAYS)
    return deleted


@app.task(base=ProTask)
def close_remapped_findings(finding_ids, user_id, record_id, **kwargs):
    """Close active findings of tests remapped via Start Fresh."""
    import crum  # noqa: PLC0415
    from django.utils import timezone  # noqa: PLC0415
    from django.utils.translation import gettext as _  # noqa: PLC0415

    from dojo.finding.helper import close_finding  # noqa: PLC0415
    from dojo.models import Dojo_User, Finding  # noqa: PLC0415
    from dojo.pro.connectors.models import UpstreamRecord  # noqa: PLC0415
    from dojo.pro.connectors.services import spec_for  # noqa: PLC0415
    from dojo.pro.diagnostics.constants import Source, Status  # noqa: PLC0415
    from dojo.pro.diagnostics.services import record_event  # noqa: PLC0415

    try:
        user = Dojo_User.objects.get(pk=user_id)
        record = UpstreamRecord.objects.select_related("connector", "product").get(pk=record_id)
    except Exception:
        logger.warning("close_remapped_findings: user %s or record %s not found", user_id, record_id)
        return {"closed": 0}

    spec = spec_for(record.connector)
    note = _('Closed by Start Fresh: the %(tool)s record "%(record)s" was remapped to %(asset)s.') % {
        "tool": spec.display_name if spec else record.connector.connector_key,
        "record": record.display_name,
        "asset": record.product.name if record.product else "",
    }
    now = timezone.now()
    closed_count = 0

    with crum.impersonate(user):
        for fid in finding_ids:
            try:
                finding = Finding.objects.get(pk=fid)
                if finding.active and is_live(finding):  # an archived finding keeps its state (P3 3.7)
                    close_finding(
                        finding=finding,
                        user=user,
                        is_mitigated=True,
                        mitigated=now,
                        mitigated_by=user,
                        false_p=False,
                        out_of_scope=False,
                        duplicate=False,
                        note_entry=note,
                    )
                    closed_count += 1
            except Exception as exc:
                logger.warning("close_remapped_findings: failed to close finding %s: %s", fid, exc)

    summary = (f'Closed {closed_count} finding(s) by Start Fresh: the record "{record.display_name}" '
               f'was remapped to {record.product.name if record.product else ""}')
    record_event(
        source=Source.CONNECTOR,
        operation="remap",
        status=Status.SUCCESS,
        summary=summary,
        actor=user,
        product=record.product,
        related_object=record,
        config_label=record.connector.label,
        config_id=record.connector.id,
    )
    return {"closed": closed_count}


# --------------------------------------------------------------------------------------------------
# Downstream ticketing. Every vendor call runs here, serially per connector (services_downstream.push).
# --------------------------------------------------------------------------------------------------

DOWNSTREAM_MAX_RETRIES = 5
# Waiting for the creation budget or another worker's lock is expected: it never becomes an error row.
DOWNSTREAM_MAX_WAITS = 100


class _Wait(Exception):  # noqa: N818 -- a signal to the task, not an error

    def __init__(self, countdown: int, limit: int):
        super().__init__(countdown)
        self.countdown = countdown
        self.limit = limit


def _push_one(task, finding, mapping=None, *, manual=False, reason="change"):
    from dojo.pro.connectors import services_downstream  # noqa: PLC0415
    from dojo.pro.connectors.integrators.base import RetryLater, VendorError  # noqa: PLC0415

    try:
        if manual:
            if not services_downstream.downstream_enabled():
                return "disabled"
            return services_downstream.push(finding, mapping)["operation"]
        return services_downstream.auto_push(finding, reason=reason)
    except VendorError as exc:
        return f"error:{exc.code}"
    except RetryLater as exc:
        retries = task.request.retries
        limit = DOWNSTREAM_MAX_WAITS if not exc.record else DOWNSTREAM_MAX_RETRIES
        if retries >= limit:
            if exc.record:
                target = mapping or (services_downstream.assignment_for(finding) or None)
                target = getattr(target, "mapping", target)
                if target is not None:
                    services_downstream.record_error(target, exc, finding=finding,
                                                     group=services_downstream.group_of(finding))
            return f"error:{exc.code}"
        # Retry-After or the rate limit's reset when GitHub gave one, else 60 s x 2^n
        raise _Wait(exc.countdown if exc.countdown is not None else 60 * 2 ** retries, limit) from exc


@app.task(base=ProTask, bind=True)
def push_downstream(self, finding_id, mapping_id=None, *, manual=False, reason="change", **kwargs):
    """Push one finding: ``manual`` to ``mapping_id`` (Push to Connector, the Triage Engine), else automatically."""
    from dojo.models import Finding  # noqa: PLC0415
    from dojo.pro.connectors.models import IssueTrackerMapping  # noqa: PLC0415

    # An archived finding is not pushed (P3 3.7): its next change after the restore pushes it.
    finding = live(Finding.objects.select_related("test__engagement").filter(pk=finding_id)).first()
    mapping = IssueTrackerMapping.objects.select_related("connector").filter(pk=mapping_id).first() \
        if mapping_id else None
    if finding is None or (manual and mapping is None):
        return {"finding": finding_id, "result": "gone"}
    try:
        result = _push_one(self, finding, mapping, manual=manual, reason=reason)
    except _Wait as wait:
        raise self.retry(countdown=wait.countdown, max_retries=wait.limit) from None
    return {"finding": finding_id, "result": result}


@app.task(base=ProTask, bind=True)
def push_downstream_test(self, test_id, finding_ids, done=0, **kwargs):
    """After an import: push the test's findings one by one (one task per test, never one per finding)."""
    from dojo.models import Finding  # noqa: PLC0415

    ids = sorted(int(i) for i in finding_ids)
    results = {}
    for position, finding_id in enumerate(ids[done:], start=done):
        finding = live(Finding.objects.select_related("test__engagement").filter(pk=finding_id, test_id=test_id)).first()
        if finding is None:
            continue
        try:
            results[finding_id] = _push_one(self, finding)
        except _Wait as wait:
            # Resume with this finding after the countdown; the ones before it are done
            raise self.retry(args=(test_id, ids), kwargs={"done": position}, countdown=wait.countdown,
                             max_retries=wait.limit) from None
    return {"test": test_id, "results": results}


def _test_app_connection(services_downstream, connector) -> dict:
    from django.utils.translation import gettext as _  # noqa: PLC0415

    from dojo.pro.connectors.integrators.github import permission_text  # noqa: PLC0415

    repository = next((str((m.identifiers or {}).get("repository_name") or "").strip()
                       for m in connector.mappings.order_by("id") if (m.identifiers or {}).get("repository_name")), "")
    check = services_downstream.client_for(connector, repository=repository).check_app()
    if not check["missing"]:
        return {"ok": True, "login": check["login"]}
    message = _("Connected as %(login)s, but the installation does not grant %(permissions)s.") % {
        "login": check["login"], "permissions": permission_text(check["missing"])}
    if check["account_type"] == "User" and "organization_projects" in check["missing"]:
        message += " " + _("GitHub has no App permission for projects owned by a user account: use a Personal "
                           "Access Token for this connector.")
    return {"ok": False, "code": "app_permission_missing", "login": check["login"], "message": message}


@app.task(base=ProTask)
def test_downstream_connection(connector_id, **kwargs):
    """
    Pro's "Test connection": one authenticated GET as the token's user, or for a GitHub App its JWT-only checks (and
    a token scoped to the first mapping's repository), or for Amazon SNS STS GetCallerIdentity; the result is stored
    on the connector.
    """
    from django.utils import timezone  # noqa: PLC0415

    from dojo.pro.connectors import services_downstream  # noqa: PLC0415
    from dojo.pro.connectors.integrators.base import RetryLater, VendorError  # noqa: PLC0415
    from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415

    connector = DownstreamConnector.objects.filter(pk=connector_id).first()
    if connector is None:
        return None
    from dojo.pro.connectors.downstream_registry import integrator_for  # noqa: PLC0415

    spec = integrator_for(connector)
    try:
        if spec is not None and spec.accepts_messages:
            # Amazon SNS: STS GetCallerIdentity in the Location's region checks the key without publishing anything
            client = services_downstream.client_for(connector)
            result = {"ok": True, "login": client.caller_identity(connector.location)}
        elif connector.uses_app:
            result = _test_app_connection(services_downstream, connector)
        else:
            result = {"ok": True, "login": services_downstream.client_for(connector).token_login()}
    except (VendorError, RetryLater) as exc:
        result = {"ok": False, "code": exc.code, "message": str(exc.message)}
    result["at"] = timezone.now().isoformat()
    details = dict(connector.vendor_details or {})
    details["last_test"] = result
    DownstreamConnector.objects.filter(pk=connector_id).update(vendor_details=details)
    return result
