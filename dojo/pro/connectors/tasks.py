"""
Celery tasks of the connectors app. Every call to an upstream tool runs here, never in a request.

Beat entry this app needs (CELERY_BEAT_SCHEDULE):
  pro-connectors-dispatch-due  dojo.pro.connectors.tasks.dispatch_due_connectors  timedelta(minutes=5)
"""
import logging

from dojo.celery import app
from dojo.pro.connectors import services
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
                if finding.active:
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
