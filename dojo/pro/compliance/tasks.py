"""
Celery tasks of the compliance app: the hourly Scan Cadence evaluation (beat) and its targeted re-evaluations, and the
hourly CRA Article 14 deadline alerts (beat).
"""
import logging

from django.utils import timezone

from dojo.celery import app
from dojo.pro.diagnostics.constants import Source, Status, Trigger
from dojo.pro.diagnostics.services import record_event
from dojo.pro.read_only import ProTask

logger = logging.getLogger(__name__)

OPERATION = "scan_cadence.evaluate"


def run_evaluation(evaluate, *, trigger, detail):
    """Run one evaluation and leave one Diagnostics event with its counts (a failure is recorded, then raised)."""
    from dojo.pro.compliance import services  # noqa: PLC0415 -- app registry

    started_at = timezone.now()
    try:
        counts = evaluate(started_at)
    except Exception as error:
        record_event(source=Source.SCHEDULING, operation=OPERATION, status=Status.FAILED, trigger=trigger,
                     summary=f"Scan cadence evaluation failed: {type(error).__name__}", detail=detail,
                     started_at=started_at)
        raise
    record_event(source=Source.SCHEDULING, operation=OPERATION, status=Status.SUCCESS, trigger=trigger,
                 summary=services.summarize(counts), detail={**detail, **{str(k): v for k, v in counts.items()}},
                 started_at=started_at)
    return dict(counts)


@app.task(base=ProTask)
def evaluate_scan_cadence(**kwargs):
    """Every enabled policy (hourly beat entry ``pro-scan-cadence-evaluate-hourly``)."""
    from dojo.pro.compliance.services import evaluate_all  # noqa: PLC0415 -- app registry

    return run_evaluation(evaluate_all, trigger=Trigger.SCHEDULED, detail={"scope": "all"})


@app.task(base=ProTask)
def evaluate_scan_cadence_for_product(product_id, **kwargs):
    """One asset against every enabled policy: dispatched by the post-import hook (nothing, not even an event, without one)."""
    from dojo.pro.compliance.models import ScanCadencePolicy  # noqa: PLC0415 -- app registry
    from dojo.pro.compliance.services import evaluate_product  # noqa: PLC0415

    if not ScanCadencePolicy.objects.filter(enabled=True).exists():
        return None  # every import dispatches this task: no Diagnostics event per import while no policy is enabled
    return run_evaluation(lambda now: evaluate_product(product_id, now), trigger=Trigger.AUTO,
                          detail={"scope": "asset", "product_id": product_id})


@app.task(base=ProTask)
def evaluate_scan_cadence_policy(policy_id, **kwargs):
    """One policy, right after it was created or changed, so its statuses do not wait for the next hourly run."""
    from dojo.pro.compliance.models import ScanCadencePolicy  # noqa: PLC0415 -- app registry
    from dojo.pro.compliance.services import evaluate_policy  # noqa: PLC0415

    policy = ScanCadencePolicy.objects.filter(id=policy_id).prefetch_related("required_test_types").first()
    if policy is None:
        return None

    def evaluate(now):
        counts = evaluate_policy(policy, now)
        counts["policies"] += 1
        return counts

    return run_evaluation(evaluate, trigger=Trigger.UI, detail={"scope": "policy", "policy_id": policy_id})


@app.task(base=ProTask)
def send_cra_deadline_alerts(**kwargs):
    """
    CRA Article 14 deadline alerts (hourly beat entry ``pro-cra-deadline-alerts-hourly``): one alert per report stage
    12 hours before its deadline. A Diagnostics event only when an alert was sent or failed, not every quiet hour.
    """
    from dojo.pro.compliance.cra import send_deadline_alerts  # noqa: PLC0415 -- app registry

    started_at = timezone.now()
    counts = send_deadline_alerts(started_at)
    if counts["sent"] or counts["failed"]:
        record_event(source=Source.NOTIFICATION, operation="cra.deadline_alerts",
                     status=Status.FAILED if counts["failed"] else Status.SUCCESS, trigger=Trigger.SCHEDULED,
                     summary=f"CRA deadline alerts: {counts['sent']} sent, {counts['failed']} failed", detail=counts,
                     started_at=started_at)
    return counts
