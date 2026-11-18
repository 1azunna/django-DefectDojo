from dojo.celery import app
from dojo.pro.read_only import ProTask


@app.task(base=ProTask)
def apply_change_plan(plan_id, user_id, **kwargs):
    """
    The background half of a change plan's apply (``plans.execute``): returns the plan's new status. Never raises: an
    unexpected error fails the plan (the detail is logged), and a plan no longer applying is left as it is.
    """
    from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- celery app import order

    plan = plans.execute(plan_id, user_id)
    return plan.status if plan is not None else None


@app.task(base=ProTask)
def fail_stalled_change_plans(**kwargs):
    """Beat: fail the change plans applying for longer than plans.APPLY_STALL_MINUTES (``plans.fail_stalled``)."""
    from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- celery app import order

    return plans.fail_stalled()


@app.task(base=ProTask)
def run_hierarchy_checks(run_id, **kwargs):
    """
    A queued run of the hierarchy suggestion checks (Check Now): ``checks.run``, bounded and isolated per Organization
    and per connector. Returns the run's status. Never raises: an unexpected error fails the run.
    """
    from dojo.pro.hierarchy import checks  # noqa: PLC0415 -- celery app import order

    run = checks.run(run_id)
    return run.status if run is not None else None


@app.task(base=ProTask)
def sweep_hierarchy_checks(**kwargs):
    """Beat (nightly): fail stalled runs, then run every check over the whole instance (``checks.run``)."""
    from dojo.pro.hierarchy import checks  # noqa: PLC0415 -- celery app import order
    from dojo.pro.hierarchy.models import CheckRunTrigger, HierarchyCheckRun, ScopeType  # noqa: PLC0415 -- app registry

    checks.fail_stalled_runs()
    run = HierarchyCheckRun.objects.create(scope_type=ScopeType.INSTANCE, trigger=CheckRunTrigger.NIGHTLY)
    return checks.run(run.id).status


@app.task(base=ProTask)
def run_archive(record_id, **kwargs):
    """The background half of a large archive or restore (``archive.run``): one claimed run per archive."""
    from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- celery app import order

    return archive.run(record_id)


@app.task(base=ProTask)
def resume_archives(**kwargs):
    """Beat: queue again the archives still archiving or restoring whose run is not held or has stalled."""
    from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- celery app import order

    return archive.resume()


@app.task(base=ProTask)
def catch_up_restored(product_ids, **kwargs):
    """After a restore: rescore, re-apply risk-based SLAs, regroup and refresh edge suggestions (``archive.catch_up``)."""
    from dojo.pro.hierarchy import archive  # noqa: PLC0415 -- celery app import order

    return archive.catch_up(product_ids)
