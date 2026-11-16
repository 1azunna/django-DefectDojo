from dojo.celery import app
from dojo.pro.read_only import ProTask


@app.task(base=ProTask)
def apply_change_plan(plan_id, user_id, **kwargs):
    """The background half of a change plan's apply (``plans.execute``): returns the plan's new status."""
    from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- celery app import order

    plan = plans.execute(plan_id, user_id)
    return plan.status if plan is not None else None
