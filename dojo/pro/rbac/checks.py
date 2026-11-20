"""
``pro_rbac.E002``: RBAC is on and the switch-over has not run, so only superusers have object access.

It is a deployment check (``manage.py check --deploy``). As an ordinary check it would stop the initializer, which runs
the system checks before it migrates and then runs ``pro_rbac_switch_over``, and the uwsgi and Celery entrypoints,
which run ``manage.py check`` before starting, so the condition it reports could never be cleared. Running processes
show it to superusers as a banner (``banner``).
"""
from django.core import checks
from django.db import DatabaseError

from dojo.pro.rbac import mode

RUN_SWITCH_OVER = "Run `python manage.py pro_rbac_switch_over` (the initializer runs it after migrate)."


def switched_over():
    from dojo.pro.rbac.models import RbacState  # noqa: PLC0415 -- lazy import, checks load before models are ready

    return RbacState.objects.exists()


def pending_switch_over():
    """True when RBAC is on and the switch-over has not run; False when it has, when RBAC is off or before migrate."""
    if not mode.enabled():
        return False
    try:
        return not switched_over()
    except DatabaseError:
        # pro_rbac's tables are not migrated yet: nothing to report until migrate has run.
        return False


@checks.register(deploy=True)
def check_switched_over(app_configs=None, **kwargs):
    if not pending_switch_over():
        return []
    return [checks.Error(
        "DD_PRO_RBAC_ENABLED is set but the RBAC switch-over has not run, so only superusers have object access.",
        hint=RUN_SWITCH_OVER,
        id="pro_rbac.E002",
    )]


def banner(request):
    """The superuser banner for the same condition (``dojo.pro.shell.banners``)."""
    user = getattr(request, "user", None)
    if not getattr(user, "is_superuser", False) or not pending_switch_over():
        return None
    return {
        "source": "pro_rbac",
        "style": "danger",
        "message": "RBAC mode is on but the switch-over has not run: only superusers have object access. "
                   + RUN_SWITCH_OVER,
    }
