from django.conf import settings


def enabled():
    """True when ``DD_PRO_RBAC_ENABLED`` was set at start-up (``settings.PRO_RBAC_ENABLED``)."""
    return bool(getattr(settings, "PRO_RBAC_ENABLED", False))
