import logging

from django.apps import AppConfig
from django.conf import settings

logger = logging.getLogger(__name__)


class RbacConfig(AppConfig):
    name = "dojo.pro.rbac"
    label = "pro_rbac"
    verbose_name = "Pro: RBAC"

    def ready(self):
        from dojo.pro.rbac import checks  # noqa: F401, PLC0415 -- registers pro_rbac.E001 and E002

        # Read once, at start-up (owner decision): unset installs nothing, so authorization is OSS exactly. This app is
        # the last of the dojo.pro apps, so every other ready() has bound the OSS functions by now. Never any database
        # work here: the switch-over runs from the initializer or by hand (pro_rbac_switch_over).
        if settings.PRO_RBAC_ENABLED:
            self.enable()
        else:
            logger.info("pro_rbac: RBAC mode is off (OSS authorization)")

    @staticmethod
    def enable():
        from dojo.pro.rbac import checks, shadow, view_as  # noqa: PLC0415 -- lazy import, app registry
        from dojo.pro.shell import banners  # noqa: PLC0415 -- lazy import, app registry

        shadow.install()
        banners.register(checks.banner)
        view_as.install()
        logger.info("pro_rbac: RBAC mode is on (DD_PRO_RBAC_ENABLED)")
