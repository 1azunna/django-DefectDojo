from django.apps import AppConfig


class RbacConfig(AppConfig):
    name = "dojo.pro.rbac"
    label = "pro_rbac"
    verbose_name = "Pro: RBAC"

    # R1a: shadow.install() is callable (tests use it) but is not called from ready(); R1b installs it here when
    # dojo.pro.rbac.enabled(). This app stays last among the dojo.pro apps so that, once it does, every other ready()
    # has run first.
