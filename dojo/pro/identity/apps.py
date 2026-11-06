import warnings

from django.apps import AppConfig


class IdentityConfig(AppConfig):
    name = "dojo.pro.identity"
    label = "pro_identity"
    verbose_name = "Pro: Identity"

    def ready(self):
        # social_django's ready() (listed after this app) imports social_core.store, whose python3-openid dependency
        # imports defusedxml.cElementTree, deprecated and warning on import. Under PYTHONWARNINGS=error (the dev
        # compose files) that warning stops Django from starting, so the module is imported once here, with only
        # that warning ignored; later imports reuse it.
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", message=r"defusedxml\.cElementTree is deprecated",
                                    category=DeprecationWarning)
            import openid.yadis.etxrd  # noqa: F401, PLC0415 -- see above

        from dojo.pro.identity import signals  # noqa: F401, PLC0415 -- connects the receivers
