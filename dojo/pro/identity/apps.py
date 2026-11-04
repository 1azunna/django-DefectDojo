from django.apps import AppConfig


class IdentityConfig(AppConfig):
    name = "dojo.pro.identity"
    label = "pro_identity"
    verbose_name = "Pro: Identity"

    def ready(self):
        from dojo.pro.identity import signals  # noqa: F401, PLC0415 -- connects the receivers
