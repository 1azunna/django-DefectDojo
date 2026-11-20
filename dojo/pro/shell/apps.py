from django.apps import AppConfig


class ShellConfig(AppConfig):
    name = "dojo.pro.shell"
    label = "pro_shell"
    verbose_name = "Pro: Shell"

    def ready(self):
        from django.contrib.auth.signals import user_logged_in  # noqa: PLC0415 -- app registry must be ready

        from dojo.pro.shell.signals import mark_landing_after_login  # noqa: PLC0415 -- app registry must be ready
        user_logged_in.connect(mark_landing_after_login, dispatch_uid="pro_shell_landing_after_login")
