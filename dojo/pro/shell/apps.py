from django.apps import AppConfig


class ShellConfig(AppConfig):
    name = "dojo.pro.shell"
    label = "pro_shell"
    verbose_name = "Pro: Shell"

    def ready(self):
        from django.contrib.auth.signals import user_logged_in  # noqa: PLC0415 -- app registry must be ready

        from dojo.pro.shell.signals import mark_landing_after_login  # noqa: PLC0415 -- app registry must be ready
        user_logged_in.connect(mark_landing_after_login, dispatch_uid="pro_shell_landing_after_login")

        # Form Configuration (P5 5.4): wrap the listed OSS form classes; no OSS form file is edited.
        from django.db.models.signals import post_delete, post_save  # noqa: PLC0415 -- app registry must be ready

        from dojo.pro.shell import form_config  # noqa: PLC0415 -- app registry must be ready
        from dojo.pro.shell.models import FormConfiguration  # noqa: PLC0415 -- app registry must be ready
        form_config.install()
        for signal in (post_save, post_delete):
            signal.connect(form_config.invalidate_cache, sender=FormConfiguration,
                           dispatch_uid=f"pro_shell_form_config_{signal is post_save}")
