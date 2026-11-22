from django.apps import AppConfig


class AiGuardrailsConfig(AppConfig):
    name = "dojo.pro.ai_guardrails"
    label = "pro_ai_guardrails"
    verbose_name = "Pro: AI Guardrails"

    def ready(self):
        from dojo.pro.ai_guardrails import admin  # noqa: F401, PLC0415 -- registers the admin
