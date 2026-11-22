"""
AI Guardrails side tables. Nothing here changes an OSS or another Pro app's table:

``GuardrailSettings``  singleton: whether matched events keep a redacted excerpt.
``GuardrailPolicy``    one check the Claude Code hook runs (Pro's rule): what it looks for, where, and what it does.
``PromptEvent``        one hook event a policy matched: a keyed hash and a redacted excerpt, never the full text.
"""
from django.db import models
from django.utils.translation import gettext_lazy as _

from dojo.pro.ai_guardrails.constants import (
    AGENT_CLAUDE_CODE,
    EXCERPT_MAX_CHARS,
    MESSAGE_MAX_LENGTH,
    NAME_MAX_LENGTH,
    Action,
    Event,
    Kind,
    Target,
)


class GuardrailSettings(models.Model):
    record_excerpts = models.BooleanField(_("Record Excerpts"), default=True, help_text=_(
        "Keep the first 500 characters of a matched prompt or tool call, with secrets replaced by [REDACTED]. When "
        "off, only the hash, the policy and the decision are kept."))
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        verbose_name = _("AI guardrails settings")
        verbose_name_plural = _("AI guardrails settings")

    def __str__(self):
        return f"AI guardrails (excerpts {'on' if self.record_excerpts else 'off'})"

    @classmethod
    def load(cls):
        """The singleton, unsaved when it was never configured (GET handlers must not write)."""
        return cls.objects.order_by("id").first() or cls(record_excerpts=True)


class GuardrailPolicy(models.Model):
    name = models.CharField(_("Name"), max_length=200)
    enabled = models.BooleanField(_("Enabled"), default=True)
    order = models.PositiveIntegerField(_("Order"), default=100, help_text=_(
        "Lower numbers are checked first. The first Block decides; otherwise a Warn beats a Log."))
    kind = models.CharField(_("Looks For"), max_length=20, choices=Kind.choices, default=Kind.PATTERN)
    pattern = models.CharField(_("Pattern"), max_length=200, blank=True, help_text=_(
        "A regular expression, matched case-insensitively."))
    detectors = models.JSONField(_("Detectors"), default=list, blank=True)
    commands = models.JSONField(_("Commands"), default=list, blank=True, help_text=_(
        'One command per line. * matches any text, so "git push * --force*" matches every force push.'))
    targets = models.JSONField(_("Targets"), default=list, blank=True)
    action = models.CharField(_("Action"), max_length=10, choices=Action.choices, default=Action.LOG)
    message = models.CharField(_("Message"), max_length=MESSAGE_MAX_LENGTH, blank=True, help_text=_(
        "Shown to the developer and to Claude when the policy blocks or warns."))
    users = models.ManyToManyField("dojo.Dojo_User", blank=True, related_name="+", help_text=_(
        "Leave empty to apply the policy to every user."))
    created_by = models.ForeignKey("dojo.Dojo_User", null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created = models.DateTimeField(auto_now_add=True)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("order", "id")
        verbose_name = _("guardrail policy")
        verbose_name_plural = _("guardrail policies")

    def __str__(self):
        return self.name


class PromptEvent(models.Model):
    occurred_at = models.DateTimeField(db_index=True)
    user = models.ForeignKey("dojo.Dojo_User", null=True, on_delete=models.SET_NULL, related_name="+")
    agent = models.CharField(max_length=30, default=AGENT_CLAUDE_CODE)
    event = models.CharField(max_length=30, choices=Event.choices)
    target = models.CharField(max_length=20, choices=Target.choices)
    tool_name = models.CharField(max_length=NAME_MAX_LENGTH, blank=True)
    session_id = models.CharField(max_length=NAME_MAX_LENGTH, blank=True)
    decision = models.CharField(max_length=10, choices=Action.choices)
    policy = models.ForeignKey(GuardrailPolicy, null=True, on_delete=models.SET_NULL, related_name="+")
    policy_name = models.CharField(max_length=200)
    content_hash = models.CharField(max_length=64)
    excerpt = models.CharField(max_length=EXCERPT_MAX_CHARS, blank=True)

    class Meta:
        indexes = [models.Index(fields=["user", "occurred_at"])]
        verbose_name = _("prompt event")
        verbose_name_plural = _("prompt events")

    def __str__(self):
        return f"{self.event} {self.decision} ({self.policy_name})"
