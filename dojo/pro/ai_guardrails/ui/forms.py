from django import forms
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy

from dojo.models import Dojo_User
from dojo.pro.ai_guardrails.constants import (
    COMMAND_MAX_LENGTH,
    DETECTOR_CHOICES,
    MAX_COMMANDS,
    MAX_POLICIES,
    Kind,
    Target,
)
from dojo.pro.ai_guardrails.models import GuardrailPolicy, GuardrailSettings
from dojo.pro.rules.conditions import ConditionError, check_regex


class PolicyForm(forms.ModelForm):
    detectors = forms.MultipleChoiceField(label=gettext_lazy("Detectors"), choices=DETECTOR_CHOICES, required=False,
                                          widget=forms.CheckboxSelectMultiple)
    commands = forms.CharField(label=gettext_lazy("Commands"), required=False, widget=forms.Textarea(attrs={"rows": 5}),
                               help_text=GuardrailPolicy._meta.get_field("commands").help_text)
    targets = forms.MultipleChoiceField(label=gettext_lazy("Targets"), choices=Target.choices, required=False,
                                        widget=forms.CheckboxSelectMultiple, help_text=gettext_lazy(
                                            "What the policy reads. A Command Blocklist reads shell commands only."))
    users = forms.ModelMultipleChoiceField(label=gettext_lazy("Users"), required=False,
                                           queryset=Dojo_User.objects.filter(is_active=True).order_by("username"),
                                           help_text=GuardrailPolicy._meta.get_field("users").help_text)

    class Meta:
        model = GuardrailPolicy
        fields = ("name", "enabled", "order", "kind", "pattern", "detectors", "commands", "targets", "action",
                  "message", "users")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if self.instance.pk and not self.is_bound:
            self.initial["commands"] = "\n".join(self.instance.commands)

    def clean_commands(self):
        lines = [" ".join(line.split()) for line in self.cleaned_data.get("commands", "").splitlines()]
        commands = [line for line in lines if line]
        if len(commands) > MAX_COMMANDS:
            raise forms.ValidationError(_("At most %(n)s commands.") % {"n": MAX_COMMANDS})
        if any(len(command) > COMMAND_MAX_LENGTH for command in commands):
            raise forms.ValidationError(_("Each command is at most %(n)s characters.") % {"n": COMMAND_MAX_LENGTH})
        return commands

    def clean(self):
        cleaned = super().clean()
        kind = cleaned.get("kind")
        if not self.instance.pk and GuardrailPolicy.objects.count() >= MAX_POLICIES:
            raise forms.ValidationError(_("At most %(n)s policies. Delete one first.") % {"n": MAX_POLICIES})
        if kind == Kind.PATTERN:
            try:
                check_regex(cleaned.get("pattern", ""))
            except ConditionError as error:
                self.add_error("pattern", str(error))
        else:
            cleaned["pattern"] = ""
        if kind == Kind.SECRETS:
            if not cleaned.get("detectors"):
                self.add_error("detectors", _("Choose at least one detector."))
        else:
            cleaned["detectors"] = []
        if kind == Kind.COMMANDS:
            if not cleaned.get("commands"):
                self.add_error("commands", _("Enter at least one command."))
            cleaned["targets"] = []
        else:
            cleaned["commands"] = []
            if not cleaned.get("targets"):
                self.add_error("targets", _("Choose at least one target."))
        return cleaned


class SettingsForm(forms.ModelForm):
    class Meta:
        model = GuardrailSettings
        fields = ("record_excerpts",)
