from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.system_settings.models import System_Settings


class PasswordPolicyForm(forms.ModelForm):

    """The password policy upstream's validators enforce (fields of System_Settings)."""

    class Meta:
        model = System_Settings
        fields = (
            "minimum_password_length",
            "maximum_password_length",
            "number_character_required",
            "special_character_required",
            "lowercase_character_required",
            "uppercase_character_required",
            "non_common_password_required",
        )
        widgets = {
            "minimum_password_length": forms.NumberInput(attrs={"class": "dd-input", "min": 9, "max": 48}),
            "maximum_password_length": forms.NumberInput(attrs={"class": "dd-input", "min": 9, "max": 48}),
            "number_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "special_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "lowercase_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "uppercase_character_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
            "non_common_password_required": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
        }

    LENGTH_FIELDS = ("minimum_password_length", "maximum_password_length")

    def length_fields(self):
        return [self[name] for name in self.LENGTH_FIELDS]

    def rule_fields(self):
        return [self[name] for name in self.Meta.fields if name not in self.LENGTH_FIELDS]

    def clean(self):
        cleaned = super().clean()
        minimum, maximum = cleaned.get("minimum_password_length"), cleaned.get("maximum_password_length")
        if minimum is not None and maximum is not None and minimum > maximum:
            self.add_error("maximum_password_length", _("The maximum length must be at least the minimum length."))
        return cleaned
