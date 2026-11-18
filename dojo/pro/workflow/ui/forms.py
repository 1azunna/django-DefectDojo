from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.pro.workflow.models import MitigationPolicy


class MitigationPolicyForm(forms.ModelForm):
    class Meta:
        model = MitigationPolicy
        fields = ("title", "description", "is_default")
        widgets = {
            "title": forms.TextInput(attrs={"class": "dd-input w-full"}),
            "description": forms.Textarea(attrs={"class": "dd-input w-full", "rows": 14}),
            "is_default": forms.CheckboxInput(attrs={"class": "dd-checkbox"}),
        }

    def clean_title(self):
        title = self.cleaned_data["title"].strip()
        if not title:
            raise forms.ValidationError(_("A title is required."))
        return title


class FindingMitigationPolicyForm(forms.Form):
    policy = forms.ModelChoiceField(queryset=MitigationPolicy.objects.order_by("title"), required=False,
                                    label=_("Mitigation Policy"), empty_label=_("No Mitigation Policy"))
