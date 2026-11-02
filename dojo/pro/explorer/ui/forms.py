"""Forms of the explorer pages."""
from decimal import Decimal

from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.models import Product
from dojo.pro.explorer.constants import PRIORITY_FIELD_HELP

UNCHANGED = ""
BOOLEAN_CHOICES = ((UNCHANGED, _("Leave unchanged")), ("true", _("Yes")), ("false", _("No")))


class PriorityDataForm(forms.Form):

    """Needs Attention bulk action "Set priority data": a blank field leaves every selected asset unchanged."""

    products = forms.TypedMultipleChoiceField(coerce=int, choices=(), error_messages={
        "required": _("Select at least one asset.")})
    business_criticality = forms.ChoiceField(
        required=False, label=_("Business Criticality"), help_text=PRIORITY_FIELD_HELP["business_criticality"],
        choices=((UNCHANGED, _("Leave unchanged")), *Product.BUSINESS_CRITICALITY_CHOICES))
    user_records = forms.IntegerField(required=False, min_value=0, max_value=2147483647, label=_("User Records"),
                                      help_text=PRIORITY_FIELD_HELP["user_records"])
    revenue = forms.DecimalField(required=False, min_value=Decimal("0.00"), max_digits=15, decimal_places=2,
                                 label=_("Revenue"), help_text=PRIORITY_FIELD_HELP["revenue"])
    external_audience = forms.ChoiceField(required=False, choices=BOOLEAN_CHOICES, label=_("External Audience"),
                                          help_text=PRIORITY_FIELD_HELP["external_audience"])
    internet_accessible = forms.ChoiceField(required=False, choices=BOOLEAN_CHOICES, label=_("Internet Accessible"),
                                            help_text=PRIORITY_FIELD_HELP["internet_accessible"])

    def __init__(self, *args, product_ids=(), **kwargs):
        super().__init__(*args, **kwargs)
        # Only assets the user can view are valid choices; edit rights are checked per asset by the view.
        self.fields["products"].choices = [(pk, pk) for pk in product_ids]

    def clean(self):
        cleaned = super().clean()
        if not self.errors and not self.values():
            raise forms.ValidationError(_("Choose at least one value to set."))
        return cleaned

    def values(self):
        """The fields to write, with Python values (blank fields are left out)."""
        data = self.cleaned_data
        values = {}
        if data.get("business_criticality"):
            values["business_criticality"] = data["business_criticality"]
        for field in ("user_records", "revenue"):
            if data.get(field) is not None:
                values[field] = data[field]
        for field in ("external_audience", "internet_accessible"):
            if data.get(field) in {"true", "false"}:
                values[field] = data[field] == "true"
        return values
