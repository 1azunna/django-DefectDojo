"""Insights filter bar validation and the estimates form."""
from functools import cached_property

from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.pro.hierarchy.queries import ChildAssetsUnavailableError, child_asset_ids
from dojo.pro.insights.constants import DATE_RANGES, MAX_FILTER_IDS, MAX_TAG_LENGTH, MAX_TAGS
from dojo.pro.insights.models import InsightsSettings
from dojo.pro.insights.queries import InsightFilters, authorized_product_types, authorized_products

FILTER_PARAMS = ("date_range", "product_types", "products", "tags", "include_child_assets")


def _joined(query_dict, name) -> str:
    """Accept both Pro's comma-separated form and repeated parameters (?products=1&products=2)."""
    return ",".join(value for value in query_dict.getlist(name) if value is not None)


def _split(value: str) -> list[str]:
    return [part.strip() for part in (value or "").split(",") if part.strip()]


class InsightsFilterForm(forms.Form):

    """
    Validates the Insights filter bar against what ``user`` may see. Invalid input is an error (the JSON
    endpoints answer 400, the pages show the error), never a silent widening or a 500.
    """

    date_range = forms.CharField(required=False)
    product_types = forms.CharField(required=False)
    products = forms.CharField(required=False)
    tags = forms.CharField(required=False)
    include_child_assets = forms.CharField(required=False)

    def __init__(self, query_dict, *, user):
        self.user = user
        super().__init__({name: _joined(query_dict, name) for name in FILTER_PARAMS})

    def clean_date_range(self):
        value = (self.cleaned_data.get("date_range") or "").strip()
        if not value:
            return None
        try:
            days = int(value)
        except ValueError:
            days = None
        if days not in DATE_RANGES:
            raise forms.ValidationError(_("Select a valid date range."))
        return days

    def _clean_ids(self, name, authorized_qs, label):
        parts = _split(self.cleaned_data.get(name))
        if len(parts) > MAX_FILTER_IDS:
            raise forms.ValidationError(_("Select at most %(n)d %(label)s.") % {"n": MAX_FILTER_IDS, "label": label})
        try:
            ids = sorted({int(part) for part in parts})
        except ValueError:
            raise forms.ValidationError(_("Enter a comma-separated list of ids.")) from None
        if ids:
            known = set(authorized_qs.filter(id__in=ids).values_list("id", flat=True))
            if known != set(ids):
                # The same message for "does not exist" and "not yours": ids are not an oracle.
                raise forms.ValidationError(_("Select valid %(label)s.") % {"label": label})
        return tuple(ids)

    def clean_product_types(self):
        return self._clean_ids("product_types", authorized_product_types(self.user), _("organizations"))

    def clean_products(self):
        return self._clean_ids("products", authorized_products(self.user), _("assets"))

    def clean_tags(self):
        tags = list(dict.fromkeys(_split(self.cleaned_data.get("tags"))))
        if len(tags) > MAX_TAGS:
            raise forms.ValidationError(_("Enter at most %(n)d tags.") % {"n": MAX_TAGS})
        if any(len(tag) > MAX_TAG_LENGTH for tag in tags):
            raise forms.ValidationError(_("Tags are at most %(n)d characters.") % {"n": MAX_TAG_LENGTH})
        return tuple(tags)

    def clean_include_child_assets(self):
        value = (self.cleaned_data.get("include_child_assets") or "").split(",")[-1].strip().lower()
        if value in {"", "false", "0", "off"}:
            return False
        if value in {"true", "1", "on"}:
            return True
        raise forms.ValidationError(_("Enter true or false."))

    @cached_property
    def filters(self) -> InsightFilters:
        """
        The validated filters, resolved once per form (so once per request): the child-asset walk, and whether its
        numbers are unavailable, are read here and reused by every later access.
        """
        if not self.is_valid():
            msg = "InsightsFilterForm.filters read before a successful validation"
            raise ValueError(msg)
        data = self.cleaned_data
        include = bool(data["include_child_assets"])
        children, unavailable, code = (), "", ""
        if include and data["products"]:
            try:
                children = child_asset_ids(self.user, data["products"])
            except ChildAssetsUnavailableError as error:
                unavailable, code = str(error.detail), error.code
        return InsightFilters(date_range=data["date_range"], product_type_ids=data["product_types"],
                              product_ids=data["products"], tags=data["tags"], include_child_assets=include,
                              child_product_ids=children, child_assets_unavailable=unavailable,
                              child_assets_unavailable_code=code)

    def error_list(self) -> list[str]:
        return [f"{name.replace('_', ' ').title()}: {message}"
                for name, messages in self.errors.items() for message in messages]


class InsightsSettingsForm(forms.ModelForm):
    class Meta:
        model = InsightsSettings
        fields = ("minutes_saved_per_finding", "cost_saved_per_finding", "currency_symbol")
        widgets = {
            "minutes_saved_per_finding": forms.NumberInput(attrs={"class": "dd-input", "min": 0, "max": 1440}),
            "cost_saved_per_finding": forms.NumberInput(attrs={"class": "dd-input", "min": 0, "step": "0.01"}),
            "currency_symbol": forms.TextInput(attrs={"class": "dd-input", "maxlength": 8}),
        }
