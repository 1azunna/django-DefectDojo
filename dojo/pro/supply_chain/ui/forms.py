"""Forms of the Supply Chain Security pages."""
from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.archived import live
from dojo.pro.supply_chain import licenses
from dojo.pro.supply_chain.constants import ECOSYSTEMS, MAX_LICENSE_ENTRIES
from dojo.pro.supply_chain.models import LicensePolicy, SupplyChainSettings
from dojo.product.queries import get_authorized_products

CHOICE_ERRORS = {"invalid_choice": _("Choose one of the listed options; that one is not available to you.")}


class SettingsForm(forms.ModelForm):
    ecosystems = forms.MultipleChoiceField(choices=[(e, e) for e in ECOSYSTEMS], required=False,
                                           widget=forms.CheckboxSelectMultiple, label=_("Ecosystems"))

    class Meta:
        model = SupplyChainSettings
        fields = ("enabled", "ecosystems")


class LicenseListField(forms.CharField):

    """Licence identifiers separated by commas, spaces or new lines."""

    def to_python(self, value):
        text = super().to_python(value) or ""
        return [part for part in text.replace(",", " ").split() if part]

    def clean(self, value):
        return list(dict.fromkeys(super().clean(value)))

    def validate(self, value):
        super().validate(value)
        if len(value) > MAX_LICENSE_ENTRIES:
            raise forms.ValidationError(_("List at most %(max)s licenses.") % {"max": MAX_LICENSE_ENTRIES})
        bad = [entry for entry in value if len(entry) > 100 or not licenses.valid_entry(entry)]
        if bad:
            raise forms.ValidationError(_("Not a license identifier: %(entries)s") % {"entries": ", ".join(bad[:5])})

    def prepare_value(self, value):
        return ", ".join(value) if isinstance(value, list | tuple) else value


def editable_assets(user):
    return live(get_authorized_products(Permissions.Product_Edit, user)).order_by("name", "id")


class LicensePolicyForm(forms.ModelForm):

    """
    New / Edit License Policy. The assets offered are those the user may edit, so an asset the user cannot change is an
    invalid choice; the default (no asset) is a superuser's.
    """

    denied_licenses = LicenseListField(required=False, label=_("Denied Licenses"))
    review_licenses = LicenseListField(required=False, label=_("Review Licenses"))
    allowed_licenses = LicenseListField(required=False, label=_("Allowed Licenses"))

    class Meta:
        model = LicensePolicy
        fields = ("name", "product", "enabled", "denied_licenses", "review_licenses", "allowed_licenses",
                  "flag_unknown", "denied_severity", "review_severity")

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.fields["product"].queryset = editable_assets(user)
        self.fields["product"].error_messages.update(CHOICE_ERRORS)

    def clean(self):
        cleaned = super().clean()
        product = cleaned.get("product")
        if "product" not in self.errors:
            if product is None and not self.user.is_superuser:
                self.add_error("product", _("Only a superuser can create or change the default license policy."))
            others = LicensePolicy.objects.filter(product=product)
            if self.instance.pk:
                others = others.exclude(pk=self.instance.pk)
            if others.exists():
                self.add_error("product", _("This asset already has a license policy.") if product
                               else _("A default license policy already exists."))
        return cleaned
