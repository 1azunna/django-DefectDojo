"""The Universal Parser import form: a file and an authorized target (an engagement, or a test to reimport into)."""
from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.queries import get_authorized_engagements
from dojo.models import SEVERITY_CHOICES
from dojo.pro.archived import live
from dojo.test.queries import get_authorized_tests


class EngagementChoiceField(forms.ModelChoiceField):
    def label_from_instance(self, obj):
        return f"{obj.product.name} / {obj.name}"


class TestChoiceField(forms.ModelChoiceField):
    def label_from_instance(self, obj):
        return f"{obj.engagement.product.name} / {obj.engagement.name} / {obj}"


class UniversalParserImportForm(forms.Form):
    file = forms.FileField(label=_("Scan File"))
    engagement = EngagementChoiceField(queryset=None, required=False, label=_("Engagement"),
                                       help_text=_("Import into a new test of this engagement."))
    test = TestChoiceField(queryset=None, required=False, label=_("Test"),
                           help_text=_("Or reimport into an existing test of this scan type."))
    minimum_severity = forms.ChoiceField(choices=SEVERITY_CHOICES, initial="Info", label=_("Minimum Severity"))
    close_old_findings = forms.BooleanField(required=False, initial=True, label=_("Close Old Findings"),
                                            help_text=_("On reimport, close findings of the test that are not in "
                                                        "this file."))
    version = forms.CharField(required=False, max_length=100, label=_("Version"))

    def __init__(self, *args, parser, **kwargs):
        super().__init__(*args, **kwargs)
        # Both lists come from the import permission, through the current user (crum), like the OSS import form
        self.fields["engagement"].queryset = live(get_authorized_engagements(Permissions.Import_Scan_Result)).select_related(
            "product").order_by("product__name", "name")
        self.fields["test"].queryset = live(get_authorized_tests(Permissions.Import_Scan_Result)).filter(
            test_type_id=parser.test_type_id).select_related("engagement__product", "test_type").order_by("-id")
        for field in self.fields.values():
            widget = field.widget
            kind = getattr(widget, "input_type", "select")
            widget.attrs.setdefault("class", {"checkbox": "dd-checkbox", "select": "dd-select"}.get(kind, "dd-input"))

    def clean(self):
        cleaned = super().clean()
        if not self.errors and bool(cleaned.get("engagement")) == bool(cleaned.get("test")):
            raise forms.ValidationError(_("Choose an engagement to import into, or a test to reimport into."))
        return cleaned
