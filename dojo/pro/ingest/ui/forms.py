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


def _style(form):
    for field in form.fields.values():
        widget = field.widget
        kind = getattr(widget, "input_type", "select")
        widget.attrs.setdefault("class", {"checkbox": "dd-checkbox", "select": "dd-select"}.get(kind, "dd-input"))


class SmartUploadForm(forms.Form):

    """Pro's "Smart Upload for Infrastructure Scans" card, field for field."""

    file = forms.FileField(label=_("Scan File"), help_text=_("One report holding findings for many hosts."))
    scan_date = forms.DateField(required=False, label=_("Scan Date"),
                                widget=forms.DateInput(attrs={"type": "date"}),
                                help_text=_("Leave empty to use the dates in the report."))
    scan_type = forms.ChoiceField(label=_("Scan Type"), choices=(),
                                  help_text=_("Infrastructure scanners, and your active Universal Parsers."))
    tags = forms.CharField(required=False, max_length=1000, label=_("Tags"),
                           widget=forms.TextInput(attrs={"placeholder": _("Comma-separated")}),
                           help_text=_("Added to every test this upload imports into."))
    minimum_severity = forms.ChoiceField(choices=SEVERITY_CHOICES, initial="Info", label=_("Minimum Severity"),
                                         help_text=_("Findings below this severity are ignored."))
    version = forms.CharField(required=False, max_length=100, label=_("Version"))
    branch_tag = forms.CharField(required=False, max_length=100, label=_("Branch Tag"))
    commit_hash = forms.CharField(required=False, max_length=100, label=_("Commit Hash"))
    build_id = forms.CharField(required=False, max_length=100, label=_("Build ID"))
    group_by = forms.ChoiceField(required=False, label=_("Group By"), choices=(),
                                 help_text=_("Group new findings by the chosen option."))
    active = forms.BooleanField(required=False, initial=True, label=_("Active"),
                                help_text=_("Import the findings as active."))
    verified = forms.BooleanField(required=False, initial=True, label=_("Verified"),
                                  help_text=_("Import the findings as verified."))
    close_old_findings = forms.BooleanField(required=False, label=_("Close Old Findings"),
                                            help_text=_("On reimport into an asset's Smart Upload test, close its "
                                                        "findings that are not in this file."))

    def __init__(self, *args, **kwargs):
        from dojo.models import Finding_Group  # noqa: PLC0415 -- lazy import, avoids circular dependency
        from dojo.pro.ingest.smart_upload import scan_type_choices  # noqa: PLC0415 -- lazy import, avoids circular dependency

        super().__init__(*args, **kwargs)
        self.fields["scan_type"].choices = [("", _("Select a scan type")), *scan_type_choices()]
        self.fields["group_by"].choices = [("", _("Select grouping")), *Finding_Group.GROUP_BY_OPTIONS]
        _style(self)

    def clean_tags(self):
        return [tag.strip() for tag in (self.cleaned_data.get("tags") or "").split(",") if tag.strip()]
