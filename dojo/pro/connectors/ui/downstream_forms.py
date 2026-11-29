"""
Forms of the downstream integrator pages, with Pro's labels and help texts (``IntegrationInstanceForm``,
``AllIntegrationInstanceChildren``, ``GitHubIdentifierFields``). They validate input only and never contact a vendor:
the Location is checked for its shape and against the egress policy, nothing more.
"""
from __future__ import annotations

from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.engagement.queries import get_authorized_engagements
from dojo.pro.archived import live
from dojo.pro.connectors.constants import (
    MINIMUM_SEVERITY_CHOICES,
    SEVERITY_KEYS,
    STATUS_KEYS,
    AssignmentConfig,
    DownstreamAuthType,
)
from dojo.pro.connectors.integrators.base import VendorError
from dojo.pro.connectors.models import DownstreamConnector, IssueTrackerAssignment
from dojo.pro.connectors.ui.forms import SecretTextarea, style_widgets
from dojo.product.queries import get_authorized_products

SEVERITY_LABELS = {"info": _("Info Mapping"), "low": _("Low Mapping"), "medium": _("Medium Mapping"),
                   "high": _("High Mapping"), "critical": _("Critical Mapping")}
STATUS_LABELS = {"active": _("Active Mapping"), "closed": _("Closed Mapping"),
                 "false_positive": _("False Positive Mapping"), "risk_accepted": _("Risk Accepted Mapping")}
TOKEN_HELP = _("The secret key or token used to authenticate a user with the tool.")


class DownstreamConnectorForm(forms.Form):
    label = forms.CharField(label=_("Instance Label"), max_length=255, help_text=_(
        "The label to identify this integration from another instance of the same type."))
    location = forms.CharField(label=_("Location"), max_length=255, help_text=_(
        "The location that the integration is hosted at."))
    auth_type = forms.ChoiceField(label=_("Authentication Type"), choices=DownstreamAuthType.choices, required=False,
                                  initial=DownstreamAuthType.TOKEN, help_text=_(
                                      "A personal access token, or a GitHub App installed on the organization or user."))
    token = forms.CharField(label=_("Token"), max_length=2000, strip=True, required=False, help_text=TOKEN_HELP,
                            widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    app_id = forms.CharField(label=_("App ID"), max_length=32, required=False, help_text=_(
        "The GitHub App's App ID, shown on the App's settings page."))
    installation_id = forms.CharField(label=_("Installation ID"), max_length=32, required=False, help_text=_(
        "The ID of the App's installation on the organization or user (the number at the end of the "
        "installation's settings URL)."))
    private_key = forms.CharField(label=_("Private Key"), max_length=10000, strip=True, required=False,
                                  widget=SecretTextarea(attrs={"rows": 6, "autocomplete": "off", "spellcheck": "false"}),
                                  help_text=_("The GitHub App's private key (the .pem file GitHub generates)."))

    def __init__(self, *args, spec, connector: DownstreamConnector | None = None, **kwargs):
        self.spec = spec
        self.connector = connector
        initial = kwargs.pop("initial", None) or {}
        if connector is not None:
            initial = {"label": connector.label, "location": connector.location, "auth_type": connector.auth_type,
                       "app_id": connector.app_id, "installation_id": connector.installation_id, **initial}
        super().__init__(*args, initial=initial, **kwargs)
        self.fields["location"].widget.attrs["placeholder"] = spec.location_placeholder
        if connector is not None and connector.has_token:
            keep = _("Leave blank to keep the stored token.")
            self.fields["token"].help_text = f"{TOKEN_HELP} {keep}"
            self.fields["private_key"].help_text = (f"{self.fields['private_key'].help_text} "
                                                    f"{_('Leave blank to keep the stored private key.')}")
        style_widgets(self)

    def stored_secret_kind(self):
        """The kind of secret stored now ("token" or "app"), or None."""
        if self.connector is None or not self.connector.has_token:
            return None
        return self.connector.auth_type

    def clean_label(self):
        label = self.cleaned_data["label"].strip()
        others = DownstreamConnector.objects.filter(integration_type=self.spec.integration_type, label=label)
        if self.connector is not None:
            others = others.exclude(pk=self.connector.pk)
        if others.exists():
            raise forms.ValidationError(_("Another %(type)s connector already has this label.")
                                        % {"type": self.spec.display_name})
        return label

    def clean_location(self):
        from dojo.pro.connectors.integrators.github import check_location  # noqa: PLC0415 -- requests, on use

        location = self.cleaned_data["location"].strip().rstrip("/")
        try:
            check_location(location)
        except VendorError as exc:
            raise forms.ValidationError(exc.message) from None
        return location

    def clean_auth_type(self):
        # A form posted without it (the token-only form of the first build) is a token connector
        return self.cleaned_data.get("auth_type") or DownstreamAuthType.TOKEN

    def clean(self):
        cleaned = super().clean()
        auth_type = cleaned.get("auth_type") or DownstreamAuthType.TOKEN
        field = "private_key" if auth_type == DownstreamAuthType.APP else "token"
        cleaned["secret"] = cleaned.get(field) or ""
        if auth_type == DownstreamAuthType.APP:
            for name in ("app_id", "installation_id"):
                value = (cleaned.get(name) or "").strip()
                if not value.isdigit():
                    self.add_error(name, _("Enter the number GitHub shows."))
                cleaned[name] = value
            if cleaned["secret"]:
                from dojo.pro.connectors.integrators.github import load_app_private_key  # noqa: PLC0415 -- on use

                try:
                    load_app_private_key(cleaned["secret"])
                except VendorError as exc:
                    self.add_error("private_key", exc.message)
        else:
            cleaned["app_id"] = cleaned["installation_id"] = ""
        if not cleaned["secret"]:
            # The stored secret is reused only for the same kind of credential, on the same Location: a token or an
            # App key is only valid for the GitHub it was entered for
            if self.stored_secret_kind() != auth_type:
                self.add_error(field, _("This field is required."))
            elif cleaned.get("location") and cleaned["location"] != self.connector.location:
                self.add_error(field, _("Enter it again: the Location changed."))
        return cleaned


ACCESS_KEY_ID_HELP = _("The access key ID of an IAM user or role allowed to publish to the target topics. It looks like "
                       "AKIAIOSFODNN7EXAMPLE. Grant sns:Publish only on the specific topic ARNs this connection may "
                       "use: Triage Engine rule authors choose the topic.")
SECRET_ACCESS_KEY_HELP = _("The secret access key shown when that access key was created. AWS does not show it again, "
                           "so create a new key if it was not saved.")


class SNSConnectorForm(forms.Form):

    """Pro's AmazonSNSAuthenticationFields. The secret access key is write-only: never rendered back."""

    label = forms.CharField(label=_("Instance Label"), max_length=255, help_text=_(
        "The label to identify this integration from another instance of the same type."))
    location = forms.CharField(label=_("Location"), max_length=32, help_text=_(
        "The AWS region Test Connection checks the access key in, for example us-east-1. Publishing always uses the "
        "region in each topic ARN."))
    access_key_id = forms.CharField(label=_("Access Key ID"), max_length=128, help_text=ACCESS_KEY_ID_HELP)
    secret_access_key = forms.CharField(
        label=_("Secret Access Key"), max_length=256, strip=True, required=False, help_text=SECRET_ACCESS_KEY_HELP,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))

    def __init__(self, *args, spec, connector: DownstreamConnector | None = None, **kwargs):
        self.spec = spec
        self.connector = connector
        initial = kwargs.pop("initial", None) or {}
        if connector is not None:
            initial = {"label": connector.label, "location": connector.location,
                       "access_key_id": (connector.vendor_details or {}).get("access_key_id", ""), **initial}
        super().__init__(*args, initial=initial, **kwargs)
        self.fields["location"].widget.attrs["placeholder"] = spec.location_placeholder
        self.fields["access_key_id"].widget.attrs["placeholder"] = "AKIAIOSFODNN7EXAMPLE"
        if connector is not None and connector.has_token:
            self.fields["secret_access_key"].help_text = (
                f"{SECRET_ACCESS_KEY_HELP} {_('Leave blank to keep the stored secret access key.')}")
        style_widgets(self)

    def clean_label(self):
        return DownstreamConnectorForm.clean_label(self)

    def clean_location(self):
        from dojo.pro.connectors.integrators.sns import check_region  # noqa: PLC0415 -- requests, on use

        try:
            return check_region(self.cleaned_data["location"])
        except VendorError as exc:
            raise forms.ValidationError(exc.message) from None

    def clean_access_key_id(self):
        from dojo.pro.connectors.integrators.sns import ACCESS_KEY_ID_RE  # noqa: PLC0415 -- requests, on use

        value = self.cleaned_data["access_key_id"].strip()
        if not ACCESS_KEY_ID_RE.fullmatch(value):
            raise forms.ValidationError(_("That does not look like an access key ID. It is uppercase letters and "
                                          "digits, and it is not the secret half."))
        return value

    def clean(self):
        cleaned = super().clean()
        cleaned["auth_type"] = DownstreamAuthType.TOKEN
        cleaned["secret"] = cleaned.get("secret_access_key") or ""
        if not cleaned["secret"]:
            from dojo.pro.connectors.integrators.sns import partition_of  # noqa: PLC0415 -- requests, on use

            stored_key = (self.connector.vendor_details or {}).get("access_key_id") if self.connector else None
            if self.connector is None or not self.connector.has_token:
                self.add_error("secret_access_key", _("This field is required."))
            elif cleaned.get("access_key_id") and cleaned["access_key_id"] != stored_key:
                self.add_error("secret_access_key", _("Enter it again: the Access Key ID changed."))
            elif cleaned.get("location") and partition_of(cleaned["location"]) != partition_of(self.connector.location):
                # a key belongs to one AWS partition: moving the connection to another needs that partition's key
                self.add_error("secret_access_key", _("Enter it again: the Location is in another AWS partition."))
        return cleaned


def connector_form_class(spec):
    return SNSConnectorForm if spec.accepts_messages else DownstreamConnectorForm


class IssueTrackerMappingForm(forms.Form):
    label = forms.CharField(label=_("Issue Tracker Mapping Label"), max_length=255,
                            help_text=_("The label to identify this issue tracker mapping."))
    push_notes = forms.BooleanField(label=_("Push Notes as Comments"), required=False, help_text=_(
        "Post each new note on a Finding to its ticket as a comment. Private notes are never posted."))
    severity_field_name = forms.CharField(label=_("Severity Field Name"), max_length=255, help_text=_(
        "The name of the field in the integration target where severity information is stored."))
    status_field_name = forms.CharField(label=_("Status Field Name"), max_length=255, help_text=_(
        "The name of the field in the integration target where status information is stored."))

    def __init__(self, *args, spec, connector, mapping=None, **kwargs):
        self.spec, self.connector, self.mapping = spec, connector, mapping
        severity = dict(spec.default_severity_mapping)
        status = dict(spec.default_status_mapping)
        identifiers = {}
        initial = {"push_notes": False}
        if mapping is not None:
            severity.update(mapping.severity_mapping or {})
            status.update(mapping.status_mapping or {})
            identifiers = mapping.identifiers or {}
            initial.update(label=mapping.label, push_notes=mapping.push_notes)
        initial["severity_field_name"] = severity.get("field_name", "")
        initial["status_field_name"] = status.get("field_name", "")
        super().__init__(*args, initial=initial, **kwargs)
        self.identifier_names = []
        for spec_field in spec.identifier_fields:
            name = f"identifier_{spec_field.key}"
            self.fields[name] = forms.CharField(label=spec_field.label, help_text=spec_field.help_text,
                                                max_length=255, required=spec_field.required,
                                                initial=identifiers.get(spec_field.key, ""))
            self.identifier_names.append(name)
        for key in SEVERITY_KEYS:
            self.fields[f"severity_{key}"] = forms.CharField(label=SEVERITY_LABELS[key], max_length=255,
                                                             initial=severity.get(key, ""))
        for key in STATUS_KEYS:
            self.fields[f"status_{key}"] = forms.CharField(label=STATUS_LABELS[key], max_length=255,
                                                           initial=status.get(key, ""))
        style_widgets(self)

    def clean_label(self):
        label = self.cleaned_data["label"].strip()
        others = self.connector.mappings.filter(label=label)
        if self.mapping is not None:
            others = others.exclude(pk=self.mapping.pk)
        if others.exists():
            raise forms.ValidationError(_("Another mapping of this connector already has this label."))
        return label

    def clean_identifier_project_number(self):
        value = self.cleaned_data["identifier_project_number"].strip()
        if not value.isdigit():
            raise forms.ValidationError(_("The Project Number must be a number."))
        return value

    @property
    def identifier_fields(self):
        return [self[name] for name in self.identifier_names]

    @property
    def severity_fields(self):
        return [self["severity_field_name"], *(self[f"severity_{key}"] for key in SEVERITY_KEYS)]

    @property
    def status_fields(self):
        return [self["status_field_name"], *(self[f"status_{key}"] for key in STATUS_KEYS)]

    def values(self) -> dict:
        data = self.cleaned_data
        return {
            "label": data["label"],
            "push_notes": data["push_notes"],
            "identifiers": {f.key: data[f"identifier_{f.key}"].strip() for f in self.spec.identifier_fields},
            "severity_mapping": {"field_name": data["severity_field_name"].strip(),
                                 **{key: data[f"severity_{key}"].strip() for key in SEVERITY_KEYS}},
            "status_mapping": {"field_name": data["status_field_name"].strip(),
                               **{key: data[f"status_{key}"].strip() for key in STATUS_KEYS}},
        }


class IssueTrackerAssignmentForm(forms.Form):
    mapping = forms.ModelChoiceField(label=_("Issue Tracker Mapping"), queryset=None, empty_label=None,
                                     help_text=_("The issue tracker mapping this assignment belongs to."))
    config = forms.ChoiceField(label=_("Configuration"), choices=AssignmentConfig.choices,
                               help_text=_("The way findings will be sent to the connector this assignment belongs "
                                           "to."))
    product = forms.ModelChoiceField(label=_("Asset"), queryset=None, required=False,
                                     help_text=_("The asset that the connector is connected to."))
    engagement = forms.ModelChoiceField(label=_("Engagement"), queryset=None, required=False,
                                        help_text=_("The engagement that the connector is connected to."))
    minimum_severity = forms.ChoiceField(label=_("Minimum Severity"), required=False,
                                         choices=(("", _("All Severities")), *MINIMUM_SEVERITY_CHOICES),
                                         help_text=_("Only automatically create tickets for findings at or above "
                                                     "this severity. Leave blank to include all severities. Updates "
                                                     "to findings that already have a ticket are never filtered."))
    active_only = forms.BooleanField(label=_("Active Findings Only"), required=False, help_text=_(
        "Only automatically create tickets for active findings. Skips findings that are already mitigated, false "
        "positive, or risk accepted when the assignment first sees them."))

    def __init__(self, *args, connector, user, assignment: IssueTrackerAssignment | None = None, **kwargs):
        self.connector, self.assignment = connector, assignment
        if assignment is not None:
            kwargs.setdefault("initial", {
                "mapping": assignment.mapping_id, "config": assignment.config, "product": assignment.product_id,
                "engagement": assignment.engagement_id, "minimum_severity": assignment.minimum_severity,
                "active_only": assignment.active_only})
        super().__init__(*args, **kwargs)
        self.fields["mapping"].queryset = connector.mappings.order_by("label")
        self.fields["product"].queryset = live(get_authorized_products(Permissions.Product_Edit, user)).order_by("name")
        self.fields["engagement"].queryset = (live(get_authorized_engagements(Permissions.Engagement_Edit))
                                              .select_related("product").order_by("product__name", "name"))
        self.fields["engagement"].label_from_instance = lambda e: f"{e.product.name} / {e.name}"
        style_widgets(self)

    def clean(self):
        cleaned = super().clean()
        product, engagement = cleaned.get("product"), cleaned.get("engagement")
        if bool(product) == bool(engagement):
            raise forms.ValidationError(_("Pick an asset or an engagement, not both."))
        mapping = cleaned.get("mapping")
        if mapping is not None:
            target = {"product": product} if product else {"engagement": engagement}
            others = IssueTrackerAssignment.objects.filter(mapping=mapping, **target)
            if self.assignment is not None:
                others = others.exclude(pk=self.assignment.pk)
            if others.exists():
                raise forms.ValidationError(_("This mapping is already assigned to it."))
        return cleaned
