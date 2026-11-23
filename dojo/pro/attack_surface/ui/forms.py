"""
Pro's URL form (New URL / Edit URL): Assets, Findings, Protocol, Host, Port, Path, Query, Fragment, User Info, Tags;
Pro's Dependency form (New Dependency / Edit Dependency) and its bulk "Set Support Metadata" form; Pro's Link
Repository dialog on a container image; the AI Governance Policy form and its needs review switch (P7 7.4).

The Assets and Findings choices are validated against querysets scoped to the user (an id from elsewhere is an
invalid choice); the template renders a bounded set of options (``queries.product_options`` /
``finding_options``), never the whole queryset. The URL parts are validated and normalised by the OSS model
(``URL.clean`` and the field validators), as the OSS endpoint form does.
"""
import re

from django import forms
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.labels import get_labels
from dojo.models import Finding, Product, Product_Type
from dojo.pro.archived import live
from dojo.pro.attack_surface import ai, governance, oci, queries
from dojo.pro.attack_surface.constants import SEVERITIES, SUPPORT_LEVELS
from dojo.pro.attack_surface.models import (
    IDENTITY_FIELDS,
    NAME_LENGTH,
    PART_LENGTH,
    VERSION_LENGTH,
    AIGovernancePolicy,
    AIGovernanceSettings,
)
from dojo.pro.attack_surface.purl import GENERIC
from dojo.pro.attack_surface.services import SUPPORT_FIELDS
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types
from dojo.url.models import URL
from dojo.validators import tag_validator

GOVERNANCE_PURL_PREFIX = "pkg:generic/"
MAX_TAGS = 50
MAX_TAG_LENGTH = 100
CHOICE_ERRORS = {
    "invalid_choice": _("Choose only from the listed options."),
    "invalid_pk_value": _("Choose only from the listed options."),
}


class TagListField(forms.Field):

    """Tags posted one per value (Pro's tag input); lower-cased like Location.tags, checked by the OSS validator."""

    widget = forms.SelectMultiple

    def to_python(self, value):
        if not value:
            return []
        if isinstance(value, str):
            value = [value]
        tags = []
        for raw in value:
            tag = str(raw).strip().lower()
            if tag and tag not in tags:
                tags.append(tag)
        return tags

    def validate(self, value):
        super().validate(value)
        if len(value) > MAX_TAGS:
            raise forms.ValidationError(_("Add at most %(max)s tags.") % {"max": MAX_TAGS})
        if any(len(tag) > MAX_TAG_LENGTH for tag in value):
            raise forms.ValidationError(_("A tag can be at most %(max)s characters long.") % {"max": MAX_TAG_LENGTH})
        tag_validator(value)


class URLForm(forms.ModelForm):
    # Django's default messages repeat the posted value; a posted id from elsewhere must not come back in the page.
    products = forms.ModelMultipleChoiceField(queryset=Product.objects.none(), required=False, label=_("Assets"),
                                              error_messages=CHOICE_ERRORS)
    findings = forms.ModelMultipleChoiceField(queryset=Finding.objects.none(), required=False, label=_("Findings"),
                                              error_messages=CHOICE_ERRORS)
    tags = TagListField(required=False, label=_("Tags"))

    class Meta:
        model = URL
        fields = ["protocol", "host", "port", "path", "query", "fragment", "user_info"]
        labels = {"protocol": _("Protocol"), "host": _("Host"), "port": _("Port"), "path": _("Path"),
                  "query": _("Query"), "fragment": _("Fragment"), "user_info": _("User Info")}

    PLACEHOLDERS = {"protocol": "https", "host": "example.com", "port": "443", "path": "/api/v1/resource",
                    "query": "key=value&foo=bar", "fragment": "section", "user_info": "user:password"}

    def __init__(self, *args, user, current_products=(), current_findings=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.editing = self.instance.pk is not None
        products = Q(pk__in=queries.addable_products(user).values("pk"))
        if current_products:
            # An existing reference stays choosable while the user may edit it, even without Add on the asset.
            products |= Q(pk__in=queries.editable_products(user).filter(pk__in=current_products).values("pk"))
        self.fields["products"].queryset = Product.objects.filter(products)
        self.fields["findings"].queryset = queries.editable_findings(user)
        self.fields["host"].required = True
        for name, placeholder in self.PLACEHOLDERS.items():
            self.fields[name].widget.attrs.update({"placeholder": placeholder, "class": "dd-input w-full"})
        if not self.is_bound:
            self.initial.setdefault("products", list(current_products))
            self.initial.setdefault("findings", list(current_findings))
            if self.editing:
                self.initial.setdefault("tags", [tag.name for tag in self.instance.location.readable_tags])
        self.original_hash = self.instance.identity_hash if self.editing else None

    def clean(self):
        cleaned = super().clean()
        if (not self.editing and not self.user.is_superuser and not cleaned.get("products")
                and not cleaned.get("findings") and not self.errors):
            raise forms.ValidationError(_("Choose an asset or a finding for this URL: a URL tied to neither can only "
                                          "be seen by superusers."))
        return cleaned

    @property
    def renamed(self):
        """Whether the edited parts give the URL a new value (``URL.clean`` has recomputed the identity hash)."""
        return self.editing and self.instance.identity_hash != self.original_hash


SUPPORT_CHOICE_ERRORS = {"invalid_choice": _("Choose only from the listed options.")}
PURL_TYPE = re.compile(r"^[a-z][a-z0-9.+-]*$")


class SupportFieldsMixin(forms.Form):

    """Pro's "Supplier and support" fields (DependencyForm and DependencyBulkSupportForm)."""

    supplier_name = forms.CharField(label=_("Supplier"), max_length=255, required=False)
    supplier_url = forms.URLField(label=_("Supplier URL"), max_length=1024, required=False, assume_scheme="https")
    support_level = forms.ChoiceField(label=_("Support Level"), choices=(("", ""), *SUPPORT_LEVELS), required=False,
                                      error_messages=SUPPORT_CHOICE_ERRORS)
    end_of_support_date = forms.DateField(label=_("End of Support"), required=False,
                                          widget=forms.DateInput(attrs={"type": "date"}, format="%Y-%m-%d"))

    def support(self):
        return {name: self.cleaned_data.get(name) for name in SUPPORT_FIELDS}


class DependencyForm(SupportFieldsMixin):

    """
    Pro's New Dependency / Edit Dependency: Organization (new only: a record belongs to one Organization), Assets,
    Findings, Name, Package Type, Namespace, Version, Qualifiers, Subpath, Tags, then Supplier and support. The chosen
    assets and findings must belong to the record's Organization.
    """

    organization = forms.ModelChoiceField(queryset=Product_Type.objects.none(), error_messages=CHOICE_ERRORS)
    products = forms.ModelMultipleChoiceField(queryset=Product.objects.none(), required=False, label=_("Assets"),
                                              error_messages=CHOICE_ERRORS)
    findings = forms.ModelMultipleChoiceField(queryset=Finding.objects.none(), required=False, label=_("Findings"),
                                              error_messages=CHOICE_ERRORS)
    name = forms.CharField(label=_("Name"), max_length=NAME_LENGTH)
    purl_type = forms.CharField(label=_("Package Type"), max_length=PART_LENGTH, required=False)
    namespace = forms.CharField(label=_("Namespace"), max_length=PART_LENGTH, required=False)
    version = forms.CharField(label=_("Version"), max_length=VERSION_LENGTH, required=False)
    qualifiers = forms.CharField(label=_("Qualifiers"), max_length=PART_LENGTH, required=False)
    subpath = forms.CharField(label=_("Subpath"), max_length=PART_LENGTH, required=False)
    tags = TagListField(required=False, label=_("Tags"))

    IDENTITY_FIELDS = IDENTITY_FIELDS
    PLACEHOLDERS = {"purl_type": _("npm, pypi, maven, etc."), "qualifiers": "arch=x86_64&distro=ubuntu-22.04"}
    OUTSIDE_ORGANIZATION = _("Choose only from the selected organization.")

    def __init__(self, *args, user, record=None, current_products=(), current_findings=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.record = record
        products = Q(pk__in=queries.addable_products(user).values("pk"))
        if current_products:
            # An existing tie stays choosable while the user may edit it, even without Add on the asset.
            products |= Q(pk__in=queries.editable_products(user).filter(pk__in=current_products).values("pk"))
        self.fields["products"].queryset = Product.objects.filter(products)
        self.fields["findings"].queryset = queries.editable_findings(user)
        self.fields["organization"].label = get_labels().ORG_LABEL
        for name in (*self.IDENTITY_FIELDS, "supplier_name", "supplier_url", "end_of_support_date"):
            self.fields[name].widget.attrs.update({"class": "dd-input w-full",
                                                   "placeholder": self.PLACEHOLDERS.get(name, "")})
        if record is None:
            self.fields["organization"].queryset = queries.dependency_organizations(user)
        else:
            del self.fields["organization"]
            for name in (*self.IDENTITY_FIELDS, *SUPPORT_FIELDS):
                self.initial.setdefault(name, getattr(record, name))
            self.initial.setdefault("tags", list(record.tags))
            self.initial.setdefault("products", list(current_products))
            self.initial.setdefault("findings", list(current_findings))

    def clean_purl_type(self):
        value = (self.cleaned_data.get("purl_type") or GENERIC).lower()
        if not PURL_TYPE.match(value):
            raise forms.ValidationError(_("Use lowercase letters, digits, '.', '+' or '-', starting with a letter."))
        return value

    def clean(self):
        cleaned = super().clean()
        organization = self.organization_id()
        if organization is not None:
            if any(product.prod_type_id != organization for product in cleaned.get("products") or ()):
                self.add_error("products", self.OUTSIDE_ORGANIZATION)
            findings = [finding.pk for finding in cleaned.get("findings") or ()]
            if findings and (Finding.objects.filter(pk__in=findings)
                             .exclude(test__engagement__product__prod_type_id=organization).exists()):
                self.add_error("findings", self.OUTSIDE_ORGANIZATION)
        return cleaned

    def organization_id(self):
        if self.record is not None:
            return self.record.organization_id
        organization = self.cleaned_data.get("organization")
        return organization.pk if organization is not None else None

    def identity(self):
        return tuple(self.cleaned_data.get(name) or "" for name in self.IDENTITY_FIELDS)


class SupportMetadataForm(SupportFieldsMixin):

    """Pro's "Set Support Metadata" (DependencyBulkSupportForm): a field left empty is left unchanged."""

    def clean(self):
        cleaned = super().clean()
        if not self.errors and not any(cleaned.get(name) not in {None, ""} for name in SUPPORT_FIELDS):
            raise forms.ValidationError(_("Fill at least one support field."))
        return cleaned


class LinkRepositoryForm(forms.Form):

    """
    Pro's Link Repository dialog: the asset whose repository built the image (an asset of the image's Organization the
    user may edit; any other id is an invalid choice, told apart from nothing) and, optionally, the revision.
    """

    product = forms.ModelChoiceField(queryset=Product.objects.none(), error_messages=CHOICE_ERRORS)
    revision = forms.CharField(required=False, max_length=oci.REVISION_LENGTH, strip=True)

    def __init__(self, *args, user, image, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["product"].queryset = queries.repository_choices(user, image)
        self.fields["product"].label = get_labels().ASSET_LABEL


class GovernancePolicyForm(forms.ModelForm):

    """
    New / Edit AI Governance Policy (P7 7.4). The organization and asset choices are the ones the user may edit
    (Product_Type_Edit / Product_Edit), so a scope the user cannot change is an invalid choice; a global policy is
    a superuser's. The fields a scope or decision does not use are cleared.
    """

    class Meta:
        model = AIGovernancePolicy
        fields = ("name", "scope", "organization", "asset", "match_type", "match_value", "decision", "severity",
                  "justification", "enabled")

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user
        self.fields["organization"].queryset = editable_organizations(user)
        self.fields["asset"].queryset = editable_assets(user)
        for name in ("organization", "asset"):
            self.fields[name].error_messages.update(CHOICE_ERRORS)
        self.fields["severity"].choices = [("", _("Default for Kind"))] + [(s, s) for s in SEVERITIES]

    def clean_match_value(self):
        return (self.cleaned_data.get("match_value") or "").strip()

    def clean(self):
        cleaned = super().clean()
        scope, match_type, value = cleaned.get("scope"), cleaned.get("match_type"), cleaned.get("match_value", "")
        if scope == "global" and not self.user.is_superuser:
            self.add_error("scope", _("Only a superuser can create or change a global policy."))
        for field, needed in (("organization", "organization"), ("asset", "asset")):
            if scope == needed and not cleaned.get(field) and field not in self.errors:
                self.add_error(field, _("Choose the %(scope)s this policy applies to.") % {"scope": field})
            if scope != needed:
                cleaned[field] = None
        if match_type in {"purl", "purl_glob"}:
            if not governance.canonical(value).startswith(GOVERNANCE_PURL_PREFIX):
                self.add_error("match_value", _(
                    "This edition's AI Inventory knows a package by name only: write it as pkg:generic/<name>, "
                    "optionally @<version>."))
        elif match_type == "category":
            categories = {governance.canonical(key): key for key, _label in ai.CATEGORIES}
            if governance.canonical(value) not in categories:
                self.add_error("match_value", _("Choose one of the AI categories."))
            else:
                cleaned["match_value"] = categories[governance.canonical(value)]
        elif match_type == "provider":
            providers = {governance.canonical(provider): provider for provider in ai.PROVIDERS}
            if governance.canonical(value) not in providers:
                self.add_error("match_value", _("Choose one of the providers."))
            else:
                cleaned["match_value"] = providers[governance.canonical(value)]
        if cleaned.get("decision") != ai.UNAUTHORIZED:
            cleaned["severity"] = ""
        return cleaned


class GovernanceSettingsForm(forms.ModelForm):

    class Meta:
        model = AIGovernanceSettings
        fields = ("needs_review_findings",)


def editable_organizations(user):
    return live(get_authorized_product_types(Permissions.Product_Type_Edit)).order_by("name", "id")


def editable_assets(user):
    return live(get_authorized_products(Permissions.Product_Edit, user)).order_by("name", "id")
