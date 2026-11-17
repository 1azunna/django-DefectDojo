"""
Pro's URL form (New URL / Edit URL): Assets, Findings, Protocol, Host, Port, Path, Query, Fragment, User Info, Tags.

The Assets and Findings choices are validated against querysets scoped to the user (an id from elsewhere is an
invalid choice); the template renders a bounded set of options (``queries.product_options`` /
``finding_options``), never the whole queryset. The URL parts are validated and normalised by the OSS model
(``URL.clean`` and the field validators), as the OSS endpoint form does.
"""
from django import forms
from django.db.models import Q
from django.utils.translation import gettext_lazy as _

from dojo.models import Finding, Product
from dojo.pro.attack_surface import queries
from dojo.url.models import URL
from dojo.validators import tag_validator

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
