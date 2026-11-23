"""Serializers of the Supply Chain Security API (Pro's v2 shapes)."""
from email.utils import parsedate_to_datetime

from django.utils.translation import gettext as _
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied

from dojo.authorization.authorization import user_has_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.pro.archived import live
from dojo.pro.supply_chain import licenses
from dojo.pro.supply_chain.constants import (
    ALLOW,
    ALLOWED,
    BLOCK,
    DENIED,
    FEED_NOT_SYNCED,
    FEED_SYNCED,
    FEED_UNSUPPORTED,
    MAX_EVALUATE_COMPONENTS,
    MAX_LICENSE_ENTRIES,
    MAX_PURL_LENGTH,
    REVIEW,
    WARN,
)
from dojo.pro.supply_chain.models import LicensePolicy, MaliciousPackage, MalwareFeedState
from dojo.pro.supply_chain.services import parse_purl
from dojo.product.queries import get_authorized_products


def can_change(user, product):
    """The default licence policy is a superuser's; an asset's needs Product_Edit on that asset."""
    if product is None:
        return user.is_superuser
    return user_has_permission(user, product, Permissions.Product_Edit)


def viewable_products(user):
    return live(get_authorized_products(Permissions.Product_View, user))


class EvaluateComponentSerializer(serializers.Serializer):
    purl = serializers.CharField(max_length=MAX_PURL_LENGTH, trim_whitespace=True)
    license_expression = serializers.CharField(max_length=MAX_PURL_LENGTH, required=False, allow_blank=True,
                                               trim_whitespace=True)

    def validate_purl(self, value):
        try:
            parse_purl(value)
        except ValueError as exc:
            raise serializers.ValidationError(_("Enter a Package URL: pkg:<type>/<name>@<version>.")) from exc
        return value


class EvaluateRequestSerializer(serializers.Serializer):
    components = EvaluateComponentSerializer(many=True, allow_empty=False, max_length=MAX_EVALUATE_COMPONENTS)
    product = serializers.PrimaryKeyRelatedField(queryset=Product.objects.none(), required=False, allow_null=True)

    def __init__(self, *args, user=None, **kwargs):  # user=None: the schema generator instantiates it bare
        super().__init__(*args, **kwargs)
        if user is not None:
            self.fields["product"].queryset = viewable_products(user)


class EvaluateMalwareSerializer(serializers.Serializer):
    osv_id = serializers.CharField()
    summary = serializers.CharField()
    aliases = serializers.ListField(child=serializers.CharField())


class EvaluateLicenseSerializer(serializers.Serializer):
    verdict = serializers.ChoiceField(choices=[ALLOWED, REVIEW, DENIED])
    expression = serializers.CharField()
    reasons = serializers.ListField(child=serializers.CharField())


class EvaluateResultSerializer(serializers.Serializer):
    purl = serializers.CharField()
    decision = serializers.ChoiceField(choices=[ALLOW, WARN, BLOCK])
    malware = EvaluateMalwareSerializer(many=True)
    license = EvaluateLicenseSerializer(allow_null=True)
    analysis = serializers.ChoiceField(choices=["complete", "failed", "unsupported", "pending", "off"],
                                       help_text="Package analysis is not built in this edition: always off.")
    alerts = serializers.ListField(child=serializers.DictField(), help_text="Always empty (no package analysis).")
    malware_feed = serializers.ChoiceField(choices=[FEED_SYNCED, FEED_NOT_SYNCED, FEED_UNSUPPORTED],
                                           help_text="Whether the malware check could run: the ecosystem's feed has "
                                                     "synced, never synced, or is not one the feed covers.")


class EvaluateResponseSerializer(serializers.Serializer):
    policy = serializers.IntegerField(allow_null=True)
    results = EvaluateResultSerializer(many=True)


class MaliciousPackageSerializer(serializers.ModelSerializer):
    source_url = serializers.CharField(read_only=True)
    iocs = serializers.SerializerMethodField()
    withdrawn = serializers.SerializerMethodField()

    class Meta:
        model = MaliciousPackage
        fields = ("id", "osv_id", "ecosystem", "purl_type", "package_name", "affected_versions", "affected_ranges",
                  "summary", "details", "aliases", "iocs", "source_url", "published", "modified", "withdrawn")
        read_only_fields = fields

    @extend_schema_field(serializers.ListField(child=serializers.CharField()))
    def get_iocs(self, obj):
        return []  # not stored

    @extend_schema_field(serializers.DateTimeField(allow_null=True))
    def get_withdrawn(self, obj):
        return None  # withdrawn records are deleted


class MalwareFeedStateSerializer(serializers.ModelSerializer):
    last_modified = serializers.SerializerMethodField()

    class Meta:
        model = MalwareFeedState
        fields = ("ecosystem", "last_modified", "last_synced_at", "record_count", "last_error")
        read_only_fields = fields

    @extend_schema_field(serializers.DateTimeField(allow_null=True))
    def get_last_modified(self, obj):
        try:
            return parsedate_to_datetime(obj.last_modified).isoformat() if obj.last_modified else None
        except (TypeError, ValueError):
            return None


class LicenseListField(serializers.ListField):
    def __init__(self, **kwargs):
        super().__init__(child=serializers.CharField(max_length=100, trim_whitespace=True),
                         max_length=MAX_LICENSE_ENTRIES, required=False, **kwargs)

    def to_internal_value(self, data):
        if isinstance(data, list) and len(data) > MAX_LICENSE_ENTRIES:
            raise serializers.ValidationError(_("List at most %(max)s licenses.") % {"max": MAX_LICENSE_ENTRIES})
        values = super().to_internal_value(data)
        bad = [value for value in values if not licenses.valid_entry(value)]
        if bad:
            raise serializers.ValidationError(_("Enter one SPDX license identifier per entry (* is a wildcard), not "
                                                "an expression: %(entries)s") % {"entries": ", ".join(bad[:5])})
        return list(dict.fromkeys(values))


class LicensePolicySerializer(serializers.ModelSerializer):
    product = serializers.PrimaryKeyRelatedField(queryset=Product.objects.none(), required=False, allow_null=True)
    denied_licenses = LicenseListField()
    review_licenses = LicenseListField()
    allowed_licenses = LicenseListField()

    class Meta:
        model = LicensePolicy
        fields = ("id", "name", "product", "enabled", "denied_licenses", "review_licenses", "allowed_licenses",
                  "flag_unknown", "denied_severity", "review_severity", "created_at", "updated_at")
        read_only_fields = ("id", "created_at", "updated_at")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request is not None:
            self.fields["product"].queryset = viewable_products(request.user)

    def validate(self, attrs):
        product = attrs["product"] if "product" in attrs else getattr(self.instance, "product", None)
        user = self.context["request"].user
        # The scope check comes before the uniqueness check: a caller who may not change the scope learns nothing.
        if not can_change(user, product) or (self.instance is not None and not can_change(user, self.instance.product)):
            raise PermissionDenied
        others = LicensePolicy.objects.filter(product=product)
        if self.instance is not None:
            others = others.exclude(pk=self.instance.pk)
        if others.exists():
            raise serializers.ValidationError({"product": _("This asset already has a license policy.") if product
                                               else _("A default license policy already exists.")})
        return attrs
