from django.utils.translation import gettext as _
from rest_framework import serializers

from dojo.models import Product
from dojo.pro.compliance import pci, queries, regulatory
from dojo.pro.compliance.models import ComplianceSettings, RegulatoryProfile
from dojo.pro.compliance.regulatory import EDITABLE_FIELDS, FDA_FIELDS, PCI_FIELDS

PCI_READ_ONLY = ("pci_scope_confirmed_at", "pci_scope_confirmed_by", "pci_scope_confirmed_by_username",
                 "effective_public_facing_web_app", "effective_assessment_anchor")


class RegulatoryProfileSerializer(serializers.ModelSerializer):

    """
    Pro's ``RegulatoryProfile``. The CRA/DORA fields are present while Regulatory Profiles is on, the PCI DSS fields
    while PCI DSS is on and the FDA section 524B fields while the FDA Cyber Device Pack is in effect; the others are
    neither shown nor accepted. ``product`` is offered only among the assets the caller can view, and is fixed once the profile exists.
    Scope confirmation is recorded on the profile page (Confirm Scope), not through the API.
    """

    product = serializers.PrimaryKeyRelatedField(queryset=Product.objects.none(),
                                                 help_text="The asset (product) the profile describes.")
    product_name = serializers.CharField(source="product.name", read_only=True)
    pci_scope_confirmed_by_username = serializers.CharField(source="pci_scope_confirmed_by.username", read_only=True,
                                                            default=None)
    effective_public_facing_web_app = serializers.BooleanField(read_only=True)
    effective_assessment_anchor = serializers.SerializerMethodField()

    class Meta:
        model = RegulatoryProfile
        fields = ("id", "product", "product_name", *EDITABLE_FIELDS, *PCI_FIELDS, *PCI_READ_ONLY, *FDA_FIELDS,
                  "created_at", "updated_at")
        read_only_fields = ("id", "created_at", "updated_at", "pci_scope_confirmed_at", "pci_scope_confirmed_by")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request is not None:
            self.fields["product"].queryset = queries.viewable_products(request.user)
        settings = self.context.get("compliance_settings") or ComplianceSettings.load()
        shown = set(regulatory.editable_fields(settings)) | (set(PCI_READ_ONLY) if settings.pci_dss_enabled else set())
        for name in (*EDITABLE_FIELDS, *PCI_FIELDS, *PCI_READ_ONLY, *FDA_FIELDS):
            if name not in shown:
                self.fields.pop(name, None)

    def get_effective_assessment_anchor(self, profile) -> str:
        return pci.effective_anchor(profile, pci.local_today()).isoformat()

    def validate_product(self, product):
        if self.instance is not None and product.pk != self.instance.product_id:
            raise serializers.ValidationError(_("A profile cannot be moved to another asset."))
        if self.instance is None and RegulatoryProfile.objects.filter(product=product).exists():
            raise serializers.ValidationError(_("This asset already has a regulatory profile."))
        return product
