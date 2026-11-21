from django.utils.translation import gettext as _
from rest_framework import serializers

from dojo.models import Product
from dojo.pro.compliance import queries
from dojo.pro.compliance.models import RegulatoryProfile
from dojo.pro.compliance.regulatory import EDITABLE_FIELDS


class RegulatoryProfileSerializer(serializers.ModelSerializer):

    """
    Pro's ``RegulatoryProfile`` without its PCI DSS and FDA 524B fields (later compliance-pack items). ``product`` is
    offered only among the assets the caller can view, and is fixed once the profile exists.
    """

    product = serializers.PrimaryKeyRelatedField(queryset=Product.objects.none(),
                                                 help_text="The asset (product) the profile describes.")
    product_name = serializers.CharField(source="product.name", read_only=True)

    class Meta:
        model = RegulatoryProfile
        fields = ("id", "product", "product_name", *EDITABLE_FIELDS, "created_at", "updated_at")
        read_only_fields = ("id", "created_at", "updated_at")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        request = self.context.get("request")
        if request is not None:
            self.fields["product"].queryset = queries.viewable_products(request.user)

    def validate_product(self, product):
        if self.instance is not None and product.pk != self.instance.product_id:
            raise serializers.ValidationError(_("A profile cannot be moved to another asset."))
        if self.instance is None and RegulatoryProfile.objects.filter(product=product).exists():
            raise serializers.ValidationError(_("This asset already has a regulatory profile."))
        return product
