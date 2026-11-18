from rest_framework import serializers

from dojo.pro.workflow.models import MitigationPolicy


class MitigationPolicySerializer(serializers.ModelSerializer):

    """Pro's ``MitigationPolicy`` shape: id, created, updated, title, description, is_default."""

    # Declared, so DRF derives no uniqueness validator from the single-default constraint: saving a new default clears
    # the previous one (services.save_policy), and the constraint still guards the table.
    is_default = serializers.BooleanField(required=False, help_text=MitigationPolicy._meta.get_field("is_default").help_text)

    class Meta:
        model = MitigationPolicy
        fields = ("id", "created", "updated", "title", "description", "is_default")
        read_only_fields = ("id", "created", "updated")
