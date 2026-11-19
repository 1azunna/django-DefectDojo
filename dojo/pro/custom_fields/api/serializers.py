from django.core.exceptions import ValidationError as DjangoValidationError
from django.utils.translation import gettext as _
from rest_framework import serializers

from dojo.pro.custom_fields import entities, services
from dojo.pro.custom_fields.constants import FieldType
from dojo.pro.custom_fields.models import RECORD_FIELDS, CustomFieldDefinition, CustomFieldValue


def _drf_error(error):
    return serializers.ValidationError(error.message_dict if hasattr(error, "error_dict") else error.messages)


class CustomFieldDefinitionSerializer(serializers.ModelSerializer):

    """Pro's ``CustomFieldDefinition``: id, entity_type, name, label, field_type, options, allow_other, required."""

    options = serializers.JSONField(required=False, help_text=CustomFieldDefinition._meta.get_field("options").help_text)

    class Meta:
        model = CustomFieldDefinition
        fields = ("id", "entity_type", "name", "label", "field_type", "options", "allow_other", "required", "created",
                  "updated")
        read_only_fields = ("id", "created", "updated")
        # The (entity_type, name) uniqueness is checked by services.save_definition, which names the field.
        validators = []

    def save(self, **kwargs):
        previous = None
        if self.instance is not None:
            previous = CustomFieldDefinition.objects.get(pk=self.instance.pk)
            definition = self.instance
        else:
            definition = CustomFieldDefinition()
        for name, value in {**self.validated_data, **kwargs}.items():
            setattr(definition, name, value)
        try:
            self.instance = services.save_definition(definition, previous)
        except DjangoValidationError as error:
            raise _drf_error(error) from error
        return self.instance


class CustomFieldValueSerializer(serializers.ModelSerializer):

    """
    Pro's ``CustomFieldValue``: the definition, the one record it is on (one of six record ids), ``value`` and, for a
    Multi Select field, ``value_options``.

    The record must be one the user can view; an id the user cannot see is refused like one that does not exist. The
    view checks the edit permission on it.
    """

    definition = serializers.IntegerField(source="definition_id")
    finding = serializers.IntegerField(source="finding_id", required=False, allow_null=True)
    product = serializers.IntegerField(source="product_id", required=False, allow_null=True)
    product_type = serializers.IntegerField(source="product_type_id", required=False, allow_null=True)
    engagement = serializers.IntegerField(source="engagement_id", required=False, allow_null=True)
    test = serializers.IntegerField(source="test_id", required=False, allow_null=True)
    risk_acceptance = serializers.IntegerField(source="risk_acceptance_id", required=False, allow_null=True)
    value = serializers.CharField(required=False, allow_blank=True, trim_whitespace=False,
                                  help_text=CustomFieldValue._meta.get_field("value").help_text)
    value_options = serializers.JSONField(required=False,
                                          help_text=CustomFieldValue._meta.get_field("value_options").help_text)

    class Meta:
        model = CustomFieldValue
        fields = ("id", "definition", *RECORD_FIELDS, "value", "value_options", "created", "updated")
        read_only_fields = ("id", "created", "updated")

    def validate(self, attrs):
        user = self.context["request"].user
        current = self.instance
        definition_id = attrs.get("definition_id", current.definition_id if current else None)
        definition = CustomFieldDefinition.objects.filter(id=definition_id).first()
        if definition is None:
            raise serializers.ValidationError({"definition": [_("No custom field has this id.")]})
        records = {name: attrs[f"{name}_id"] for name in RECORD_FIELDS if attrs.get(f"{name}_id") is not None}
        if current is not None:
            if definition.id != current.definition_id:
                raise serializers.ValidationError({"definition": [_("The field of a value cannot be changed.")]})
            stored = {name: getattr(current, f"{name}_id") for name in RECORD_FIELDS if getattr(current, f"{name}_id")}
            if records and records != stored:
                raise serializers.ValidationError({next(iter(records)): [_("The record of a value cannot be changed.")]})
            records = stored
        entity = entities.ENTITIES[definition.entity_type]
        if set(records) != {entity.key}:
            raise serializers.ValidationError({entity.key: [
                _("Give the id of the %(record)s this value is on, and no other record.") % {"record": entity.label}]})
        record = entity.get_viewable(user, records[entity.key])
        if record is None:
            raise serializers.ValidationError({entity.key: [_("No %(record)s with this id.") % {"record": entity.label}]})
        value = attrs.get("value", current.value if current else "")
        value_options = attrs.get("value_options", current.value_options if current else [])
        if services.is_empty(definition, value, value_options):
            key = "value_options" if definition.field_type == FieldType.MULTI_SELECT else "value"
            raise serializers.ValidationError({key: [_("Enter a value, or delete the value instead.")]})
        try:
            text, chosen = services.parse_value(definition, value, value_options)
        except DjangoValidationError as error:
            key = "value_options" if definition.field_type == FieldType.MULTI_SELECT else "value"
            raise serializers.ValidationError({key: error.messages}) from error
        if current is None and CustomFieldValue.objects.filter(definition=definition,
                                                              **{f"{entity.key}_id": record.pk}).exists():
            raise serializers.ValidationError({"definition": [
                _("This %(record)s already has a value for this field; update that value instead.")
                % {"record": entity.label}]})
        return {"definition": definition, "entity": entity, "record": record, "value": text, "value_options": chosen}
