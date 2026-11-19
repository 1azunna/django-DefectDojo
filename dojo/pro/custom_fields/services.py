"""
Custom Fields: defining fields, and reading, validating and writing their values.

Values are stored as entered, in canonical text (``value``) or as a list of choices (``value_options``, Multi
Select), and read through the definition's current data type: ``typed_value`` returns None for a value that does not
fit, so a type change hides values that no longer fit without deleting them (Pro: "Values that do not match the data
type are treated as empty").

Pro's select rules: options match exactly, letter case included; with Allow Other, a Single Select value outside the
options is its Other value, and a Multi Select value holds at most one choice outside the options. Allow Other cannot
be turned off while any record holds an Other value.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal, InvalidOperation

from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils.translation import gettext as _

from dojo.pro.custom_fields.constants import (
    DECIMAL_MAX_DIGITS,
    INTEGER_MAX,
    MAX_OPTIONS,
    OPTION_MAX_LENGTH,
    SELECT_TYPES,
    TEXT_MAX_LENGTH,
    FieldType,
)

# The editor's Other choice in a select (never an option: clean_options refuses it).
OTHER_CHOICE = "__other__"
_INTEGER = re.compile(r"^[+-]?\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_BOOLEAN = {"true": "true", "false": "false", "yes": "true", "no": "false"}


# ------------------------------------------------------------------------------------------------ values


def _as_text(raw):
    if raw is None:
        return ""
    if isinstance(raw, bool):
        return "true" if raw else "false"
    return str(raw).strip()


def _integer(text):
    if not _INTEGER.match(text):
        return None
    number = int(text)
    return number if abs(number) <= INTEGER_MAX else None


def _decimal(text):
    try:
        number = Decimal(text)
    except (InvalidOperation, ValueError):
        return None
    if not number.is_finite() or len(number.as_tuple().digits) > DECIMAL_MAX_DIGITS:
        return None
    return number


def _date(text):
    if not _DATE.match(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _canonical_decimal(number):
    text = format(number.normalize(), "f")
    return "0" if text in {"-0", "+0"} else text


def is_empty(definition, value, value_options=None):
    if definition.field_type == FieldType.MULTI_SELECT:
        return not [v for v in (value_options or []) if _as_text(v)]
    return not _as_text(value)


def parse_value(definition, value, value_options=None):
    """
    The canonical ``(value, value_options)`` to store for an entered value, or ValidationError naming what is wrong.

    The caller handles an empty value (``is_empty``): it clears the record's value.
    """
    kind = definition.field_type
    if kind == FieldType.MULTI_SELECT:
        if not isinstance(value_options, list | tuple):
            raise ValidationError(_("Send the chosen options as a list."))
        chosen = list(dict.fromkeys(_as_text(v) for v in value_options if _as_text(v)))
        others = [v for v in chosen if v not in definition.options]
        if others and not definition.allow_other:
            raise ValidationError(_("Choose from the field's options."))
        if len(others) > 1:
            raise ValidationError(_("A record holds at most one Other value."))
        if any(len(v) > OPTION_MAX_LENGTH for v in others):
            raise ValidationError(_("Keep the Other value to %(max)s characters.") % {"max": OPTION_MAX_LENGTH})
        return "", chosen
    text = _as_text(value)
    if kind == FieldType.INTEGER:
        number = _integer(text)
        if number is None:
            raise ValidationError(_("Enter a whole number."))
        return str(number), []
    if kind == FieldType.DECIMAL:
        number = _decimal(text)
        if number is None:
            raise ValidationError(_("Enter a number."))
        return _canonical_decimal(number), []
    if kind == FieldType.DATE:
        day = _date(text)
        if day is None:
            raise ValidationError(_("Enter a date as YYYY-MM-DD."))
        return day.isoformat(), []
    if kind == FieldType.BOOLEAN:
        flag = _BOOLEAN.get(text.lower())
        if flag is None:
            raise ValidationError(_("Choose Yes or No."))
        return flag, []
    if kind == FieldType.SINGLE_SELECT:
        if text not in definition.options:
            if not definition.allow_other:
                raise ValidationError(_("Choose one of the field's options."))
            if len(text) > OPTION_MAX_LENGTH:
                raise ValidationError(_("Keep the Other value to %(max)s characters.") % {"max": OPTION_MAX_LENGTH})
        return text, []
    if len(text) > TEXT_MAX_LENGTH:
        raise ValidationError(_("Keep the text to %(max)s characters.") % {"max": TEXT_MAX_LENGTH})
    return text, []


def typed_value(definition, value, value_options=None):
    """A stored value read through the definition's current data type; None when it is empty or does not fit."""
    kind = definition.field_type
    if kind == FieldType.MULTI_SELECT:
        chosen = [v for v in (value_options or []) if isinstance(v, str) and v]
        others = [v for v in chosen if v not in definition.options]
        if not chosen or (others and (not definition.allow_other or len(others) > 1)):
            return None
        return chosen
    text = value or ""
    if not text:
        return None
    if kind == FieldType.INTEGER:
        return _integer(text)
    if kind == FieldType.DECIMAL:
        return _decimal(text)
    if kind == FieldType.DATE:
        return _date(text)
    if kind == FieldType.BOOLEAN:
        return {"true": True, "false": False}.get(text)
    if kind == FieldType.SINGLE_SELECT:
        return text if text in definition.options or definition.allow_other else None
    return text


def other_value(definition, typed):
    """The Other value held by a typed select value, or ''."""
    if definition.field_type == FieldType.SINGLE_SELECT and typed is not None and typed not in definition.options:
        return typed
    if definition.field_type == FieldType.MULTI_SELECT and typed:
        return next((v for v in typed if v not in definition.options), "")
    return ""


def display_value(definition, typed):
    """The value as text for a page (a date stays a date for the template's date filter); '' when empty."""
    if typed is None:
        return ""
    if definition.field_type == FieldType.BOOLEAN:
        return _("Yes") if typed else _("No")
    if definition.field_type == FieldType.MULTI_SELECT:
        return ", ".join(typed)
    if definition.field_type == FieldType.DECIMAL:
        return _canonical_decimal(typed)
    return typed


# ------------------------------------------------------------------------------------------------ record values


def definitions_for(entity_key):
    """The fields of one record type in editor order: required ones first, then by label."""
    from dojo.pro.custom_fields.models import CustomFieldDefinition  # noqa: PLC0415 -- app registry

    definitions = list(CustomFieldDefinition.objects.filter(entity_type=entity_key))
    return sorted(definitions, key=lambda d: (not d.required, d.display_label.lower(), d.id))


def values_for(entity_key, record_id):
    """``{definition_id: CustomFieldValue}`` of one record (one query)."""
    from dojo.pro.custom_fields.models import CustomFieldValue  # noqa: PLC0415 -- app registry

    return {row.definition_id: row for row in CustomFieldValue.objects.filter(**{f"{entity_key}_id": record_id})}


def set_value(definition, record_id, value, value_options=None):
    """
    Validate and store one value on one record; an empty value clears it. Returns True when the stored value changed.

    Raises ValidationError for a value that does not fit the field. The row is written in its own savepoint, so a
    failure leaves the caller's other writes in place.
    """
    from dojo.pro.custom_fields.models import CustomFieldValue  # noqa: PLC0415 -- app registry

    column = f"{definition.entity_type}_id"
    if is_empty(definition, value, value_options):
        deleted, _rows = CustomFieldValue.objects.filter(definition=definition, **{column: record_id}).delete()
        return bool(deleted)
    text, chosen = parse_value(definition, value, value_options)
    for attempt in range(2):
        try:
            with transaction.atomic():
                row = (CustomFieldValue.objects.select_for_update()
                       .filter(definition=definition, **{column: record_id}).first())
                if row is None:
                    CustomFieldValue.objects.create(definition=definition, value=text, value_options=chosen,
                                                    **{column: record_id})
                    return True
                if (row.value, row.value_options) == (text, chosen):
                    return False
                row.value, row.value_options = text, chosen
                row.save(update_fields=["value", "value_options", "updated"])
                return True
        except IntegrityError:  # a concurrent first write of the same value; the second attempt updates it
            if attempt:
                raise
    return False


@dataclass
class SaveResult:
    saved: list = field(default_factory=list)
    failed: dict = field(default_factory=dict)  # label -> message


def save_record_values(entity_key, record_id, submitted):
    """
    Save the editor's values of one record: ``submitted`` maps definition id to ``(value, value_options)``.

    Fields are saved one by one, so a value that fails leaves the others saved (Pro: a message names the fields that
    were not saved). A required field cannot be cleared here.
    """
    result = SaveResult()
    stored = values_for(entity_key, record_id)
    for definition in definitions_for(entity_key):
        if definition.id not in submitted:
            continue
        value, value_options = submitted[definition.id]
        label = definition.display_label
        row = stored.get(definition.id)
        shown = typed_value(definition, row.value, row.value_options) if row else None
        if is_empty(definition, value, value_options):
            # A field the editor showed empty is unchanged: a stored value that no longer fits its type is kept.
            if shown is None:
                continue
            if definition.required:
                result.failed[label] = _("This field is required.")
                continue
        elif row is not None:
            try:
                if parse_value(definition, value, value_options) == (row.value, row.value_options):
                    continue
            except ValidationError:
                pass  # reported by set_value below
        try:
            if set_value(definition, record_id, value, value_options):
                result.saved.append(label)
        except ValidationError as error:
            result.failed[label] = " ".join(error.messages)
    return result


# ------------------------------------------------------------------------------------------------ definitions


def clean_options(options):
    """A select field's options: trimmed, non-empty, unique (exact match, letter case included), bounded."""
    if options is None or (isinstance(options, str) and not options):
        return []
    if not isinstance(options, list | tuple):
        raise ValidationError(_("Send the options as a list."))
    cleaned = []
    for option in options:
        text = _as_text(option)
        if not text:
            continue
        if len(text) > OPTION_MAX_LENGTH:
            raise ValidationError(_("Keep each option to %(max)s characters.") % {"max": OPTION_MAX_LENGTH})
        if text == OTHER_CHOICE:
            raise ValidationError(_("%(option)s is reserved; choose another option.") % {"option": OTHER_CHOICE})
        if text not in cleaned:
            cleaned.append(text)
    if len(cleaned) > MAX_OPTIONS:
        raise ValidationError(_("A field offers at most %(max)s options.") % {"max": MAX_OPTIONS})
    return cleaned


def other_value_count(definition, options=None):
    """How many records hold a value of this select field outside ``options`` (default: its current options)."""
    options = list(definition.options if options is None else options)
    rows = definition.values.all() if definition.pk else None
    if rows is None:
        return 0
    if definition.field_type == FieldType.SINGLE_SELECT:
        return rows.exclude(value="").exclude(value__in=options).count()
    if definition.field_type == FieldType.MULTI_SELECT:
        return rows.exclude(value_options=[]).exclude(value_options__contained_by=options).count()
    return 0


def save_definition(definition, previous=None):
    """
    Validate and save a definition. ``previous`` is the stored row before the change (None for a new field).

    Raises ValidationError with a message per field: a select field needs options; the record type of a saved field
    is fixed; Allow Other stays on while records hold an Other value.
    """
    errors = {}
    definition.name = (definition.name or "").strip()
    definition.label = (definition.label or "").strip()
    try:
        definition.options = clean_options(definition.options)
    except ValidationError as error:
        errors["options"] = error.messages
    if definition.field_type in SELECT_TYPES and not definition.options and "options" not in errors:
        errors["options"] = [_('Add options to "%(name)s" before making it a select field.')
                             % {"name": definition.name}]
    if definition.field_type not in SELECT_TYPES:
        definition.allow_other = False
    if previous is not None:
        if previous.entity_type != definition.entity_type:
            errors["entity_type"] = [_("The record type of a custom field cannot be changed.")]
        turned_off = previous.allow_other and not definition.allow_other
        if turned_off and definition.field_type in SELECT_TYPES and "options" not in errors:
            held = other_value_count(definition)
            if held:
                errors["allow_other"] = [_(
                    "Allow Other cannot be turned off while %(count)s record(s) hold an Other value. Change those "
                    "records to one of the options, or add their values to the field's options.") % {"count": held}]
    taken = type(definition).objects.filter(entity_type=definition.entity_type, name=definition.name)
    if definition.name and taken.exclude(pk=definition.pk).exists():
        errors["name"] = [_('The name "%(name)s" is already used by another %(record)s field.')
                          % {"record": definition.get_entity_type_display(), "name": definition.name}]
    try:
        definition.full_clean(exclude=list(errors), validate_constraints=False)
    except ValidationError as error:
        for name, messages in error.message_dict.items():
            errors.setdefault(name, []).extend(messages)
    if errors:
        raise ValidationError(errors)
    definition.save()
    return definition


def delete_definition(definition):
    """Delete a field and every value stored for it (Pro: "permanently deletes the field and every value")."""
    definition.delete()
