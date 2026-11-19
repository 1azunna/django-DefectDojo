"""
Settings > Configuration > Custom Fields, and the Custom Fields card's Save on the finding, asset and engagement pages.

The settings page and its writes need the configuration permission that stands for Pro's CustomFieldManage. The
card's Save answers 404 for a record the user cannot view (or one an archive hides) and 403 without the record's OSS
edit permission; CSRF applies to every POST.
"""
from django.contrib import messages
from django.core.exceptions import PermissionDenied, ValidationError
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_GET, require_POST

from dojo.authorization.authorization_decorators import user_is_configuration_authorized
from dojo.pro.custom_fields import entities, services
from dojo.pro.custom_fields.constants import (
    EDITOR_ENTITIES,
    ENTITY_ORDER,
    MANAGE_PERMISSION,
    SELECT_TYPES,
    EntityType,
    FieldType,
)
from dojo.pro.custom_fields.models import CustomFieldDefinition

DEFAULT_ENTITY = EntityType.FINDING  # Pro's Entity picker starts on Finding


def _entity_key(raw):
    entity = entities.resolve(raw or "")
    return entity.key if entity else DEFAULT_ENTITY


def _settings_url(entity_key):
    return reverse("pro_custom_fields") + f"?entity={entity_key}"


def _error_text(error):
    if hasattr(error, "error_dict"):
        return " ".join(message for messages_ in error.message_dict.values() for message in messages_)
    return " ".join(error.messages)


def _checked(request, name):
    return request.POST.get(name) in {"on", "true", "1"}


@require_GET
@user_is_configuration_authorized(MANAGE_PERMISSION)
def settings_page(request):
    entity_key = _entity_key(request.GET.get("entity"))
    definitions = CustomFieldDefinition.objects.filter(entity_type=entity_key).order_by("name")
    return render(request, "pro/custom_fields/settings.html", {
        "entity_key": entity_key,
        "entity_label": EntityType(entity_key).label,
        "entity_choices": [(key, EntityType(key).label) for key in ENTITY_ORDER],
        "type_choices": FieldType.choices,
        "select_types": sorted(SELECT_TYPES),
        "definitions": definitions,
        "has_editor": entity_key in EDITOR_ENTITIES,
    })


@require_POST
@user_is_configuration_authorized(MANAGE_PERMISSION)
def definition_add(request):
    entity_key = _entity_key(request.POST.get("entity_type"))
    definition = CustomFieldDefinition(
        entity_type=entity_key, name=request.POST.get("name", ""), label=request.POST.get("label", ""),
        field_type=request.POST.get("field_type") or FieldType.TEXT, options=request.POST.getlist("options"),
        allow_other=_checked(request, "allow_other"), required=_checked(request, "required"))
    try:
        services.save_definition(definition)
    except ValidationError as error:
        messages.error(request, _("Custom Field Not Created: %(reason)s") % {"reason": _error_text(error)})
    else:
        messages.success(request, _('The custom field "%(name)s" was created.') % {"name": definition.name})
    return redirect(_settings_url(entity_key))


@require_POST
@user_is_configuration_authorized(MANAGE_PERMISSION)
def definition_edit(request, definition_id):
    """One row of the table: label, data type, required, options and Allow Other (the name and record type stay)."""
    definition = get_object_or_404(CustomFieldDefinition, id=definition_id)
    previous = CustomFieldDefinition.objects.get(id=definition.id)
    definition.label = request.POST.get("label", definition.label)
    definition.field_type = request.POST.get("field_type") or definition.field_type
    definition.required = _checked(request, "required")
    if definition.field_type in SELECT_TYPES:
        definition.options = request.POST.getlist("options")
        definition.allow_other = _checked(request, "allow_other")
    try:
        services.save_definition(definition, previous)
    except ValidationError as error:
        messages.error(request, _('"%(name)s" was not updated: %(reason)s')
                       % {"name": previous.name, "reason": _error_text(error)})
    else:
        if previous.field_type != definition.field_type:
            messages.success(request, _('"%(name)s" is now %(value)s.')
                             % {"name": definition.name, "value": definition.get_field_type_display()})
        else:
            messages.success(request, _('"%(name)s" was updated.') % {"name": definition.name})
    return redirect(_settings_url(definition.entity_type))


@require_POST
@user_is_configuration_authorized(MANAGE_PERMISSION)
def definition_delete(request, definition_id):
    definition = get_object_or_404(CustomFieldDefinition, id=definition_id)
    services.delete_definition(definition)
    messages.success(request, _('The custom field "%(name)s" was deleted.') % {"name": definition.name})
    return redirect(_settings_url(definition.entity_type))


def submitted_values(post, definitions):
    """The card's POST as ``{definition_id: (value, value_options)}`` for the fields the form carried."""
    carried = {int(raw) for raw in post.getlist("cf-fields") if raw.isdigit()}
    submitted = {}
    for definition in definitions:
        if definition.id not in carried:
            continue
        key, other = f"cf-{definition.id}", post.get(f"cf-{definition.id}-other", "")
        if definition.field_type == FieldType.MULTI_SELECT:
            chosen = [other if v == services.OTHER_CHOICE else v for v in post.getlist(key)]
            submitted[definition.id] = ("", chosen)
        else:
            value = post.get(key, "")
            submitted[definition.id] = (other if value == services.OTHER_CHOICE else value, [])
    return submitted


@require_POST
def record_save(request, entity_key, object_id):
    """The Custom Fields card's Save: each field is saved on its own, and a message names the fields not saved."""
    entity = entities.ENTITIES.get(entity_key)
    if entity is None or entity.key not in EDITOR_ENTITIES:
        raise Http404
    record = entity.get_viewable(request.user, object_id)
    if record is None:
        raise Http404
    if not entity.can_edit(request.user, record):
        raise PermissionDenied
    definitions = services.definitions_for(entity.key)
    result = services.save_record_values(entity.key, record.pk, submitted_values(request.POST, definitions))
    if result.failed:
        names = "; ".join(f"{label} ({reason})" for label, reason in result.failed.items())
        messages.error(request, _("These custom fields were not saved: %(value)s.") % {"value": names})
    if result.saved:
        messages.success(request, _("The custom field values were saved."))
    return redirect(reverse(entity.url_name, args=(record.pk,)) + "#pro-custom-fields")
