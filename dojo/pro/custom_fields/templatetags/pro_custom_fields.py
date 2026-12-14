from django import template
from django.urls import reverse

register = template.Library()


@register.inclusion_tag("pro/custom_fields/_record_card.html", takes_context=True)
def record_custom_fields(context, record):
    """
    The Custom Fields card of a finding, asset or engagement page: every field of the record type with its value, and
    for users who may edit the record, a typed input per field and Save (Pro's record editor).

    Rendered only when fields are defined for the record type and no archive hides the record. Three queries whatever
    the number of fields: the definitions, the record's values and the edit permission.

    On an asset page it also renders the Exposure card, unavailable with its reason (Q9: no network probe in this
    edition), whether or not the card above is shown; it costs no query. This tag is the asset page's existing Pro
    card hook, so the card needs no OSS template line.
    """
    from dojo.authorization.authorization import user_has_configuration_permission  # noqa: PLC0415
    from dojo.pro.archived import is_live  # noqa: PLC0415
    from dojo.pro.custom_fields import entities, services  # noqa: PLC0415
    from dojo.pro.custom_fields.constants import EDITOR_ENTITIES, MANAGE_PERMISSION, EntityType  # noqa: PLC0415
    from dojo.pro.prioritization.constants import REACHABILITY_PROBE_UNAVAILABLE  # noqa: PLC0415

    request = context.get("request")
    user = getattr(request, "user", None)
    entity = entities.entity_of(record)
    if entity is None or entity.key not in EDITOR_ENTITIES or not user or not user.is_authenticated:
        return {"show": False}
    exposure = {"exposure": True, "exposure_reason": REACHABILITY_PROBE_UNAVAILABLE} if entity.key == EntityType.PRODUCT else {}
    definitions = services.definitions_for(entity.key)
    if not definitions or not is_live(record):
        return {"show": False, "record": record, **exposure}
    stored = services.values_for(entity.key, record.pk)
    fields = []
    for definition in definitions:
        row = stored.get(definition.id)
        typed = services.typed_value(definition, row.value, row.value_options) if row else None
        other = services.other_value(definition, typed)
        fields.append({
            "definition": definition,
            "typed": typed,
            "display": services.display_value(definition, typed),
            "other": other,
            # What each input shows: the canonical text, or the chosen options of a Multi Select field.
            "text": row.value if row and typed is not None else "",
            "chosen": typed if isinstance(typed, list) else [],
        })
    return {
        **exposure,
        "show": True,
        "request": request,
        "record": record,
        "entity": entity,
        "fields": fields,
        "can_edit": entity.can_edit(user, record),
        "other_choice": services.OTHER_CHOICE,
        "action": reverse("pro_custom_fields_edit", args=(entity.key, record.pk)),
        "manage_url": (reverse("pro_custom_fields") + f"?entity={entity.key}"
                       if user_has_configuration_permission(user, MANAGE_PERMISSION) else ""),
    }
