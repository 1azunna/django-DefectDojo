from django import template

register = template.Library()


@register.filter
def get_item(mapping, key):
    """mapping[key], or None (template lookups by a variable key)."""
    try:
        return mapping.get(key)
    except AttributeError:
        return None


@register.filter
def subtype_test(record, subtype_key):
    """UpstreamRecordTest for subtype_key on record, using prefetched tests if present."""
    if record and hasattr(record, "test_for_subtype"):
        return record.test_for_subtype(subtype_key)
    return None
