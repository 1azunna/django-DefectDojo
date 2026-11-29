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


@register.simple_tag
def pro_downstream_configured():
    """Whether any downstream ticketing connector exists, so OSS finding pages offer Push to Connector."""
    from dojo.pro.connectors.downstream_registry import ticket_integrators  # noqa: PLC0415 -- app registry
    from dojo.pro.connectors.models import DownstreamConnector  # noqa: PLC0415 -- app registry

    # Messaging connectors (Amazon SNS) take no pushed findings: they alone never offer Push to Connector
    types = [spec.integration_type for spec in ticket_integrators()]
    return DownstreamConnector.objects.filter(enabled=True, integration_type__in=types).exists()
