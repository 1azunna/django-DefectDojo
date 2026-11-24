"""Template tags for the Pro includes on OSS pages that link to the attack surface pages."""
from django import template

from dojo.location.feature import locations_enabled

register = template.Library()


@register.simple_tag
def pro_locations_enabled():
    """Whether the Locations feature is on (the runtime flag the attack surface pages 404 on)."""
    return locations_enabled()
