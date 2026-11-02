from django import template
from django.utils.html import format_html_join

register = template.Library()


@register.simple_tag(takes_context=True)
def hidden_params(context, exclude=""):
    """
    Hidden inputs carrying the current query string, minus ``exclude`` (comma-separated names) and the
    page number, so a filter form changes one filter and keeps the rest. Values are auto-escaped.
    """
    request = context["request"]
    skip = {name.strip() for name in exclude.split(",") if name.strip()} | {"page"}
    pairs = [(key, value) for key, values in request.GET.lists() if key not in skip for value in values]
    return format_html_join("", '<input type="hidden" name="{}" value="{}">', pairs)


@register.filter
def truncate_value(value, length=120):
    text = str(value)
    return text if len(text) <= int(length) else text[: int(length) - 1] + "…"


@register.filter
def setting_tag(setting):
    """dd-tag modifier for an EffectiveSetting's value."""
    if not setting.available:
        return "dd-tag--neutral"
    if setting.kind == "bool":
        return "dd-tag--ok" if setting.value else "dd-tag--neutral"
    return "dd-tag--accent"
