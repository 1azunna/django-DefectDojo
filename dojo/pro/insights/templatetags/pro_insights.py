"""Insights template helpers: chart cards, sparkline cards and table cells."""
import json

from django import template
from django.urls import reverse

register = template.Library()

SEVERITY_CSS = {"Critical": "dd-tag--critical", "High": "dd-tag--high", "Medium": "dd-tag--medium",
                "Low": "dd-tag--low", "Info": "dd-tag--info"}


def _source(context, chart):
    url = reverse("pro_insights_data", args=[context["page"], chart])
    querystring = context.get("querystring")
    return f"{url}?{querystring}" if querystring else url


@register.inclusion_tag("pro/insights/_chart_card.html", takes_context=True)
def insight_chart(context, chart, title, help_text, renderer, *, height=320, span="dd-col-12", png=True, expand=True,
                  table=True, body_class="", estimated=False, bands=None, totals_chart=None):
    """A chart card: title, help icon, Pro's options menu, and a plot the page script fills from ``chart``."""
    return {
        "chart": chart, "title": title, "help_text": help_text, "renderer": renderer, "height": height,
        "span": span, "png": png, "expand": expand, "table": table, "source": _source(context, chart),
        "body_class": body_class, "estimated": estimated, "card_id": f"ins-{renderer}-{chart}".replace("_", "-"),
        "bands": json.dumps(list(bands)) if bands else "",
        "totals_source": _source(context, totals_chart) if totals_chart else "",
    }


@register.inclusion_tag("pro/insights/_spark_card.html", takes_context=True)
def insight_spark(context, chart, title, help_text, *, span="dd-col-4"):
    """Pro's sparkline KPI: the current period's value, "In Most Recent Period", and a small trend."""
    return {"chart": chart, "title": title, "help_text": help_text, "span": span, "source": _source(context, chart),
            "card_id": f"ins-spark-{chart}".replace("_", "-")}


@register.filter
def ins_get(row, key):
    if isinstance(row, dict):
        return row.get(key)
    return None


@register.filter
def severity_css(severity):
    return SEVERITY_CSS.get(severity, "dd-tag--info")


@register.simple_tag
def chart_source(page, chart, querystring=""):
    url = reverse("pro_insights_data", args=[page, chart])
    return f"{url}?{querystring}" if querystring else url
