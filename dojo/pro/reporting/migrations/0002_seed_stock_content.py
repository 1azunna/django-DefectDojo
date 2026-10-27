"""
Seed a default theme, a set of stock blocks and two report templates.

Every seeded block reads live data (or is layout / neutral text); nothing here contains sample findings or
numbers. The seed is skipped when reporting content already exists, and the reverse migration removes only
rows that still carry the seeded names and were not created by a user.
"""
from django.db import migrations

THEME = {
    "name": "DefectDojo Default",
    "primary_color": "#cc3a00", "secondary_color": "#55666a", "accent_color": "#cc3a00",
    "text_color": "#3d5155", "background_color": "#ffffff", "base_font_size": 11,
    "footer_text": "Confidential", "show_page_numbers": True,
}

FINDING_SUMMARY_FIELDS = ["id", "title", "severity", "risk", "date", "age_days", "sla_days_remaining",
                          "test__engagement__product__name"]
FINDING_DETAIL_FIELDS = ["severity", "risk", "date", "cve", "cwe", "epss_score", "known_exploited", "component_name",
                         "component_version", "file_path", "test__test_type__name", "description", "mitigation",
                         "impact", "steps_to_reproduce", "references"]
OPEN_FILTERS = [{"field": "active", "op": "is_true", "value": ""}]

BLOCKS = [
    # key, name, type, header, description, config, variables, filters
    ("cover", "Cover Page", "stock", "", "Report title page with the report object, date and requester.",
     {"stock_type": "cover_page", "title": "{{asset.name}} Security Report",
      "subtitle": "Findings recorded in DefectDojo for {{asset.name}} ({{organization.name}})."}, [], []),
    ("toc", "Table of Contents", "stock", "Table of Contents", "", {"stock_type": "table_of_contents"}, [], []),
    ("break", "Page Break", "stock", "", "Starts a new page in PDF output.", {"stock_type": "page_break"}, [], []),
    ("intro", "Executive Summary", "stock", "Executive Summary",
     "Neutral introduction; edit the text to suit your organization.",
     {"stock_type": "text_block", "text_content":
      "This report summarizes the security findings recorded in DefectDojo for {{asset.name}}, part of "
      "{{organization.name}}. The charts and tables that follow are generated from the findings that are "
      "open at the time the report is generated."}, [], []),
    ("risk_chart", "Total Findings by Risk Category", "chart", "Findings by Risk", "",
     {"chart_key": "total_by_risk_category", "date_range": None}, ["asset"], []),
    ("severity_chart", "Active Findings by Severity", "chart", "Active Findings by Severity", "",
     {"chart_key": "severity_over_time", "date_range": 365}, ["asset"], []),
    ("summary", "Summary of Findings", "tabular", "Summary of Findings", "Active findings of the asset, most severe first.",
     {"model": "finding", "fields": FINDING_SUMMARY_FIELDS, "ordering": "severity", "direction": "asc"},
     ["asset"], OPEN_FILTERS),
    ("details", "Findings", "detail", "Findings", "One entry per active finding of the asset, with remediation details.",
     {"model": "finding", "fields": FINDING_DETAIL_FIELDS, "ordering": "severity", "direction": "asc"},
     ["asset"], OPEN_FILTERS),
    ("engagements", "Engagements", "tabular", "Engagements", "Engagements of the asset with their finding counts.",
     {"model": "engagement", "fields": ["name", "engagement_type", "status", "target_start", "target_end",
                                        "lead__username", "active_findings", "mitigated_findings"],
      "ordering": "target_start", "direction": "desc"}, ["asset"], []),
    ("portfolio", "All Active Findings", "tabular", "Active Findings",
     "Every active finding you can view, most severe first; suited to CSV and Excel exports.",
     {"model": "finding", "fields": ["id", "title", "severity", "risk", "risk_score", "date", "sla_expiration_date",
                                     "cve", "component_name", "component_version",
                                     "test__engagement__product__prod_type__name", "test__engagement__product__name",
                                     "test__test_type__name"],
      "ordering": "severity", "direction": "asc"}, [], OPEN_FILTERS),
    ("assets", "Assets", "tabular", "Assets", "Assets you can view with their active finding counts.",
     {"model": "asset", "fields": ["name", "prod_type__name", "business_criticality", "active_findings_count",
                                   "findings_count"], "ordering": "active_findings_count", "direction": "desc"}, [], []),
    ("past_sla", "Findings Past SLA by Asset", "chart", "Findings Past SLA by Asset", "",
     {"chart_key": "past_sla_by_asset", "date_range": None}, [], []),
]

TEMPLATES = [
    ("Asset Security Report", ("A per-asset report: cover page, summary charts, the active findings table, the "
                               "engagements and full finding details."),
     ["cover", "toc", "intro", "risk_chart", "severity_chart", "break", "summary", "engagements", "break", "details"]),
    ("Active Findings Export", "Every active finding and asset you can view, for CSV, Excel or JSON exports.",
     ["portfolio", "assets", "past_sla"]),
]


def seed(apps, schema_editor):
    theme_model = apps.get_model("pro_reporting", "ReportTheme")
    block_model = apps.get_model("pro_reporting", "ReportBlock")
    template_model = apps.get_model("pro_reporting", "ReportTemplate")
    link_model = apps.get_model("pro_reporting", "ReportTemplateBlock")
    if theme_model.objects.exists() or block_model.objects.exists() or template_model.objects.exists():
        return
    theme = theme_model.objects.create(**THEME)
    blocks = {}
    for key, name, block_type, header, description, config, variables, filters in BLOCKS:
        blocks[key] = block_model.objects.create(name=name, block_type=block_type, header=header,
                                                 description=description, config=config, variables=variables,
                                                 filters=filters)
    for name, description, keys in TEMPLATES:
        template = template_model.objects.create(name=name, description=description, theme=theme)
        link_model.objects.bulk_create(link_model(template=template, block=blocks[key], order=index)
                                       for index, key in enumerate(keys))


def unseed(apps, schema_editor):
    apps.get_model("pro_reporting", "ReportTemplate").objects.filter(
        name__in=[t[0] for t in TEMPLATES], created_by__isnull=True).delete()
    apps.get_model("pro_reporting", "ReportBlock").objects.filter(
        name__in=[b[1] for b in BLOCKS], created_by__isnull=True).delete()
    apps.get_model("pro_reporting", "ReportTheme").objects.filter(name=THEME["name"], created_by__isnull=True).delete()


class Migration(migrations.Migration):

    dependencies = [("pro_reporting", "0001_initial")]

    operations = [migrations.RunPython(seed, unseed)]
