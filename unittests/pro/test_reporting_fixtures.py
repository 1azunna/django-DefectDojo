"""Shared test data for the reporting tests (no tests here)."""
import shutil
import tempfile

from django.test import override_settings
from django.utils import timezone

from dojo.pro.reporting.models import ReportBlock, ReportTemplate, ReportTemplateBlock, ReportTheme
from unittests.pro.test_prioritization_fixtures import ProWorldMixin


class ReportingWorldMixin(ProWorldMixin):

    """
    ProWorldMixin's two assets (reader may view asset A only) plus findings and a report template.

    Asset A: an active Critical, an active High whose title starts with "=" (spreadsheet formula injection
    probe) and a mitigated Low. Asset B: an active Medium titled "B Secret" the reader must never see.
    """

    @classmethod
    def build_reporting_world(cls):
        cls.build_world()
        cls.critical = cls.make_finding(cls.test_a, "Critical", title="A Critical")
        cls.formula = cls.make_finding(cls.test_a, "High", title='=HYPERLINK("http://x","A Formula")')
        cls.fixed = cls.make_finding(cls.test_a, "Low", title="A Fixed", active=False, is_mitigated=True,
                                     mitigated=timezone.now())
        cls.secret = cls.make_finding(cls.test_b, "Medium", title="B Secret")
        cls.theme = ReportTheme.objects.create(name="Unit Theme", footer_text='Conf "x" </style>')
        cls.cover = cls.block("Cover", "stock", {"stock_type": "cover_page", "title": "{{asset.name}} report",
                                                 "subtitle": "for {{organization.name}}"})
        cls.toc = cls.block("TOC", "stock", {"stock_type": "table_of_contents"})
        cls.table = cls.block("Open findings", "tabular",
                              {"model": "finding", "fields": ["id", "title", "severity", "date", "age_days"],
                               "ordering": "severity", "direction": "asc"},
                              variables=["asset"], filters=[{"field": "active", "op": "is_true", "value": ""}],
                              header="Open Findings")
        cls.detail = cls.block("Details", "detail",
                               {"model": "finding", "fields": ["severity", "description", "mitigation"],
                                "ordering": "severity", "direction": "asc"}, variables=["asset"],
                               header="Finding Details")
        cls.chart = cls.block("Severity chart", "chart", {"chart_key": "severity_over_time", "date_range": None},
                              variables=["asset"], header="By Severity")
        cls.text = cls.block("Intro", "stock", {"stock_type": "text_block",
                                                "text_content": "About {{asset.name}} <b>bold</b>"},
                             header="Introduction")
        cls.template = cls.make_template("Unit Template", [cls.cover, cls.toc, cls.text, cls.chart, cls.table,
                                                           cls.detail], theme=cls.theme)

    @classmethod
    def block(cls, name, block_type, config, *, variables=(), filters=(), header=""):
        return ReportBlock.objects.create(name=name, block_type=block_type, config=config, variables=list(variables),
                                          filters=list(filters), header=header)

    @classmethod
    def make_template(cls, name, blocks, theme=None):
        template = ReportTemplate.objects.create(name=name, theme=theme)
        ReportTemplateBlock.objects.bulk_create(ReportTemplateBlock(template=template, block=b, order=i)
                                                for i, b in enumerate(blocks))
        return template


class TempMediaMixin:

    """Generated files go to a throwaway MEDIA_ROOT."""

    def setUp(self):
        super().setUp()
        self._media = tempfile.mkdtemp(prefix="pro_reporting_test_")
        self._media_override = override_settings(MEDIA_ROOT=self._media)
        self._media_override.enable()

    def tearDown(self):
        self._media_override.disable()
        shutil.rmtree(self._media, ignore_errors=True)
        super().tearDown()
