"""Importer overrides and parsers for upstream connectors."""
from __future__ import annotations

from dojo.importers.default_importer import DefaultImporter
from dojo.importers.default_reimporter import DefaultReImporter


class ParserOverrideMixin:

    def __init__(self, *args, **kwargs):
        self._override_parser = kwargs.pop("parser", None)
        super().__init__(*args, **kwargs)

    def get_parser(self):
        if self._override_parser is not None:
            return self._override_parser
        return super().get_parser()


class ConnectorImporter(ParserOverrideMixin, DefaultImporter):
    pass


class ConnectorReImporter(ParserOverrideMixin, DefaultReImporter):
    pass


class EnrichingParser:

    def __init__(self, base, enrich):
        self.base = base
        self.enrich = enrich

    def get_findings(self, scan_file, test):
        findings = self.base.get_findings(scan_file, test)
        for finding in findings:
            self.enrich(finding)
        return findings

    def __getattr__(self, name):
        return getattr(self.base, name)
