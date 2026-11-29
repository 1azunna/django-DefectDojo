"""
The importers a Universal Parser import runs: the connector framework's parser override plus deduplication on
``unique_id_from_tool`` (or the hash code when a finding has none) when the definition maps that field, through
BaseImporter's ``determine_deduplication_algorithm`` seam ("Overridden in Pro"), as Supply Chain Security does. No OSS
setting changes; a definition without the field keeps the OSS default for a scan type with no settings entry (legacy).
"""
from django.conf import settings

from dojo.pro.connectors.importers import ConnectorImporter, ConnectorReImporter


class _UniqueIdDeduplication:

    def determine_deduplication_algorithm(self):
        if getattr(self._override_parser, "matches_on_unique_id", False):
            return settings.DEDUPE_ALGO_UNIQUE_ID_FROM_TOOL_OR_HASH_CODE
        return super().determine_deduplication_algorithm()


class IngestImporter(_UniqueIdDeduplication, ConnectorImporter):
    pass


class IngestReImporter(_UniqueIdDeduplication, ConnectorReImporter):
    pass
