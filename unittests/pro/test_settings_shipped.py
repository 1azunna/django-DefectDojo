"""The Pro scan types' deduplication settings are part of what this build ships, not a deployment override."""
from django.conf import settings

from unittests.dojo_test_case import DojoTestCase

SCAN_TYPE = "Github Secrets Detection Report Scan"


class ShippedDeduplicationSettingsTest(DojoTestCase):

    def test_pro_scan_types_are_in_the_shipped_snapshots(self):
        # The export view reports any difference from the *_SHIPPED snapshots as a custom override
        self.assertEqual(["title", "file_path", "line"], settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED.get(SCAN_TYPE))
        self.assertEqual(settings.DEDUPE_ALGO_HASH_CODE,
                         settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED.get(SCAN_TYPE))
        self.assertEqual(settings.HASHCODE_FIELDS_PER_SCANNER_SHIPPED[SCAN_TYPE],
                         settings.HASHCODE_FIELDS_PER_SCANNER[SCAN_TYPE])
        self.assertEqual(settings.DEDUPLICATION_ALGORITHM_PER_PARSER_SHIPPED[SCAN_TYPE],
                         settings.DEDUPLICATION_ALGORITHM_PER_PARSER[SCAN_TYPE])

    def test_export_does_not_report_them_as_custom_overrides(self):
        from dojo.export.api.views import deduplication_rules  # noqa: PLC0415 -- test-only import

        rules = deduplication_rules()
        self.assertNotIn(SCAN_TYPE, rules["algorithm_per_parser"])
        self.assertNotIn(SCAN_TYPE, rules["hashcode_fields_per_scanner"])
