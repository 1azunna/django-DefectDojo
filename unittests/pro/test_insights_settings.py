"""InsightsSettings: the singleton behind Program Insights' estimated hours and cost."""
from decimal import Decimal

from dojo.pro.insights.models import DEFAULT_COST_SAVED, DEFAULT_MINUTES_SAVED, InsightsSettings
from unittests.dojo_test_case import DojoTestCase


class InsightsSettingsTest(DojoTestCase):

    def test_load_returns_unsaved_defaults_without_writing(self):
        config = InsightsSettings.load()
        self.assertEqual(config.minutes_saved_per_finding, DEFAULT_MINUTES_SAVED)
        self.assertEqual(config.cost_saved_per_finding, DEFAULT_COST_SAVED)
        self.assertFalse(InsightsSettings.objects.exists())

    def test_save_is_a_singleton(self):
        InsightsSettings(minutes_saved_per_finding=10, cost_saved_per_finding=Decimal("12.50")).save()
        InsightsSettings(minutes_saved_per_finding=20).save()
        self.assertEqual(InsightsSettings.objects.count(), 1)
        self.assertEqual(InsightsSettings.load().minutes_saved_per_finding, 20)
        self.assertAlmostEqual(InsightsSettings.load().hours_per_finding, 20 / 60)
