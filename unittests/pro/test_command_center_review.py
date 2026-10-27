"""Adversarial review of the Command Center: drills must show the set their number counts."""
from unittest.mock import patch

from django.core.cache import cache

from dojo.models import Finding, Risk_Acceptance
from dojo.pro.command_center import services
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_command_center_scene import CommandCenterWorld


@patch("dojo.pro.command_center.services._scoring_available", new=lambda: False)
class OutcomeDrillTest(CommandCenterWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_cc_world()
        ra = Risk_Acceptance.objects.create(name="accept old high", owner=cls.admin,
                                            decision=Risk_Acceptance.TREATMENT_ACCEPT)
        cls.test_a.engagement.risk_acceptance.add(ra)
        ra.accepted_findings.add(cls.f_high_old)
        Finding.objects.filter(pk=cls.f_high_old.pk).update(risk_accepted=True, active=False)

    def setUp(self):
        cache.clear()

    def test_mitigated_with_controls_has_no_drill_that_contradicts_it(self):
        outcomes = services.build_scene(self.admin, use_cache=False)["outcomes"]
        self.assertEqual(1, outcomes["accepted_risk"]["value"])
        controls = outcomes["mitigated_with_controls"]
        self.assertEqual(0, controls["value"])
        # The only OSS list is "Risk accepted findings", which shows the accepted High: a drill from 0 to 1 row.
        self.assertIsNone(controls["drill"])
