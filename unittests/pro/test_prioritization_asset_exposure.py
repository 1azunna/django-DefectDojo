"""
The asset view's Exposure card (Q9, PRO-FEATURE-MAP §4 "Keep locked"): the fork has no network probe, so the card is
shown unavailable with its reason, never with an invented exposure.
"""
import re

from django.urls import reverse
from django.utils import timezone

from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test, Test_Type
from dojo.pro.custom_fields import services as custom_field_services
from dojo.pro.custom_fields.constants import EntityType, FieldType
from dojo.pro.custom_fields.models import CustomFieldDefinition
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin

CARD = re.compile(r'<section[^>]*data-pro-card="exposure".*?</section>', re.DOTALL)
REASON = "Needs a deployed network probe, which this edition does not have."


class AssetExposureCardTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        now = timezone.now()
        cls.admin = Dojo_User.objects.create(username="exposure-admin", is_superuser=True, is_staff=True)
        cls.member = Dojo_User.objects.create(username="exposure-member")
        cls.outsider = Dojo_User.objects.create(username="exposure-outsider")
        org = Product_Type.objects.create(name="Exposure Org")
        cls.asset = Product.objects.create(name="Exposure Asset", prod_type=org, description="a")
        cls.asset.authorized_users.add(cls.member)
        cls.engagement = Engagement.objects.create(name="Exposure E", product=cls.asset, target_start=now,
                                                   target_end=now)
        test = Test.objects.create(engagement=cls.engagement, test_type=Test_Type.objects.create(name="Exposure Scan"),
                                   target_start=now, target_end=now)
        cls.finding = Finding.objects.create(title="Exposure F", test=test, severity="High", reporter=cls.admin)

    def card(self, user):
        self.client.force_login(user)
        response = self.client.get(reverse("view_product", args=[self.asset.id]))
        self.assertEqual(200, response.status_code)
        cards = CARD.findall(response.content.decode())
        self.assertEqual(1, len(cards), "the asset page renders one Exposure card")
        return cards[0]

    def test_asset_page_shows_exposure_unavailable_with_its_reason(self):
        for user in (self.admin, self.member):
            with self.subTest(user=user.username):
                card = self.card(user)
                self.assertIn("Exposure", card)
                self.assertIn("Unavailable", card)
                self.assertIn(REASON, card)
                self.assertNotIn("<a ", card)  # nothing to open: no probe page in this edition

    def test_card_shows_whether_or_not_asset_custom_fields_are_defined(self):
        custom_field_services.save_definition(CustomFieldDefinition(entity_type=EntityType.PRODUCT, name="tier",
                                                                    field_type=FieldType.TEXT))
        self.client.force_login(self.member)
        page = self.client.get(reverse("view_product", args=[self.asset.id])).content.decode()
        self.assertIn('data-pro-card="custom_fields"', page)
        self.assertEqual(1, len(CARD.findall(page)))
        self.assertIn(REASON, CARD.findall(page)[0])

    def test_only_the_asset_page_and_only_its_viewers_get_the_card(self):
        self.client.force_login(self.outsider)
        outsider = self.client.get(reverse("view_product", args=[self.asset.id]))
        self.assertNotEqual(200, outsider.status_code)
        self.assertEqual([], CARD.findall(outsider.content.decode()))
        self.client.force_login(self.admin)
        for url in (reverse("view_finding", args=[self.finding.id]),
                    reverse("view_engagement", args=[self.engagement.id])):
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertEqual(200, response.status_code)
                self.assertEqual([], CARD.findall(response.content.decode()))
