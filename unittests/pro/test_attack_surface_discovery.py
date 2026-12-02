"""
Attack Surface, part 4: All Cloud Resources (the Google Cloud projects the Google connectors mapped to the viewer's
assets), the AI Inventory (the viewer's findings on a catalog AI package), and Asset Discovery's All Domains and All IP
Addresses (the hosts of the viewer's URLs) and All Certificates (the Certificate side table, empty until something
writes it). Every page: its data source, its empty state, who sees what, bounds and timeout, reads that write nothing,
and its nav item.
"""
import re
from itertools import starmap

from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.location.models import LocationProductReference
from dojo.location.status import ProductLocationStatus
from dojo.models import Dojo_User, Product, Product_Type, Test_Type, Tool_Configuration, Tool_Type
from dojo.pro.attack_surface import ai
from dojo.pro.attack_surface.models import Certificate, CertificateAsset, CertificateFinding
from dojo.pro.connectors.constants import RecordKind, RecordState
from dojo.pro.connectors.models import UpstreamConnector, UpstreamRecord, UpstreamRecordTest
from dojo.pro.shell import services as shell_services
from dojo.url.models import URL
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_attack_surface_locations import AttackSurfaceWorld

# Unanchored: pghistory prefixes every write with its own "SELECT set_config(...)" in the same statement.
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)", re.IGNORECASE)
TIMEOUT_TEXT = "The page took too long to load and was stopped."
PAGES = ("pro_cloud_resources", "pro_ai_inventory", "pro_domains", "pro_ip_addresses", "pro_certificates")
# Everything the owner must never see: the teammate's hidden asset in Org One and Org Two's asset, with their data.
# Compared case-insensitively: Finding.save title-cases titles.
SECRETS = ("AS4 Hidden Secret", "hidden-secret.as4.example", "as4-hidden-secret-project", "AS4 hidden secret finding",
           "AS4 Bravo Secret", "AS4 bravo secret finding", "bravo-secret.as4.example", "AS4 Org Two", "secretcommit")
FINGERPRINT = "ab" * 32


class DiscoveryWorld(AttackSurfaceWorld):

    """
    Org One holds Alpha (the owner's asset) and Hidden Secret (the teammate's, hidden from the owner); Org Two holds
    Bravo Secret (the Bravo member's). Each asset has URLs, connector records and AI-package findings of its own, and
    some hosts and projects are shared between them.
    """

    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="as4-admin", is_superuser=True, is_staff=True)
        cls.owner = Dojo_User.objects.create(username="as4-owner")
        cls.teammate = Dojo_User.objects.create(username="as4-teammate")
        cls.bravo_user = Dojo_User.objects.create(username="as4-bravo-member")
        cls.outsider = Dojo_User.objects.create(username="as4-outsider")
        cls.test_type, _ = Test_Type.objects.get_or_create(name="AS4 Unit Scan")
        cls.org1 = Product_Type.objects.create(name="AS4 Org One")
        cls.org2 = Product_Type.objects.create(name="AS4 Org Two")
        cls.alpha = Product.objects.create(name="AS4 Alpha", prod_type=cls.org1, description="a")
        cls.hidden = Product.objects.create(name="AS4 Hidden Secret", prod_type=cls.org1, description="h")
        cls.bravo = Product.objects.create(name="AS4 Bravo Secret", prod_type=cls.org2, description="b")
        cls.alpha.authorized_users.add(cls.owner)
        cls.hidden.authorized_users.add(cls.teammate)
        cls.bravo.authorized_users.add(cls.bravo_user)
        cls.alpha_test = cls.make_test(cls.alpha)
        cls.hidden_test = cls.make_test(cls.hidden)
        cls.bravo_test = cls.make_test(cls.bravo)
        cls.fa_open = cls.make_finding(cls.alpha_test, "AS4 alpha open", "High")
        cls.fa_closed = cls.make_finding(cls.alpha_test, "AS4 alpha closed", "Low", active=False)
        cls.f_hidden = cls.make_finding(cls.hidden_test, "AS4 hidden secret finding", "Critical")
        cls.f_bravo = cls.make_finding(cls.bravo_test, "AS4 bravo secret finding", "Critical")
        cls.build_hosts()
        cls.build_cloud()
        cls.build_ai()

    # ---- Domains and IP Addresses --------------------------------------------------------------

    @classmethod
    def url(cls, host, path, *findings):
        url = URL.get_or_create_from_values(protocol="https", host=host, path=path)
        for finding in findings:
            url.location.associate_with_finding(finding)
        return url

    @classmethod
    def build_hosts(cls):
        # Two URLs on one shared host: Alpha's open and closed findings, and Bravo's finding on the first.
        cls.url("app.as4.example", "login", cls.fa_open, cls.f_bravo)
        cls.url("app.as4.example", "home", cls.fa_closed)
        cls.url("10.20.30.40", "admin", cls.fa_open)
        cls.url("2001:db8::7", "", cls.fa_open)
        cls.url("fe80::1%eth0", "", cls.fa_closed)
        cls.url("1.2.3", "", cls.fa_open)  # not an IPv4 address: a name
        cls.url("hidden-secret.as4.example", "", cls.f_hidden)
        cls.url("bravo-secret.as4.example", "", cls.f_bravo)

    def hosts(self, user, name="pro_domains", **params):
        response = self.get(user, name, data=params)
        self.assertEqual(200, response.status_code)
        return {row["host"]: row for row in response.context["page"].object_list}

    # ---- Cloud Resources -----------------------------------------------------------------------

    @classmethod
    def connector(cls, key):
        tool_type, _ = Tool_Type.objects.get_or_create(name=f"AS4 {key}")
        configuration = Tool_Configuration.objects.create(name=f"AS4 {key} connector", tool_type=tool_type,
                                                          url="https://tool.example.com")
        return UpstreamConnector.objects.create(tool_configuration=configuration, connector_key=key)

    @classmethod
    def cloud_record(cls, connector, project, product, *, kind=RecordKind.PROJECT, state=RecordState.GOOD,
                     test=None, vendor_name=None, last_seen=None):
        record = UpstreamRecord.objects.create(
            connector=connector, vendor_id=f"{project or vendor_name}/{product and product.id}",
            vendor_name=vendor_name if vendor_name is not None else project, kind=kind, state=state,
            attributes={"PROJECT_ID": project} if project else {}, product=product, last_seen=last_seen)
        if test is not None:
            UpstreamRecordTest.objects.create(record=record, subtype="default", test=test)
        return record

    @classmethod
    def build_cloud(cls):
        cloud, scc, wiz = cls.connector("google-cloud"), cls.connector("google-scc"), cls.connector("wiz")
        cls.scc_test = cls.make_test(cls.alpha)
        cls.f_scc_open = cls.make_finding(cls.scc_test, "AS4 scc open", "High")
        cls.f_scc_closed = cls.make_finding(cls.scc_test, "AS4 scc closed", "Low", active=False)
        cls.hidden_scc_test = cls.make_test(cls.hidden)
        cls.make_finding(cls.hidden_scc_test, "AS4 hidden secret finding scc", "Critical")
        seen = timezone.now()
        # as4-prod: Alpha's project (Google Cloud maps it, SCC imports its findings), also mapped to the hidden asset.
        cls.cloud_record(cloud, "as4-prod", cls.alpha, kind=RecordKind.ASSET, last_seen=seen)
        cls.cloud_record(scc, "as4-prod", cls.alpha, test=cls.scc_test)
        cls.cloud_record(scc, "as4-prod", cls.hidden, test=cls.hidden_scc_test)
        # A project that is gone (Missing), one only the hidden asset has, one unmapped, and records that are not
        # Google Cloud projects: a Wiz project and SCC's "outside projects" tenant record.
        cls.cloud_record(cloud, "as4-gone", cls.alpha, kind=RecordKind.ASSET, state=RecordState.MISSING)
        cls.cloud_record(cloud, "as4-hidden-secret-project", cls.hidden, kind=RecordKind.ASSET)
        cls.cloud_record(cloud, "as4-unmapped", None, kind=RecordKind.ASSET)
        cls.cloud_record(wiz, "as4-wiz-project", cls.alpha)
        cls.cloud_record(scc, "", cls.alpha, kind=RecordKind.TENANT, vendor_name="AS4 outside projects")
        # A record without a PROJECT_ID attribute is read by its vendor name.
        cls.cloud_record(scc, "", cls.alpha, vendor_name="as4-named")

    def cloud(self, user, **params):
        response = self.get(user, "pro_cloud_resources", data=params)
        self.assertEqual(200, response.status_code)
        return {row["project"]: row for row in response.context["page"].object_list}

    # ---- AI Inventory --------------------------------------------------------------------------

    @classmethod
    def build_ai(cls):
        cls.ai_test = cls.make_test(cls.alpha)
        cls.ai_test.commit_hash = "c0ffee1"
        cls.ai_test.save()
        cls.make_finding(cls.alpha_test, "AS4 openai old", "Low", active=False, component=("openai", "1.2"))
        cls.make_finding(cls.ai_test, "AS4 openai new", "High", component=("OpenAI", "1.0"))
        cls.make_finding(cls.alpha_test, "AS4 langchain", "Medium", component=("langchain_core", "0.3"))
        # Names that are not catalog packages: a prefix match and a generic name.
        cls.make_finding(cls.alpha_test, "AS4 whisper", "Low", component=("openai-whisper", "1"))
        cls.make_finding(cls.alpha_test, "AS4 generic ai", "Low", component=("ai", "3"))
        hidden_ai_test = cls.make_test(cls.hidden)
        hidden_ai_test.commit_hash = "secretcommit"
        hidden_ai_test.save()
        cls.make_finding(hidden_ai_test, "AS4 hidden secret finding torch", "High", component=("torch", "2.0"))
        cls.make_finding(cls.bravo_test, "AS4 bravo secret finding openai", "High", component=("openai", "9.9"))
        cls.fa_open.tags.add(ai.AI_SECRET_TAG)
        cls.fa_closed.tags.add(ai.AI_SECRET_TAG)  # inactive: not a live key
        cls.f_hidden.tags.add(ai.AI_SECRET_TAG)

    def ai_rows(self, user, **params):
        response = self.get(user, "pro_ai_inventory", data=params)
        self.assertEqual(200, response.status_code)
        return {(row["test__engagement__product__name"], row["ai_name"]): row
                for row in response.context["page"].object_list}

    # ---- Certificates --------------------------------------------------------------------------

    @classmethod
    def certificate(cls, organization, fingerprint, common_name, ties, findings=()):
        certificate = Certificate.objects.create(organization=organization, sha256_fingerprint=fingerprint,
                                                 common_name=common_name, issuer="CN=AS4 CA",
                                                 not_after=timezone.now())
        for product in ties:
            CertificateAsset.objects.create(certificate=certificate, product=product, host=common_name,
                                            first_seen=timezone.now(), last_seen=timezone.now())
        for finding in findings:
            CertificateFinding.objects.create(certificate=certificate, finding=finding)
        return certificate

    def certificates(self, user, **params):
        response = self.get(user, "pro_certificates", data=params)
        self.assertEqual(200, response.status_code)
        return {row.value_text: row for row in response.context["page"].object_list}

    def assert_no_secrets(self, content):
        for secret in SECRETS:
            self.assertNotIn(secret.lower(), content.lower())


class DomainsAndIpsTest(DiscoveryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_hosts_of_visible_urls_split_into_domains_and_ips(self):
        self.assertEqual({"app.as4.example", "1.2.3"}, set(self.hosts(self.owner)))
        self.assertEqual({"10.20.30.40", "2001:db8::7", "fe80::1%eth0"}, set(self.hosts(self.owner, "pro_ip_addresses")))
        self.assertEqual({"hidden-secret.as4.example"}, set(self.hosts(self.teammate)))
        self.assertEqual({"app.as4.example", "bravo-secret.as4.example"}, set(self.hosts(self.bravo_user)))
        self.assertEqual({"app.as4.example", "1.2.3", "hidden-secret.as4.example", "bravo-secret.as4.example"},
                         set(self.hosts(self.admin)))
        self.assertEqual({}, self.hosts(self.outsider))
        self.assertEqual({}, self.hosts(self.outsider, "pro_ip_addresses"))
        for name in ("pro_domains", "pro_ip_addresses"):
            content = self.get(self.owner, name).content.decode()
            self.assert_no_secrets(content)
        self.assertContains(self.get(self.outsider, "pro_domains"), "No locations found.")

    def test_counts_are_the_users_own_references_distinct_across_the_hosts_urls(self):
        mine, every = self.hosts(self.owner)["app.as4.example"], self.hosts(self.admin)["app.as4.example"]
        self.assertEqual((2, 2, 1, 1, 1, 1, "Active"),
                         (mine["urls"], mine["total_findings"], mine["active_findings"], mine["mitigated_findings"],
                          mine["total_assets"], mine["active_assets"], mine["overall_status"]))
        self.assertEqual((2, 3, 2, 2), (every["urls"], every["total_findings"], every["active_findings"],
                                        every["total_assets"]))
        bravo = self.hosts(self.bravo_user)["app.as4.example"]
        self.assertEqual((1, 1, 1, 1), (bravo["urls"], bravo["total_findings"], bravo["active_findings"],
                                        bravo["total_assets"]))
        # The address only Alpha's closed finding references, its asset reference marked mitigated: Mitigated.
        LocationProductReference.objects.filter(location__url__host="fe80::1%eth0").update(
            status=ProductLocationStatus.Mitigated)
        scoped = self.hosts(self.owner, "pro_ip_addresses")["fe80::1%eth0"]
        self.assertEqual((1, 0, 1, 0, "Mitigated"), (scoped["total_findings"], scoped["active_findings"],
                                                      scoped["total_assets"], scoped["active_assets"],
                                                      scoped["overall_status"]))

    def test_filters_sort_and_search(self):
        self.assertEqual({"app.as4.example"}, set(self.hosts(self.owner, search="APP")))
        self.assertEqual({"app.as4.example"}, set(self.hosts(self.owner, urls="1", urls_op="gt")))
        self.assertEqual({"1.2.3"}, set(self.hosts(self.owner, value="1.2")))
        self.assertEqual({"10.20.30.40", "2001:db8::7"},
                         set(self.hosts(self.owner, "pro_ip_addresses", total_findings="1", overall_status="Active",
                                        active_findings="1")))
        self.assertEqual({"fe80::1%eth0"}, set(self.hosts(self.owner, "pro_ip_addresses", active_findings="0")))
        response = self.get(self.owner, "pro_ip_addresses", data={"o": "-value"})
        self.assertEqual(["fe80::1%eth0", "2001:db8::7", "10.20.30.40"],
                         [row["host"] for row in response.context["page"].object_list])
        response = self.get(self.owner, "pro_domains", data={"o": "nonsense"})
        self.assertEqual(["1.2.3", "app.as4.example"], [row["host"] for row in response.context["page"].object_list])
        # A filter that leaves nothing shows Pro's filtered empty state.
        self.assertContains(self.get(self.owner, "pro_domains", data={"search": "nothing-here"}),
                            "No locations match these filters.")


class CloudResourcesTest(DiscoveryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_rows_are_google_projects_mapped_to_assets_the_user_may_view(self):
        self.assertEqual({"as4-prod", "as4-gone", "as4-named"}, set(self.cloud(self.owner)))
        self.assertEqual({"as4-prod", "as4-hidden-secret-project"}, set(self.cloud(self.teammate)))
        self.assertEqual({"as4-prod", "as4-gone", "as4-named", "as4-hidden-secret-project"}, set(self.cloud(self.admin)))
        self.assertEqual({}, self.cloud(self.bravo_user))
        self.assertEqual({}, self.cloud(self.outsider))
        self.assert_no_secrets(self.get(self.owner, "pro_cloud_resources").content.decode())
        self.assertContains(self.get(self.outsider, "pro_cloud_resources"), "No locations found.")

    def test_counts_sources_and_status_come_from_the_users_records_only(self):
        mine, every = self.cloud(self.owner)["as4-prod"], self.cloud(self.admin)["as4-prod"]
        self.assertEqual(("google-cloud,google-scc", "AS4 Alpha", 1, 1, 2, 1, 1, "Active"),
                         (mine["sources"], mine["asset_names"], mine["total_assets"], mine["active_assets"],
                          mine["total_findings"], mine["active_findings"], mine["mitigated_findings"],
                          mine["overall_status"]))
        self.assertEqual((2, 3, 2), (every["total_assets"], every["total_findings"], every["active_findings"]))
        self.assertIsNotNone(mine["last_seen"])
        gone = self.cloud(self.owner)["as4-gone"]
        self.assertEqual((1, 0, 0, "Mitigated"), (gone["total_assets"], gone["active_assets"], gone["total_findings"],
                                                  gone["overall_status"]))
        self.assertIsNone(gone["last_seen"])
        content = self.get(self.owner, "pro_cloud_resources").content.decode()
        self.assertIn("Google Cloud SCC", content)

    def test_filters_sort_and_search(self):
        self.assertEqual({"as4-prod"}, set(self.cloud(self.owner, search="PROD")))
        self.assertEqual({"as4-gone"}, set(self.cloud(self.owner, overall_status="Mitigated")))
        self.assertEqual({"as4-prod"}, set(self.cloud(self.owner, total_findings="1", total_findings_op="gt")))
        self.assertEqual({}, self.cloud(self.owner, assets="Hidden"))
        response = self.get(self.owner, "pro_cloud_resources", data={"o": "-value"})
        self.assertEqual(["as4-prod", "as4-named", "as4-gone"], [row["project"] for row in response.context["page"].object_list])


class CertificatesTest(DiscoveryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_empty_until_something_writes_the_side_table(self):
        self.assertFalse(Certificate.objects.exists())
        for user in (self.admin, self.owner):
            response = self.get(user, "pro_certificates")
            self.assertEqual(0, response.context["total"])
            self.assertContains(response, "No locations found.")

    def test_rows_are_certificates_seen_on_assets_the_user_may_view(self):
        self.certificate(self.org1, FINGERPRINT, "www.as4.example", (self.alpha, self.hidden),
                         (self.fa_open, self.fa_closed, self.f_hidden))
        self.certificate(self.org1, "cd" * 32, "hidden-secret.as4.example", (self.hidden,), (self.f_hidden,))
        self.certificate(self.org2, "ef" * 32, "bravo-secret.as4.example", (self.bravo,), (self.f_bravo,))
        self.assertEqual({"www.as4.example"}, set(self.certificates(self.owner)))
        self.assertEqual({"www.as4.example", "hidden-secret.as4.example"}, set(self.certificates(self.teammate)))
        self.assertEqual({"bravo-secret.as4.example"}, set(self.certificates(self.bravo_user)))
        self.assertEqual(3, len(self.certificates(self.admin)))
        self.assertEqual({}, self.certificates(self.outsider))
        self.assert_no_secrets(self.get(self.owner, "pro_certificates").content.decode())
        mine, every = self.certificates(self.owner)["www.as4.example"], self.certificates(self.admin)["www.as4.example"]
        self.assertEqual((2, 1, 1, 1, 1, "Active"), (mine.total_findings, mine.active_findings,
                                                     mine.mitigated_findings, mine.total_assets, mine.active_assets,
                                                     mine.overall_status))
        self.assertEqual((3, 2, 2, 2), (every.total_findings, every.active_findings, every.total_assets,
                                        every.active_assets))
        self.assertEqual({"www.as4.example"}, set(self.certificates(self.owner, fingerprint="abab")))
        self.assertEqual({}, self.certificates(self.owner, organization="Org Two"))
        self.assertEqual({"www.as4.example"}, set(self.certificates(self.owner, search="AS4.EXAMPLE")))


class AiInventoryTest(DiscoveryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_catalog_names_are_normalized(self):
        self.assertEqual({}, {name: ai.normalize(name) for name in ai.CATALOG if ai.normalize(name) != name})
        self.assertEqual("langchain-core", ai.normalize(" LangChain__Core "))

    def test_rows_are_the_users_findings_on_catalog_packages_per_asset(self):
        rows = self.ai_rows(self.owner)
        self.assertEqual({("AS4 Alpha", "openai"), ("AS4 Alpha", "langchain-core")}, set(rows))
        openai = rows["AS4 Alpha", "openai"]
        self.assertEqual(("ai_package", "llm_sdk", "OpenAI", "needs_review", 2, 1, "1.0, 1.2", "c0ffee1"),
                         (openai["kind"], openai["category"], openai["provider"], openai["authorization"],
                          openai["findings"], openai["active_findings"], openai["versions"], openai["source_ref"]))
        self.assertIsNone(rows["AS4 Alpha", "langchain-core"]["source_ref"])
        self.assertEqual({("AS4 Hidden Secret", "torch")}, set(self.ai_rows(self.teammate)))
        self.assertEqual({("AS4 Bravo Secret", "openai")}, set(self.ai_rows(self.bravo_user)))
        self.assertEqual(4, len(self.ai_rows(self.admin)))
        self.assertEqual({}, self.ai_rows(self.outsider))
        self.assert_no_secrets(self.get(self.owner, "pro_ai_inventory").content.decode())
        self.assertContains(self.get(self.outsider, "pro_ai_inventory"), "No AI Inventory Yet")

    def test_summary_tiles_and_pills(self):
        response = self.get(self.owner, "pro_ai_inventory")
        tiles = {tile["key"]: tile["value"] for tile in response.context["tiles"]}
        # Only AI packages can be detected: every other kind is unavailable, never 0.
        self.assertEqual({"coding_assistant": None, "mcp_server": None, "model": None, "ai_package": 2,
                          "ai_service": None, "agent_skill": None, "agent_extension": None}, tiles)
        self.assertEqual({"authorized": 0, "unauthorized": 0, "needs_review": 2},
                         {pill["key"]: pill["value"] for pill in response.context["pills"]})
        # The owner's active findings tagged ai-secret (not the closed one, not the hidden asset's).
        self.assertEqual(1, response.context["ai_keys"])
        self.assertEqual(0, self.get(self.outsider, "pro_ai_inventory").context["ai_keys"])
        self.assertEqual(1, self.get(self.teammate, "pro_ai_inventory").context["ai_keys"])
        # The summary counts the whole inventory, not the filtered page.
        filtered = self.get(self.owner, "pro_ai_inventory", data={"provider": "OpenAI"})
        self.assertEqual(1, filtered.context["total"])
        self.assertEqual(2, {tile["key"]: tile["value"] for tile in filtered.context["tiles"]}["ai_package"])

    def test_filters_sort_shadow_and_search(self):
        both = {("AS4 Alpha", "openai"), ("AS4 Alpha", "langchain-core")}
        self.assertEqual({("AS4 Alpha", "openai")}, set(self.ai_rows(self.owner, provider="OpenAI")))
        self.assertEqual({("AS4 Alpha", "langchain-core")}, set(self.ai_rows(self.owner, category="agent_framework")))
        self.assertEqual({("AS4 Alpha", "langchain-core")}, set(self.ai_rows(self.owner, search="chain")))
        self.assertEqual(both, set(self.ai_rows(self.owner, shadow="true")))
        self.assertEqual(both, set(self.ai_rows(self.owner, authorization="needs_review")))
        self.assertEqual({}, self.ai_rows(self.owner, authorization="authorized"))
        self.assertEqual({}, self.ai_rows(self.owner, kind="model"))
        self.assertEqual(both, set(self.ai_rows(self.owner, kind="ai_package")))
        self.assertEqual({("AS4 Alpha", "openai")}, set(self.ai_rows(self.owner, source_ref="c0ff")))
        self.assertEqual({("AS4 Alpha", "openai")}, set(self.ai_rows(self.owner, findings="2")))
        response = self.get(self.owner, "pro_ai_inventory", data={"o": "-name"})
        self.assertEqual(["openai", "langchain-core"], [row["ai_name"] for row in response.context["page"].object_list])
        self.assertContains(self.get(self.owner, "pro_ai_inventory", data={"kind": "model"}),
                            "No AI components match these filters.")


class DiscoveryPagesTest(PinnedRulesListenerMixin, DiscoveryWorld, PinnedMfaClockMixin, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.certificate(cls.org1, FINGERPRINT, "www.as4.example", (cls.alpha,), (cls.fa_open,))

    def test_get_does_not_write(self):
        counts = (Certificate.objects.count(), CertificateAsset.objects.count(), UpstreamRecord.objects.count(),
                  LocationProductReference.objects.count())
        for user in (self.admin, self.owner):
            self.client.force_login(user)
            for name in PAGES:
                with self.subTest(user=user.username, page=name), CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, self.client.get(reverse(name)).status_code)
                self.assertEqual([], [q["sql"][:90] for q in ctx.captured_queries
                                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]])
        self.assertEqual(counts, (Certificate.objects.count(), CertificateAsset.objects.count(),
                                  UpstreamRecord.objects.count(), LocationProductReference.objects.count()))

    def test_pages_answer_get_only(self):
        for name in PAGES:
            with self.subTest(page=name):
                self.assertEqual(405, self.post(self.admin, name).status_code)

    def test_query_counts_are_bounded(self):
        def queries(user, name):
            self.client.force_login(user)
            self.client.get(reverse(name))  # warm the per-process caches
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse(name)).status_code)
            return len(ctx.captured_queries)

        pages = [(user, name) for user in (self.admin, self.owner) for name in PAGES]
        before = list(starmap(queries, pages))
        connector = UpstreamConnector.objects.get(connector_key="google-cloud")
        for i in range(7):
            finding = self.make_finding(self.alpha_test, f"AS4 many {i}", "Medium", component=("torch", f"{i}"))
            product = Product.objects.create(name=f"AS4 many {i}", prod_type=self.org1, description="m")
            product.authorized_users.add(self.owner)
            self.make_finding(self.make_test(product), f"AS4 many ai {i}", "Low", component=("keras", "1"))
            self.url(f"many{i}.as4.example", "x", finding)
            self.url(f"10.0.0.{i}", "x", finding)
            self.cloud_record(connector, f"as4-many-{i}", product, kind=RecordKind.ASSET)
            self.certificate(self.org1, f"{i:02x}" * 32, f"many{i}.as4.example", (self.alpha, product), (finding,))
        self.assertEqual(before, list(starmap(queries, pages)))
        self.assertEqual(9, self.get(self.owner, "pro_domains").context["total"])
        self.assertEqual(10, self.get(self.owner, "pro_cloud_resources").context["total"])
        self.assertEqual(10, self.get(self.owner, "pro_ai_inventory").context["total"])
        self.assertEqual(8, self.get(self.owner, "pro_certificates").context["total"])

    def test_pages_are_paginated(self):
        for i in range(12):
            self.url(f"page{i:02}.as4.example", "p", self.fa_open)
        response = self.get(self.owner, "pro_domains")
        self.assertEqual((10, 14), (len(response.context["page"].object_list), response.context["total"]))
        self.assertEqual(4, len(self.get(self.owner, "pro_domains", data={"page": "2"}).context["page"].object_list))
        self.assertEqual(10, len(self.get(self.owner, "pro_domains", data={"page_size": "100000"})
                                 .context["page"].object_list))

    def test_reads_run_under_the_statement_timeout(self):
        tables = {"pro_cloud_resources": "pro_connectors_upstreamrecord", "pro_ai_inventory": "dojo_finding",
                  "pro_domains": "dojo_url", "pro_ip_addresses": "dojo_url",
                  "pro_certificates": "pro_attack_surface_certificate"}
        self.client.force_login(self.owner)
        for name, table in tables.items():
            def slow(execute, sql, params, many, context, table=table):
                if sql.lstrip().startswith("SELECT") and table in sql:
                    context["cursor"].execute("SELECT pg_sleep(1)")
                return execute(sql, params, many, context)

            with self.subTest(page=name), self.settings(PRO_HIERARCHY_STATEMENT_TIMEOUT_MS=100), \
                    self.assertNoLogs("django.request", level="WARNING"), connection.execute_wrapper(slow):
                response = self.client.get(reverse(name))
            self.assertEqual(503, response.status_code, name)
            self.assertContains(response, TIMEOUT_TEXT, status_code=503)

    def test_nav_items_available_not_locked_and_gated_by_locations_enabled(self):
        # AI Inventory sits in the AGENT SHIELD section since P7 7.3 (unittests.pro.test_agent_shield).
        new = ["attack_surface.cloud_resources", "agent_shield.ai_inventory", "attack_surface.domains",
               "attack_surface.ip_addresses", "attack_surface.certificates"]

        def nav(user):
            return {node["key"]: node for _section, node in shell_services.iter_leaves(shell_services.build_nav(user=user))
                    if node["key"].startswith("attack_surface.") or node["key"] == "agent_shield.ai_inventory"}

        for user in (self.owner, self.outsider, self.admin):
            items = nav(user)
            self.client.force_login(user)
            # Asset Discovery (P8 8.6) needs the connector view permission, as in Pro (unittests.pro.test_attack_surface_devices)
            devices = ["attack_surface.asset_discovery"] if user is self.admin else []
            self.assertEqual(["agent_shield.ai_inventory", "attack_surface.locations", "attack_surface.urls",
                              "attack_surface.dependencies", "attack_surface.source_code",
                              "attack_surface.cloud_resources", "attack_surface.container_images",
                              "attack_surface.domains", "attack_surface.ip_addresses", "attack_surface.certificates",
                              *devices, "attack_surface.components"],
                             [key for key in items if key != "attack_surface.migrate"])
            for key in new:
                with self.subTest(user=user.username, item=key):
                    self.assertFalse(items[key]["locked"])
                    self.assertEqual(200, self.client.get(items[key]["href"]).status_code)
        with override_settings(V3_FEATURE_LOCATIONS=False):
            self.assertFalse(set(new) & set(nav(self.admin)))
            for name in PAGES:
                with self.subTest(page=name):
                    self.assertEqual(404, self.get(self.admin, name).status_code)
