"""Root causes: clustering, coverage (subsumption), scoping, drawer fragments, mute and feedback authorization."""
from django.db import connection
from django.template import Context, Template
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.pro.explorer import rootcauses
from dojo.pro.explorer.filtering import Condition
from dojo.pro.explorer.models import RootCauseFeedback, RootCauseState
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_explorer_vulnerabilities import ExplorerWorldMixin, writes

LIBFOO = "component:libfoo@1.0"


class RootCauseWorldMixin(ExplorerWorldMixin):

    @classmethod
    def build_root_cause_world(cls):
        cls.build_world()
        # libfoo@1.0 on A (two findings, CVE-2099-0101 on both) and on B (one finding) -> a component root cause.
        cls.a1 = cls.make_finding(cls.test_a, "High", title="libfoo A1", component_name="libfoo",
                                  component_version="1.0")
        cls.a2 = cls.make_finding(cls.test_a, "Medium", title="libfoo A2", component_name="LibFoo",
                                  component_version="1.0")
        cls.b1 = cls.make_finding(cls.test_b, "Critical", title="libfoo B1", component_name="libfoo",
                                  component_version="1.0")
        cls.link(cls.a1, "CVE-2099-0101")
        cls.link(cls.a2, "CVE-2099-0101")
        # CVE-2099-0102: one finding on libfoo and one without a component -> not covered.
        cls.link(cls.b1, "CVE-2099-0102")
        cls.bare = cls.make_finding(cls.test_b, "Low", title="bare B", cves=())
        cls.link(cls.bare, "CVE-2099-0102")
        # A lone component without a CVE and only one finding is not a root cause.
        cls.lonely = cls.make_finding(cls.test_a, "Low", title="lonely", component_name="solo", component_version="2")
        # Inactive findings never count.
        cls.closed = cls.make_finding(cls.test_a, "High", title="closed", active=False, is_mitigated=True,
                                      component_name="libfoo", component_version="1.0")


def by_key(rows):
    return {row["identity_key"]: row for row in rows}


class RootCauseClusteringTest(RootCauseWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_root_cause_world()

    def test_parse_and_build_keys(self):
        self.assertEqual(("component", ("@babel/core", "7.0")), rootcauses.parse_key("component:@babel/core@7.0"))
        self.assertEqual(("component", ("foo", "")), rootcauses.parse_key("component:foo@"))
        self.assertEqual(("cve", "CVE-1"), rootcauses.parse_key("cve:CVE-1"))
        self.assertEqual((None, None), rootcauses.parse_key("evil"))
        self.assertEqual((None, None), rootcauses.parse_key("component:noversion"))
        self.assertEqual("component:libfoo@1.0", rootcauses.component_key("LibFoo", "1.0"))
        self.assertEqual("pkg:generic/libfoo@1.0", rootcauses.purl("libfoo", "1.0"))

    def test_component_cluster_groups_case_insensitively_and_counts_active_only(self):
        rows, _order = rootcauses.root_causes(self.admin, include_subsumed=True)
        rows = by_key(rows)
        libfoo = rows[LIBFOO]
        self.assertEqual("component", libfoo["cause_type"])
        self.assertEqual(3, libfoo["active_member_count"])  # a1, a2, b1 (closed is inactive)
        self.assertEqual((2, 1), (libfoo["product_count"], libfoo["organization_count"]))
        self.assertEqual(2, libfoo["cve_count"])
        self.assertEqual("pkg:generic/libfoo@1.0", libfoo["canonical_purl"].lower())  # name as first reported
        self.assertNotIn("component:solo@2", rows)

    def test_covered_cve_is_hidden_unless_requested(self):
        rows = by_key(rootcauses.root_causes(self.admin, include_subsumed=True)[0])
        self.assertEqual(LIBFOO, rows["cve:CVE-2099-0101"]["subsumed_by_key"])
        self.assertEqual(rows[LIBFOO]["display_name"], rows["cve:CVE-2099-0101"]["subsumed_by_name"])
        self.assertIsNone(rows["cve:CVE-2099-0102"]["subsumed_by_key"])  # one member has no component
        default = by_key(rootcauses.root_causes(self.admin)[0])
        self.assertNotIn("cve:CVE-2099-0101", default)
        self.assertIn("cve:CVE-2099-0102", default)

    def test_reader_sees_only_authorized_members(self):
        rows = by_key(rootcauses.root_causes(self.reader, include_subsumed=True)[0])
        self.assertEqual(2, rows[LIBFOO]["active_member_count"])
        self.assertEqual(1, rows[LIBFOO]["product_count"])
        self.assertNotIn("cve:CVE-2099-0102", rows)
        self.assertEqual([], rootcauses.root_causes(self.outsider, include_subsumed=True)[0])
        self.assertIsNone(rootcauses.root_cause(self.outsider, LIBFOO))

    def test_filters_and_sorting(self):
        rows = rootcauses.root_causes(self.admin, include_subsumed=True,
                                      conditions=[Condition("cause_type", "in", ["cve"])])[0]
        self.assertEqual({"cve"}, {row["cause_type"] for row in rows})
        rows = rootcauses.root_causes(self.admin, conditions=[Condition("product", "in", [str(self.asset_b.id)])])[0]
        self.assertEqual({LIBFOO, "cve:CVE-2099-0102"}, {row["identity_key"] for row in rows})
        self.assertEqual(3, by_key(rows)[LIBFOO]["active_member_count"])  # counts stay whole-cluster
        rows, order = rootcauses.root_causes(self.admin, order="-active_member_count")
        self.assertEqual(LIBFOO, rows[0]["identity_key"])
        _rows, order = rootcauses.root_causes(self.admin, order="password")
        self.assertEqual(rootcauses.DEFAULT_ORDER, order)
        self.assertEqual([LIBFOO], [row["identity_key"] for row in rootcauses.root_causes(self.admin, search="LIBF")[0]])

    def test_unscored_cluster_falls_back_to_severity(self):
        row = rootcauses.root_cause(self.admin, "cve:CVE-2099-0102")
        if row["max_priority"] is None:
            self.assertEqual(("severity", 100), (row["score_basis"], row["severity_score"]))  # worst is Critical
        else:
            self.assertEqual("priority", row["score_basis"])

    def test_rejected_edge_leaves_the_counts(self):
        RootCauseFeedback.objects.create(identity_key=LIBFOO, finding=self.b1, status="rejected", user=self.admin)
        rows = by_key(rootcauses.root_causes(self.admin, include_subsumed=True)[0])
        self.assertEqual((2, 1), (rows[LIBFOO]["active_member_count"], rows[LIBFOO]["product_count"]))
        self.assertEqual(2, rootcauses.root_cause(self.admin, LIBFOO)["active_member_count"])
        # Still listed in the drawer so it can be re-confirmed.
        self.assertIn(self.b1.id, set(rootcauses.explained_findings(self.admin, LIBFOO).values_list("id", flat=True)))

    def test_finding_root_causes_card(self):
        keys = [cause["identity_key"] for cause in rootcauses.finding_root_causes(self.admin, self.a1)]
        self.assertEqual([LIBFOO, "cve:CVE-2099-0101"], keys)
        RootCauseFeedback.objects.create(identity_key=LIBFOO, finding=self.a1, status="rejected")
        keys = [cause["identity_key"] for cause in rootcauses.finding_root_causes(self.admin, self.a1)]
        self.assertEqual(["cve:CVE-2099-0101"], keys)
        self.assertEqual([], rootcauses.finding_root_causes(self.admin, self.closed))
        self.assertEqual([], rootcauses.finding_root_causes(self.outsider, self.a1))
        html = Template("{% load pro_explorer %}{% finding_root_causes finding %}").render(
            Context({"request": type("R", (), {"user": self.admin})(), "finding": self.bare}))
        self.assertIn("CVE-2099-0102", html)

    def test_mute_requires_edit_on_every_member(self):
        self.assertTrue(rootcauses.can_manage(self.admin, LIBFOO))
        self.assertFalse(rootcauses.can_manage(self.reader, LIBFOO))  # cannot edit B's finding
        self.assertFalse(rootcauses.can_manage(self.outsider, LIBFOO))


class RootCausePagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, RootCauseWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_root_cause_world()

    def test_list_renders_without_writes(self):
        self.client.force_login(self.admin)
        with CaptureQueriesContext(connection) as captured:
            response = self.client.get(reverse("pro_root_causes"))
        self.assertEqual(200, response.status_code)
        self.assertEqual([], writes(captured))
        self.assertLess(len(captured.captured_queries), 45)
        self.assertIn("libfoo@1.0", response.content.decode().lower())
        self.assertContains(response, "Show Covered CVEs")
        self.assertNotContains(response, "CVE-2099-0101")
        response = self.client.get(reverse("pro_root_causes"), {"include_subsumed": "yes"})
        self.assertIn("covered by libfoo@1.0", response.content.decode().lower())

    def test_drawer_fragments(self):
        self.client.force_login(self.admin)
        for name, params in (("pro_root_cause_detail", {}), ("pro_root_cause_breakdown", {"kind": "products"}),
                             ("pro_root_cause_breakdown", {"kind": "organizations"}),
                             ("pro_root_cause_findings", {"product": self.asset_a.id})):
            response = self.client.get(reverse(name), {"key": LIBFOO, **params})
            self.assertEqual(200, response.status_code, name)
        response = self.client.get(reverse("pro_root_cause_detail"), {"key": LIBFOO})
        self.assertContains(response, "CVE-2099-0101")
        self.assertContains(response, "Mute")
        response = self.client.get(reverse("pro_root_cause_findings"), {"key": LIBFOO, "product": self.asset_a.id})
        self.assertContains(response, self.a1.title)
        self.assertNotContains(response, self.b1.title)
        self.assertEqual(404, self.client.get(reverse("pro_root_cause_detail"), {"key": "component:solo@2"}).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_root_cause_detail"), {"key": "nonsense"}).status_code)

    def test_drawer_is_scoped(self):
        self.client.force_login(self.reader)
        response = self.client.get(reverse("pro_root_cause_findings"), {"key": LIBFOO})
        self.assertContains(response, self.a1.title)
        self.assertNotContains(response, self.b1.title)
        self.assertEqual(404, self.client.get(reverse("pro_root_cause_detail"),
                                              {"key": "cve:CVE-2099-0102"}).status_code)
        self.client.force_login(self.outsider)
        self.assertEqual(404, self.client.get(reverse("pro_root_cause_detail"), {"key": LIBFOO}).status_code)

    def test_mute_and_unmute_persist(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_root_cause_mute"), {"key": LIBFOO, "reason": "Upgrade planned"})
        self.assertEqual(302, response.status_code)
        state = RootCauseState.objects.get(identity_key=LIBFOO)
        self.assertEqual((True, "Upgrade planned", self.admin.id), (state.muted, state.mute_reason, state.muted_by_id))
        rows = by_key(rootcauses.root_causes(self.admin)[0])
        self.assertTrue(rows[LIBFOO]["muted"])
        self.client.post(reverse("pro_root_cause_mute"), {"key": LIBFOO, "action": "unmute"})
        self.assertFalse(RootCauseState.objects.get(identity_key=LIBFOO).muted)

    def test_mute_denied_without_edit_on_every_member(self):
        self.client.force_login(self.reader)
        response = self.client.post(reverse("pro_root_cause_mute"), {"key": LIBFOO})
        self.assertIn(response.status_code, (400, 403))
        self.assertFalse(RootCauseState.objects.exists())
        self.assertEqual(405, self.client.get(reverse("pro_root_cause_mute"), {"key": LIBFOO}).status_code)

    def test_feedback_confirm_reject_and_authorization(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_root_cause_feedback"),
                                    {"key": LIBFOO, "finding": self.b1.id, "status": "rejected"})
        self.assertEqual(302, response.status_code)
        self.assertEqual("rejected", RootCauseFeedback.objects.get(identity_key=LIBFOO, finding=self.b1).status)
        self.client.post(reverse("pro_root_cause_feedback"), {"key": LIBFOO, "finding": self.b1.id, "status": "confirmed"})
        self.assertEqual("confirmed", RootCauseFeedback.objects.get(identity_key=LIBFOO, finding=self.b1).status)
        # Not a member of the root cause.
        self.assertEqual(404, self.client.post(reverse("pro_root_cause_feedback"),
                                               {"key": LIBFOO, "finding": self.bare.id, "status": "rejected"}).status_code)
        self.assertEqual(404, self.client.post(reverse("pro_root_cause_feedback"),
                                               {"key": LIBFOO, "finding": self.b1.id, "status": "maybe"}).status_code)
        # A reader of A can neither see B's finding nor edit A's (view-only legacy authorization).
        self.client.force_login(self.reader)
        self.assertEqual(404, self.client.post(reverse("pro_root_cause_feedback"),
                                               {"key": LIBFOO, "finding": self.b1.id, "status": "rejected"}).status_code)
        response = self.client.post(reverse("pro_root_cause_feedback"),
                                    {"key": LIBFOO, "finding": self.a1.id, "status": "rejected"})
        if rootcauses.editable_finding_ids(self.reader, [self.a1.id]):
            self.assertEqual(302, response.status_code)
        else:
            self.assertIn(response.status_code, (400, 403))
            self.assertFalse(RootCauseFeedback.objects.filter(finding=self.a1).exists())
