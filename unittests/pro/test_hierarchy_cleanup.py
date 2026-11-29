"""
Deeper Hierarchy Cleanup (P8 8.4; remediation-explorer.md "Deeper Hierarchy Cleanup"): the Advisor > Hierarchy routes
that answered 404 not_available. h9 Possible Duplicates with its pairs, not copies and restore; the group and row name
checks; labels and precision; shadow mode; the routes still not built.
"""
import json
from unittest.mock import patch

from crum import get_current_user
from django.apps import apps
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APIClient

from dojo.authorization import query_filters
from dojo.models import Dojo_User, Engagement, Finding, Product, Product_Type, Test
from dojo.pro.hierarchy import checks
from dojo.pro.hierarchy.models import HierarchyCheckRun, HierarchyHealthSettings, HierarchySuggestion
from dojo.pro.hierarchy.tasks import run_hierarchy_checks
from dojo.pro.rbac.models import Product_Type_Member
from dojo.pro.shell import services as shell
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld, role
from unittests.pro.test_hierarchy import WRITES
from unittests.pro.test_hierarchy_suggestions import API, SUGGESTIONS, SuggestionMixin

PAIR_KEYS = {"pair", "status", "position", "count", "previous", "next", "sides", "shared", "fixes", "marked"}
SIDE_KEYS = {"id", "name", "organization", "created", "engagements", "active_findings"}
LABEL_KEYS = {"verdict", "note", "check_version", "kind", "labeled_by", "labeled_at", "counts", "not_counted_reason"}
PRECISION_KEYS = {"check", "version", "registered", "gate_percent", "gate_kinds", "labeled", "right", "wrong", "unclear",
                  "right_percent", "needed", "not_counted", "status"}
COMMON = [f"common-{i}" for i in range(12)]


def model(name):
    """Looked up at run time: the module imports on code that does not have the P8 8.4 models yet."""
    return apps.get_model("pro_hierarchy", name)


def add_findings(world, product, hashes, *, active=True):
    """One test of ``product`` holding a finding per hash code (hash_code written after the save computes its own)."""
    test = world.make_test(product)
    for hash_code in hashes:
        finding = Finding.objects.create(title=f"{product.name} {hash_code}", test=test, severity="High",
                                         reporter=world.admin, active=active)
        Finding.objects.filter(pk=finding.pk).update(hash_code=hash_code)


class DuplicateWorld(SuggestionMixin):

    """
    The suggestion world plus AH Dup Org: dup-a and dup-b hold the 12 common hash codes and one of their own, dup-e
    exactly the 12 (pairs a-e and b-e share 12 of 13, a-b 12 of 14), dup-c shares 3 with them and holds 12 of them
    on inactive findings only, dup-d shares nothing. The editors can edit AH Dup Org.
    """

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.dup = Product_Type.objects.create(name="AH Dup Org")
        cls.dup.authorized_users.add(cls.editor, cls.editor2)
        cls.d = {name: Product.objects.create(name=name, prod_type=cls.dup, description=name)
                 for name in ("dup-a", "dup-b", "dup-c", "dup-d", "dup-e")}
        add_findings(cls, cls.d["dup-a"], [*COMMON, "only-a"])
        add_findings(cls, cls.d["dup-b"], [*COMMON, "only-b"])
        add_findings(cls, cls.d["dup-e"], COMMON)
        add_findings(cls, cls.d["dup-c"], COMMON[:3])
        add_findings(cls, cls.d["dup-c"], COMMON, active=False)
        add_findings(cls, cls.d["dup-d"], ["only-d"])

    def setUp(self):
        super().setUp()
        HierarchyHealthSettings.objects.filter(pk=1).update(duplicate_min_shared_hashes=10,
                                                             duplicate_min_jaccard_percent=80)

    def key(self, first, second):
        low, high = sorted((self.d[first].id, self.d[second].id))
        return f"{low}-{high}"

    def dup_suggestion(self, **kwargs):
        self.run_checks("organization", self.dup.id)
        return self.one("h9", self.dup, **kwargs)

    def stored_pairs(self, suggestion):
        suggestion.refresh_from_db()
        return [(p["pair"], p["shared"], p["jaccard_percent"]) for p in suggestion.params.get("pairs", [])]

    def pair(self, user, suggestion, key):
        return self.get(user, f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/")

    def mark(self, user, suggestion, key, action="not_copies"):
        return self.post(user, f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/{action}/")

    def hide_findings(self, user, *products):
        """The findings of ``products`` are hidden from ``user`` (the assets stay visible), as an RBAC plugin."""
        key = "finding.get_authorized_findings"
        original = query_filters.get_auth_filter(key)
        hidden = [p.id for p in products]

        def restricted(permission, user=None, _original=original):
            rows = _original(permission, user=user) if _original else Finding.objects.all().order_by("id")
            acting = user if user is not None else get_current_user()
            if acting is not None and acting.pk == hidden_from:
                return rows.exclude(test__engagement__product_id__in=hidden)
            return rows

        hidden_from = user.pk
        query_filters.register_auth_filter(key, restricted, override=True)
        self.addCleanup(query_filters.register_auth_filter, key, original, override=True)

    def check_task(self):
        """Check Now's task, run directly (Celery RULES: the dispatched function called by the test)."""
        run = HierarchyCheckRun.objects.create(scope_type="organization", scope_id=self.dup.id)
        return run_hierarchy_checks(run.id)

    def reads(self, user, suggestion):
        """Everything ``user`` reads about suggestions: each tab, the h9 detail, rows and a-b pair, the counts."""
        found = {}
        for tab in ("open", "applied", "dismissed"):
            body = self.get(user, SUGGESTIONS, tab=tab, limit=100).json()
            found[tab] = (body["count"], [(r["id"], r["check"], r["kind"], r["status"], r["assets_affected"],
                                           json.dumps(r["params"], sort_keys=True)) for r in body["results"]])
        base = f"{SUGGESTIONS}{suggestion.id}/"
        for name, path in (("detail", base), ("rows", f"{base}rows/"),
                           ("pair", f"{base}pairs/{self.key('dup-a', 'dup-b')}/")):
            response = self.get(user, path)
            body = response.json()
            if isinstance(body, dict):
                body = {k: v for k, v in body.items() if k not in {"updated_at", "last_seen_at", "status_changed_at"}}
            found[name] = (response.status_code, json.dumps(body, sort_keys=True, default=str))
        health = self.get(user, f"{API}health/").json()
        found["health"] = (health["tabs"], health["open"], [s["id"] for s in health["top"]])
        page = self.client_for(user).get(reverse("pro_advisor_hierarchy")).context
        found["page"] = ([(t["key"], t["count"]) for t in page["tabs"]], page["open_count"], page["total"])
        return found

    def scenario(self, viewer, suggestion):
        """Reads, a not_copies, Check Now, reads, a restore, Check Now, reads: what ``viewer`` gets back."""
        ab = self.key("dup-a", "dup-b")
        steps = [self.reads(viewer, suggestion)]
        marked = self.mark(viewer, suggestion, ab)
        steps.append((marked.status_code, json.dumps(self.shown(marked.json()), sort_keys=True)))
        self.check_task()
        steps.append(self.reads(viewer, suggestion))
        restored = self.mark(viewer, suggestion, ab, "restore")
        steps.append((restored.status_code, json.dumps(self.shown(restored.json()), sort_keys=True)))
        self.check_task()
        steps.append(self.reads(viewer, suggestion))
        return steps

    SHOWN = ("status", "params", "facts", "assets_affected", "confidence", "informational", "previewable",
             "fallback_title", "fallback_rationale")

    def shown(self, body):
        return {key: body.get(key) for key in self.SHOWN} if isinstance(body, dict) and "status" in body else body

    def assert_answers_do_not_depend_on_hidden_pairs(self, hide):
        """
        ``hide`` makes dup-e (asset or findings) hidden from the editor. Their answers are the same with the hidden
        pairs a-e and b-e and without them (dup-e keeping one finding of its own); the admin's are not.
        """
        hide(self.editor, self.d["dup-e"])
        self.check_task()
        suggestion = self.one("h9", self.dup)
        with_hidden = self.scenario(self.editor, suggestion)
        admin_with = self.get(self.admin, f"{SUGGESTIONS}{suggestion.id}/").json()["params"]["count"]
        model("HierarchyPairSuppression").objects.all().delete()
        add_findings(self, self.d["dup-e"], ["only-e"])
        Finding.objects.filter(test__engagement__product=self.d["dup-e"], hash_code__in=COMMON).update(active=False)
        without_hidden = self.scenario(self.editor, suggestion)
        self.assertEqual(len(with_hidden), len(without_hidden))
        for step, (first, second) in enumerate(zip(with_hidden, without_hidden, strict=True)):
            with self.subTest(step=step):
                self.assertEqual(first, second)
        # Nothing about the h9 suggestion reaches this viewer; the admin sees it change.
        self.assertEqual(404, with_hidden[0]["detail"][0])
        self.assertNotIn(suggestion.id, [row[0] for row in with_hidden[0]["open"][1]])
        admin_without = self.get(self.admin, f"{SUGGESTIONS}{suggestion.id}/").json()["params"]["count"]
        self.assertEqual((3, 1), (admin_with, admin_without))


class DuplicateCheckTest(DuplicateWorld, DojoTestCase):

    def test_h9_pairs_assets_whose_active_findings_mostly_match(self):
        suggestion = self.dup_suggestion()
        self.assertEqual(("possible_duplicates", True, "info", 3),
                         (suggestion.kind, suggestion.informational, suggestion.confidence, suggestion.assets_affected))
        # Highest share first: a-e and b-e share 12 of 13 (92.3%), a-b 12 of 14 (85.7%). dup-c's 3 active codes are
        # too few and its 12 inactive ones do not count; dup-d shares nothing.
        self.assertEqual([(self.key("dup-a", "dup-e"), 12, 92.3), (self.key("dup-b", "dup-e"), 12, 92.3),
                          (self.key("dup-a", "dup-b"), 12, 85.7)], self.stored_pairs(suggestion))
        self.assertEqual("3 pairs of assets in AH Dup Org may be copies of each other", suggestion.fallback_title)
        # The share threshold: at 90% only the two 92.3% pairs are left.
        HierarchyHealthSettings.objects.filter(pk=1).update(duplicate_min_jaccard_percent=90)
        self.run_checks("organization", self.dup.id)
        self.assertEqual([self.key("dup-a", "dup-e"), self.key("dup-b", "dup-e")],
                         [p for p, _s, _j in self.stored_pairs(suggestion)])
        # A hash code more assets hold than MAX_DUPLICATE_HASH_ASSETS is not counted: with a cap of 3, the three common
        # codes dup-c also holds (four holders) drop out, 9 shared codes are left, fewer than 10, and the suggestion is
        # resolved.
        with patch("dojo.pro.hierarchy.checks.MAX_DUPLICATE_HASH_ASSETS", 3):
            self.run_checks("organization", self.dup.id)
        suggestion.refresh_from_db()
        self.assertEqual("resolved", suggestion.status)
        # Past the row cap the check skips the organization and leaves its suggestion as it is.
        reopened = self.dup_suggestion(status="open")
        with patch("dojo.pro.hierarchy.checks.MAX_DUPLICATE_ROWS", 5):
            run = self.run_checks("organization", self.dup.id)
        self.assertEqual("partial", run.status)
        self.assertIn(("h9", self.dup.id, "too_many_findings"),
                      {(s["check"], s["scope_id"], s["code"]) for s in run.result["skipped_checks"]})
        reopened.refresh_from_db()
        self.assertEqual("open", reopened.status)

    def test_pair_view_shape_place_and_counts(self):
        suggestion = self.dup_suggestion()
        first, second, third = self.key("dup-a", "dup-e"), self.key("dup-b", "dup-e"), self.key("dup-a", "dup-b")
        response = self.pair(self.editor, suggestion, second)
        self.assertEqual(200, response.status_code, response.content)
        body = response.json()
        self.assertEqual(PAIR_KEYS, set(body))
        self.assertEqual((second, "open", 2, 3, first, third, [], None),
                         (body["pair"], body["status"], body["position"], body["count"], body["previous"],
                          body["next"], body["fixes"], body["marked"]))
        self.assertEqual({"findings": 12, "jaccard_percent": 92.3, "same_name": False}, body["shared"])
        for side in body["sides"]:
            self.assertEqual(SIDE_KEYS, set(side))
        self.assertEqual([("dup-b", "AH Dup Org", 1, 13), ("dup-e", "AH Dup Org", 1, 12)],
                         [(s["name"], s["organization"]["name"], s["engagements"], s["active_findings"])
                          for s in body["sides"]])
        # Not one of its pairs, reversed, malformed, or another suggestion's: 404.
        low, high = second.split("-")
        for bad in (self.key("dup-a", "dup-c"), f"{high}-{low}", "1", "0-0", "x-y"):
            with self.subTest(pair=bad):
                self.assertEqual(404, self.pair(self.editor, suggestion, bad).status_code)
        flat = self.flat_suggestion()
        self.assertEqual(404, self.pair(self.editor, flat, second).status_code)
        self.assertEqual(403, self.pair(self.outsider, suggestion, second).status_code)

    def test_not_copies_and_restore_resolve_reopen_and_change_nothing_twice(self):
        suggestion = self.dup_suggestion()
        first, second, third = self.key("dup-a", "dup-e"), self.key("dup-b", "dup-e"), self.key("dup-a", "dup-b")
        response = self.mark(self.editor, suggestion, first)
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(("open", 2, 3), (response.json()["status"], response.json()["params"]["count"],
                                          response.json()["assets_affected"]))
        suppressions = model("HierarchyPairSuppression").objects
        self.assertEqual([(first, self.editor.id)], [(str(s), s.created_by_id) for s in suppressions.all()])
        self.assertEqual(200, self.mark(self.editor, suggestion, first).status_code)  # already marked: unchanged
        self.assertEqual(1, suppressions.count())
        body = self.pair(self.editor, suggestion, first).json()
        self.assertEqual(("not_copies", None, None, second, "ah-editor"),
                         (body["status"], body["position"], body["previous"], body["next"], body["marked"]["by"]))
        # The next check leaves the marked pair out.
        self.run_checks("organization", self.dup.id)
        self.assertEqual([second, third], [p for p, _s, _j in self.stored_pairs(suggestion)])
        # With no pair left open the suggestion is resolved; restoring one opens it again.
        self.mark(self.editor, suggestion, second)
        response = self.mark(self.editor2, suggestion, third)
        self.assertEqual("resolved", response.json()["status"])
        response = self.mark(self.editor, suggestion, third, "restore")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual(("open", 1), (response.json()["status"], response.json()["params"]["count"]))
        self.assertEqual(2, suppressions.count())
        self.assertEqual(200, self.mark(self.editor, suggestion, third, "restore").status_code)  # not marked: unchanged
        self.assertEqual(2, suppressions.count())
        # Only an open suggestion's pairs are marked; editors of the organization only.
        self.post(self.editor, f"{SUGGESTIONS}{suggestion.id}/dismiss/", {"reason": "intentional"})
        response = self.mark(self.editor, suggestion, third)
        self.assertEqual((409, "not_open"), (response.status_code, response.json()["code"]))
        self.assertEqual(403, self.mark(self.outsider, suggestion, third).status_code)
        self.dup.authorized_users.remove(self.editor2)
        self.assertEqual(404, self.mark(self.editor2, suggestion, second, "restore").status_code)
        self.assertEqual(2, suppressions.count())

    def test_viewers_see_and_count_only_pairs_they_see_whole(self):
        suggestion = self.dup_suggestion()
        hidden_pair, visible_pair = self.key("dup-a", "dup-e"), self.key("dup-a", "dup-b")
        # A viewer who sees every asset and finding of the Organization sees all three pairs.
        self.assertEqual(3, self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/").json()["params"]["count"])
        # Round 3 (review): missing one asset, the editor sees no h9 suggestion at all, not even the pair they see.
        self.hide(self.editor, self.d["dup-e"])
        base = f"{SUGGESTIONS}{suggestion.id}/"
        for path in (base, f"{base}rows/", f"{base}pairs/{hidden_pair}/", f"{base}pairs/{visible_pair}/"):
            with self.subTest(path=path):
                self.assertEqual(404, self.get(self.editor, path).status_code)
        self.assertEqual(404, self.mark(self.editor, suggestion, visible_pair).status_code)
        self.assertFalse(model("HierarchyPairSuppression").objects.exists())
        self.assertNotIn(suggestion.id, [s["id"] for s in self.get(self.editor, SUGGESTIONS, limit=100).json()["results"]])
        self.assertEqual(3, self.get(self.admin, f"{SUGGESTIONS}{suggestion.id}/").json()["params"]["count"])

    # ---- review fixes (P8 8.4 rounds 2 and 3) ---------------------------------------------------------------

    def test_a_partial_viewer_learns_nothing_from_hidden_pairs_and_can_restore_what_they_marked(self):
        # Round 3 (review): h9 is shown only to viewers who see every asset and finding of the Organization, so a
        # viewer missing one asset gets the same answers (none about h9) with or without hidden pairs, before and
        # after Check Now; they cannot mark, so there is nothing of theirs to restore.
        self.assert_answers_do_not_depend_on_hidden_pairs(self.hide)

    def test_a_viewer_missing_findings_of_one_asset_learns_nothing_from_hidden_pairs(self):
        self.assert_answers_do_not_depend_on_hidden_pairs(self.hide_findings)

    def test_suppressions_belong_to_their_organization(self):
        suggestion = self.dup_suggestion()
        ae = self.key("dup-a", "dup-e")
        self.mark(self.editor, suggestion, ae)
        # dup-a and dup-e move to AH Dup Two, which the editors edit too; its check suggests a-e there.
        dup2 = Product_Type.objects.create(name="AH Dup Two")
        dup2.authorized_users.add(self.editor, self.editor2)
        Product.objects.filter(id__in=[self.d["dup-a"].id, self.d["dup-e"].id]).update(prod_type=dup2)
        self.run_checks("organization", dup2.id)
        moved = self.one("h9", dup2)
        self.assertEqual([ae], [p["pair"] for p in moved.params["pairs"]])
        response = self.mark(self.editor2, moved, ae)
        self.assertEqual(200, response.status_code, response.content)
        suppressions = model("HierarchyPairSuppression").objects
        self.assertTrue(suppressions.filter(organization=dup2, low_id=int(ae.split("-")[0])).exists())
        self.run_checks("organization", dup2.id)
        self.assertFalse(self.found("h9", dup2, status="open").exists())
        # The first Organization's suggestion no longer holds the moved pair: no view, no restore, Org Two's mark kept.
        self.assertEqual(404, self.pair(self.editor, suggestion, ae).status_code)
        self.assertEqual(404, self.mark(self.editor, suggestion, ae, "restore").status_code)
        self.assertEqual(404, self.mark(self.editor, suggestion, ae).status_code)
        self.assertTrue(suppressions.filter(organization=dup2).exists())

    def test_duplicate_check_skips_an_organization_past_its_work_caps(self):
        suggestion = self.dup_suggestion()
        before = self.stored_pairs(suggestion)
        for cap, code in (("MAX_DUPLICATE_CANDIDATES", "too_many_pairs"), ("MAX_DUPLICATE_ASSETS", "too_many_assets")):
            with self.subTest(cap=cap), patch(f"dojo.pro.hierarchy.checks.{cap}", 2, create=True):
                run = self.run_checks("organization", self.dup.id)
                self.assertEqual("partial", run.status)
                self.assertIn(("h9", self.dup.id, code),
                              {(s["check"], s["scope_id"], s["code"]) for s in run.result["skipped_checks"]})
                suggestion.refresh_from_db()
                self.assertEqual(("open", before), (suggestion.status, self.stored_pairs(suggestion)))


class NameCheckTest(SuggestionMixin, DojoTestCase):

    def name(self, user, suggestion, gid, name):
        return self.get(user, f"{SUGGESTIONS}{suggestion.id}/groups/{gid}/name/", name=name)

    def test_group_name_lands_new_taken_hidden_or_in_another_group(self):
        suggestion = self.flat_suggestion()
        gids = {g["name"]: g["gid"] for g in suggestion.groups}
        webshop = gids["webshop"]
        cases = (("Brand New Parent", {"lands_in": "new"}),
                 ("GATEWAY", {"lands_in": "group", "group": {"gid": gids["gateway"], "name": "gateway"}}),
                 ("misc", {"lands_in": "taken"}))
        for name, expected in cases:
            with self.subTest(name=name):
                response = self.name(self.editor, suggestion, webshop, name)
                self.assertEqual((200, expected), (response.status_code, response.json()))
        secret = Product.objects.create(name="ah-secret-name", prod_type=self.empty, description="s")
        self.hide(self.editor, secret)
        self.assertEqual({"lands_in": "existing_hidden"}, self.name(self.editor, suggestion, webshop,
                                                                    "ah-secret-name").json())
        self.assertEqual({"lands_in": "taken"}, self.name(self.admin, suggestion, webshop, "ah-secret-name").json())
        # Read under the viewer's draft: after renaming gateway to Edge, Edge is that group's.
        preview = self.preview(self.editor, suggestion, {"group_renames": {gids["gateway"]: "Edge"}})
        self.assertEqual(200, preview.status_code, preview.content)
        self.assertEqual({"lands_in": "group", "group": {"gid": gids["gateway"], "name": "Edge"}},
                         self.name(self.editor, suggestion, webshop, "edge").json())
        self.assertEqual({"lands_in": "new"}, self.name(self.editor2, suggestion, webshop, "edge").json())
        # A bad name, an unknown group, a group that exists already, someone who edits no organization.
        response = self.name(self.editor, suggestion, webshop, "   ")
        self.assertEqual(400, response.status_code)
        self.assertIn("name", response.json())
        self.assertEqual(404, self.name(self.editor, suggestion, "nope", "x").status_code)
        self.run_checks("organization", self.fam.id)
        family = self.one("h3", self.fam)
        existing = next(g["gid"] for g in family.groups if g["existing_id"] is not None)
        response = self.name(self.editor, family, existing, "Other")
        self.assertEqual((400, "invalid"), (response.status_code, response.json()["code"]))
        self.assertEqual(403, self.name(self.outsider, suggestion, webshop, "x").status_code)

    def test_row_name_free_same_or_taken_for_rows_the_viewer_sees(self):
        self.run_checks("organization", self.flat.id)
        priority = self.one("h6", self.flat)
        row = self.flat_assets["webshop-a"]
        url = f"{SUGGESTIONS}{priority.id}/rows/{row.id}/name/"
        for name, status in (("webshop-a", "same"), ("gateway-b", "taken"), ("AH Other", "taken"),
                             ("webshop-a2", "free")):
            with self.subTest(name=name):
                response = self.get(self.editor, url, name=name)
                self.assertEqual((200, {"status": status}), (response.status_code, response.json()))
        Product.objects.filter(id=self.flat_assets["misc"].id).update(business_criticality="high", user_records=1,
                                                                      revenue=1)
        not_listed = self.flat_assets["misc"]
        self.assertEqual(404, self.get(self.editor, f"{SUGGESTIONS}{priority.id}/rows/{not_listed.id}/name/",
                                       name="x").status_code)
        self.hide(self.editor, row)
        self.assertEqual(404, self.get(self.editor, url, name="x").status_code)
        response = self.get(self.editor, f"{SUGGESTIONS}{self.flat_suggestion().id}/rows/{row.id}/name/", name="x")
        self.assertEqual((400, "no_rows"), (response.status_code, response.json()["code"]))


class LabelPrecisionTest(SuggestionMixin, DojoTestCase):

    def label(self, user, suggestion, **body):
        url = f"{SUGGESTIONS}{suggestion.id}/label/"
        return self.post(user, url, body) if body else self.get(user, url)

    def test_labels_are_for_superusers_replace_and_say_whether_they_count(self):
        suggestion = self.flat_suggestion()
        self.assertEqual(403, self.label(self.editor, suggestion).status_code)
        self.assertEqual(403, self.label(self.editor, suggestion, verdict="right").status_code)
        self.assertEqual({"label": None}, self.label(self.admin, suggestion).json())
        body = self.label(self.admin, suggestion, verdict="right", note="clean grouping").json()["label"]
        self.assertEqual(LABEL_KEYS, set(body))
        self.assertEqual(("right", "clean grouping", 1, "flat_organization", {"id": self.admin.id,
                                                                            "username": "ah-admin"}, True, None),
                         (body["verdict"], body["note"], body["check_version"], body["kind"], body["labeled_by"],
                          body["counts"], body["not_counted_reason"]))
        self.assertEqual("wrong", self.label(self.admin, suggestion, verdict="wrong").json()["label"]["verdict"])
        self.assertEqual(1, model("HierarchySuggestionLabel").objects.count())
        self.assertEqual(400, self.label(self.admin, suggestion, verdict="maybe").status_code)
        # A newer check version, or a suggestion the check now classifies differently, keeps the label uncounted.
        newer = {**checks.BY_KEY, "h2": checks.Check("h2", "Large Flat Organization", structural=True, version=2)}
        with patch.object(checks, "BY_KEY", newer):
            self.assertEqual((False, "earlier_version"), tuple(
                self.label(self.admin, suggestion).json()["label"][k] for k in ("counts", "not_counted_reason")))
        HierarchySuggestion.objects.filter(id=suggestion.id).update(kind="name_families")
        self.assertEqual((False, "kind_changed"), tuple(
            self.label(self.admin, suggestion).json()["label"][k] for k in ("counts", "not_counted_reason")))

    def test_precision_counts_labels_against_the_gates(self):
        def suggestion(check, kind, number):
            return HierarchySuggestion.objects.create(check_key=check, kind=kind, scope_type="organization",
                                                      scope_id=self.flat.id, organization=self.flat,
                                                      target_key=f"t:{check}:{number}", fallback_title="t",
                                                      status="resolved")

        labels = model("HierarchySuggestionLabel").objects
        self.assertEqual(403, self.get(self.editor, f"{API}health/precision/").status_code)
        for number, (check, kind, verdict) in enumerate((("h2", "flat_organization", "right"),
                                                        ("h2", "flat_organization", "unclear"),
                                                        ("h9", "possible_duplicates", "right"),
                                                        ("h9", "possible_duplicates", "right"),
                                                        ("h6", "priority_data", "wrong"))):
            labels.create(suggestion=suggestion(check, kind, number), verdict=verdict, check_version=1, kind=kind,
                          labeled_by=self.admin, labeled_at="2026-11-01T00:00:00Z")
        labels.create(suggestion=suggestion("h2", "flat_organization", 9), verdict="right", check_version=0,
                      kind="flat_organization", labeled_at="2026-11-01T00:00:00Z")
        labels.create(suggestion=suggestion("h9", "possible_duplicates", 10), verdict="wrong", check_version=1,
                      kind="duplicate_merge", labeled_at="2026-11-01T00:00:00Z")
        with patch("dojo.pro.hierarchy.suggestions.PRECISION_SAMPLE_SIZE", 2):
            body = self.get(self.admin, f"{API}health/precision/").json()
        self.assertEqual(2, body["sample_size"])
        rows = {row["check"]: row for row in body["checks"]}
        self.assertEqual([c.key for c in checks.CHECKS], [row["check"] for row in body["checks"]])
        for row in body["checks"]:
            self.assertEqual(PRECISION_KEYS, set(row))

        def summary(key):
            row = rows[key]
            return (row["version"], row["registered"], row["gate_percent"], row["labeled"], row["right"],
                    row["wrong"], row["unclear"], row["right_percent"], row["needed"], row["not_counted"],
                    row["status"])

        # h2: one right and one unclear (unclear is not right) count, the version-0 label does not: 50% < 90%.
        self.assertEqual((1, True, 90, 2, 1, 0, 1, 50.0, 0, 1, "below"), summary("h2"))
        # h9: two right count, the label of a kind the suggestion no longer has does not: 100% >= 95%.
        self.assertEqual((1, True, 95, 2, 2, 0, 0, 100.0, 0, 1, "meets"), summary("h9"))
        self.assertEqual((1, True, None, 1, 0, 1, 0, 0.0, None, 0, "no_gate"), summary("h6"))
        self.assertEqual((None, False, 90, 0, 0, 0, 0, None, 2, 0, "collecting"), summary("h1"))


class ShadowModeTest(SuggestionMixin, DojoTestCase):

    def test_shadow_mode_shows_suggestions_to_superusers_only_and_applies_nothing(self):
        suggestion = self.flat_suggestion()
        draft = self.preview(self.admin, suggestion).json()
        self.assertEqual(403, self.get(self.editor, f"{API}health/shadow/").status_code)
        self.assertEqual({"shadow_mode": False, "shadow_mode_changed_at": None},
                         self.get(self.admin, f"{API}health/shadow/").json())
        self.assertEqual(403, self.post(self.editor, f"{API}health/shadow/", {"shadow_mode": True}).status_code)
        turned = self.post(self.admin, f"{API}health/shadow/", {"shadow_mode": True}).json()
        self.assertTrue(turned["shadow_mode"])
        self.assertIsNotNone(turned["shadow_mode_changed_at"])
        again = self.post(self.admin, f"{API}health/shadow/", {"shadow_mode": True}).json()
        self.assertEqual(turned["shadow_mode_changed_at"], again["shadow_mode_changed_at"])  # unchanged value
        self.assertEqual(400, self.post(self.admin, f"{API}health/shadow/", {}).status_code)
        # Everyone else is answered as if the feature were off: API, page and nav.
        self.assertEqual(403, self.get(self.editor, SUGGESTIONS).status_code)
        self.assertEqual(403, self.get(self.editor, f"{SUGGESTIONS}{suggestion.id}/").status_code)
        self.assert_denied(self.client_for(self.editor).get(reverse("pro_advisor_hierarchy")))
        shown = {node["key"] for _section, node in shell.iter_leaves(shell.build_nav(user=self.editor))}
        self.assertNotIn("advisor_hierarchy", shown)
        # Superusers still see the suggestions, but nothing is applied or undone.
        self.assertIn(suggestion.id, [s["id"] for s in self.get(self.admin, SUGGESTIONS, limit=100).json()["results"]])
        response, dispatched = self.apply(self.admin, suggestion, draft)
        self.assertEqual((400, "shadow_mode", []), (response.status_code, response.json()["code"], dispatched))
        suggestion.refresh_from_db()
        self.assertEqual("open", suggestion.status)
        HierarchySuggestion.objects.filter(id=suggestion.id).update(status="applied")
        response = self.post(self.admin, f"{SUGGESTIONS}{suggestion.id}/undo/")
        self.assertEqual((400, "shadow_mode"), (response.status_code, response.json()["code"]))
        HierarchySuggestion.objects.filter(id=suggestion.id).update(status="open")
        # Off again, the editors see them.
        self.post(self.admin, f"{API}health/shadow/", {"shadow_mode": False})
        self.assertIn(suggestion.id, [s["id"] for s in self.get(self.editor, SUGGESTIONS, limit=100).json()["results"]])


class CleanupRoutesTest(PinnedRulesListenerMixin, DuplicateWorld, DojoTestCase):

    def test_routes_without_data_still_404_with_their_reason(self):
        suggestion = self.flat_suggestion()
        for method, path, reason in (("post", f"{SUGGESTIONS}{suggestion.id}/placement/", "placement options"),
                                     ("get", f"{SUGGESTIONS}{suggestion.id}/discovery/", "placement options"),
                                     ("post", f"{SUGGESTIONS}{suggestion.id}/discovery/", "placement options"),
                                     ("post", f"{SUGGESTIONS}{suggestion.id}/prevention/", "acts on findings only"),
                                     ("get", f"{API}health/organize/", "AI Model Settings"),
                                     ("post", f"{API}health/organize/", "AI Model Settings"),
                                     ("get", f"{API}health/telemetry/", "does not record")):
            with self.subTest(method=method, path=path):
                client = self.api(self.admin)
                response = client.get(path) if method == "get" else client.post(path, {}, format="json")
                self.assertEqual((404, "not_available"), (response.status_code, response.json().get("code")))
                self.assertIn(reason, response.json()["detail"])

    def test_reads_write_nothing_and_do_not_grow_with_pairs_or_labels(self):
        suggestion = self.dup_suggestion()
        gid = self.flat_suggestion().groups[0]["gid"]
        flat = self.one("h2", self.flat)
        self.run_checks("organization", self.flat.id)
        priority = self.one("h6", self.flat)
        self.post(self.admin, f"{SUGGESTIONS}{suggestion.id}/label/", {"verdict": "right"})
        reads = (f"{SUGGESTIONS}{suggestion.id}/pairs/{self.key('dup-a', 'dup-b')}/",
                 f"{SUGGESTIONS}{flat.id}/groups/{gid}/name/?name=x",
                 f"{SUGGESTIONS}{priority.id}/rows/{self.flat_assets['webshop-a'].id}/name/?name=x",
                 f"{SUGGESTIONS}{suggestion.id}/label/", f"{API}health/precision/", f"{API}health/shadow/")
        client = self.api(self.admin)

        def counts():
            found = []
            for path in reads:
                with CaptureQueriesContext(connection) as ctx:
                    self.assertEqual(200, client.get(path).status_code, path)
                self.assertEqual([], [q["sql"] for q in ctx.captured_queries if WRITES.search(q["sql"])], path)
                found.append(len(ctx.captured_queries))
            return found

        few = counts()
        # Ten more copies of dup-e (75 more pairs) and labels on twelve more suggestions.
        for i in range(10):
            add_findings(self, Product.objects.create(name=f"dup-copy-{i}", prod_type=self.dup, description="c"),
                         COMMON)
        self.run_checks("organization", self.dup.id)
        suggestion.refresh_from_db()
        self.assertEqual(78, len(suggestion.params["pairs"]))  # any two of the 13 holders of the 12 codes
        for number in range(12):
            other = HierarchySuggestion.objects.create(check_key="h6", kind="priority_data", scope_type="organization",
                                                       scope_id=self.flat.id, organization=self.flat,
                                                       target_key=f"t:{number}", fallback_title="t", status="resolved")
            model("HierarchySuggestionLabel").objects.create(suggestion=other, verdict="wrong", check_version=1,
                                                             kind="priority_data", labeled_at="2026-11-01T00:00:00Z")
        self.assertEqual(few, counts())

    def test_pages_show_labels_pairs_shadow_mode_and_what_is_not_built(self):
        suggestion = self.dup_suggestion()
        admin, editor = self.client_for(self.admin), self.client_for(self.editor)
        page = admin.get(reverse("pro_advisor_hierarchy_suggestion", args=[suggestion.id]))
        self.assertEqual(200, page.status_code)
        self.assertEqual((self.key("dup-a", "dup-e"), 1, 3), (page.context["pair"]["pair"],
                                                              page.context["pair"]["position"],
                                                              page.context["pair"]["count"]))
        self.assertIsNone(page.context["label"])
        self.assertTrue(page.context["can_label"])
        chosen = editor.get(reverse("pro_advisor_hierarchy_suggestion", args=[suggestion.id]),
                            {"pair": self.key("dup-a", "dup-b")})
        self.assertEqual((self.key("dup-a", "dup-b"), 3), (chosen.context["pair"]["pair"],
                                                           chosen.context["pair"]["position"]))
        self.assertFalse(chosen.context["can_label"])
        listing = admin.get(reverse("pro_advisor_hierarchy"))
        self.assertEqual({"placement", "discovery", "prevention", "organize", "telemetry"},
                         {row["key"] for row in listing.context["not_built"]})
        self.assertIn("h9", {row["check"].key for row in listing.context["checks"] if row["check"].available})
        self.assertFalse(listing.context["shadow_mode"])
        self.assertIsNone(listing.context["precision"])
        HierarchyHealthSettings.objects.filter(pk=1).update(shadow_mode=True)
        listing = admin.get(reverse("pro_advisor_hierarchy"))
        self.assertTrue(listing.context["shadow_mode"])
        self.assertEqual([c.key for c in checks.CHECKS], [row["check"] for row in listing.context["precision"]["checks"]])


class CleanupRbacOnTest(PinnedRulesListenerMixin, RbacShadowMixin, RbacWorld, DojoTestCase):

    """
    RBAC on: PT1's A1 and A2 hold the 12 common hash codes and one of their own, A3 exactly the 12 (three pairs). A
    Maintainer of PT1 edits it; a Reader of PT1 and a direct Maintainer of A1 edit no organization.
    """

    @classmethod
    def setUpTestData(cls):
        cls.build_world("cleanrbac")
        cls.maintainer = Dojo_User.objects.create(username="cleanrbac-maintainer")
        Product_Type_Member.objects.create(product_type=cls.pt1, user=cls.maintainer, role=role("Maintainer"))
        cls.reader = Dojo_User.objects.create(username="cleanrbac-reader")
        Product_Type_Member.objects.create(product_type=cls.pt1, user=cls.reader, role=role("Reader"))
        cls.a3 = Product.objects.create(name="cleanrbac Asset A3", prod_type=cls.pt1, description="a3")
        now = timezone.now()
        engagement = Engagement.objects.create(name="A3 E", product=cls.a3, target_start=now, target_end=now)
        cls.tests[cls.a3.pk] = Test.objects.create(engagement=engagement, test_type=cls.tests[cls.a1.pk].test_type,
                                                   target_start=now, target_end=now)
        for product, own in ((cls.a1, "only-a1"), (cls.a2, "only-a2")):
            Finding.objects.filter(pk=cls.findings[product.pk].pk).update(hash_code=own)
        for product in (cls.a1, cls.a2, cls.a3):
            for hash_code in COMMON:
                finding = Finding.objects.create(title=f"{product.name} {hash_code}", test=cls.tests[product.pk],
                                                 severity="High", reporter=cls.admin)
                Finding.objects.filter(pk=finding.pk).update(hash_code=hash_code)

    def setUp(self):
        super().setUp()
        HierarchyHealthSettings.objects.update_or_create(pk=1, defaults={"duplicate_min_shared_hashes": 10,
                                                                         "duplicate_min_jaccard_percent": 80})

    def api_client(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def test_pairs_follow_rbac_and_hidden_assets_never_show_or_count(self):
        checks.run(HierarchyCheckRun.objects.create(scope_type="organization", scope_id=self.pt1.id).id)
        suggestion = HierarchySuggestion.objects.get(check_key="h9", organization=self.pt1)
        key = "-".join(str(i) for i in sorted((self.a1.id, self.a2.id)))
        body = self.api_client(self.maintainer).get(f"{SUGGESTIONS}{suggestion.id}/").json()
        self.assertEqual((3, 3), (body["params"]["count"], body["assets_affected"]))
        pair = self.api_client(self.maintainer).get(f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/")
        self.assertEqual(200, pair.status_code, pair.content)
        self.assertEqual({"findings": 12, "jaccard_percent": 85.7, "same_name": False}, pair.json()["shared"])
        self.assertEqual([13, 13], [side["active_findings"] for side in pair.json()["sides"]])
        # The Reader and the direct Maintainer of A1 edit no organization; the outsider sees nothing.
        for user in (self.reader, self.direct["Maintainer"], self.outsider):
            with self.subTest(user=user.username):
                self.assertEqual(403, self.api_client(user).get(
                    f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/").status_code)
        response = self.api_client(self.maintainer).post(f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/not_copies/")
        self.assertEqual((200, 2), (response.status_code, response.json()["params"]["count"]))
        self.assertEqual(403, self.api_client(self.reader).post(
            f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/restore/").status_code)
        self.assertEqual(1, model("HierarchyPairSuppression").objects.count())

    def no_finding_view_role(self):
        """A custom role: the Maintainer's object permissions without Finding_View."""
        from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- test fixture only
        from dojo.pro.rbac.models import Role, RolePermission  # noqa: PLC0415 -- test fixture only

        custom = Role.objects.create(name="cleanrbac no findings")
        RolePermission.objects.bulk_create([
            RolePermission(role=custom, permission=row.permission, scope=row.scope)
            for row in RolePermission.objects.filter(role=role("Maintainer"))
            if row.permission != Permissions.Finding_View])
        return custom

    def test_pairs_need_finding_view_on_both_assets(self):
        from dojo.pro.rbac.models import Product_Member  # noqa: PLC0415 -- test fixture only

        checks.run(HierarchyCheckRun.objects.create(scope_type="organization", scope_id=self.pt1.id).id)
        suggestion = HierarchySuggestion.objects.get(check_key="h9", organization=self.pt1)
        # Edits PT1 and sees its assets, but views findings on A1 only.
        user = Dojo_User.objects.create(username="cleanrbac-no-findings")
        Product_Type_Member.objects.create(product_type=self.pt1, user=user, role=self.no_finding_view_role())
        Product_Member.objects.create(product=self.a1, user=user, role=role("Reader"))
        key = "-".join(str(i) for i in sorted((self.a1.id, self.a2.id)))
        # Round 3 (review): h9 is for viewers who see every asset and finding of the Organization; missing findings
        # of A2 and A3, this one sees no h9 suggestion, while still seeing the other suggestions.
        self.assertEqual(404, self.api_client(user).get(f"{SUGGESTIONS}{suggestion.id}/").status_code)
        self.assertEqual(404, self.api_client(user).get(f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/").status_code)
        self.assertEqual(404, self.api_client(user).post(
            f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/not_copies/").status_code)
        listed = self.api_client(user).get(SUGGESTIONS, {"limit": 100}).json()["results"]
        self.assertNotIn("h9", {row["check"] for row in listed})
        # With findings of A2 only, still not every finding: no h9. With A3's too, all three pairs.
        Product_Member.objects.create(product=self.a2, user=user, role=role("Reader"))
        self.assertEqual(404, self.api_client(user).get(f"{SUGGESTIONS}{suggestion.id}/").status_code)
        Product_Member.objects.create(product=self.a3, user=user, role=role("Reader"))
        body = self.api_client(user).get(f"{SUGGESTIONS}{suggestion.id}/").json()
        self.assertEqual((3, 3), (body["params"]["count"], body["assets_affected"]))
        self.assertEqual(200, self.api_client(user).get(f"{SUGGESTIONS}{suggestion.id}/pairs/{key}/").status_code)

    def test_a_custom_editor_role_without_asset_view_sees_only_pairs_of_assets_it_holds(self):
        from dojo.authorization.roles_permissions import Permissions  # noqa: PLC0415 -- test fixture only
        from dojo.pro.rbac.models import Product_Member, Role, RolePermission  # noqa: PLC0415 -- test fixture only

        checks.run(HierarchyCheckRun.objects.create(scope_type="organization", scope_id=self.pt1.id).id)
        suggestion = HierarchySuggestion.objects.get(check_key="h9", organization=self.pt1)
        # Edits PT1 (Product_Type_View and _Edit only, no asset view): sees A1 and A2 through asset roles, not A3.
        editor_role = Role.objects.create(name="cleanrbac org editor")
        RolePermission.objects.bulk_create([RolePermission(role=editor_role, permission=p, scope=1) for p in (
            Permissions.Product_Type_View, Permissions.Product_Type_Edit)])
        user = Dojo_User.objects.create(username="cleanrbac-org-editor")
        Product_Type_Member.objects.create(product_type=self.pt1, user=user, role=editor_role)
        for product in (self.a1, self.a2):
            Product_Member.objects.create(product=product, user=user, role=role("Reader"))
        # Round 3 (review): A3 hidden, no h9 suggestion at all, not even its A1-A2 pair.
        hidden = "-".join(str(i) for i in sorted((self.a1.id, self.a3.id)))
        visible = "-".join(str(i) for i in sorted((self.a1.id, self.a2.id)))
        base = f"{SUGGESTIONS}{suggestion.id}/"
        for path in (base, f"{base}rows/", f"{base}pairs/{hidden}/", f"{base}pairs/{visible}/"):
            with self.subTest(path=path):
                self.assertEqual(404, self.api_client(user).get(path).status_code)
        # Seeing A3 too, everything.
        Product_Member.objects.create(product=self.a3, user=user, role=role("Reader"))
        body = self.api_client(user).get(base)
        self.assertEqual((200, 3), (body.status_code, body.json()["params"]["count"]))
