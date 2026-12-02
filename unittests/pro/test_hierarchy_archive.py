"""Archive (P3 3.7): archive and restore services, the Archived page, the Archive page and Pro's archive API."""
import datetime
import re
from unittest.mock import patch

from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Engagement, Finding, FindingEvent, Product, Test
from dojo.pro.archived import live
from dojo.pro.hierarchy import archive
from dojo.pro.hierarchy.models import ArchiveModel, ArchiveRecord, ArchiveRecordEvent, ArchiveSource, ArchiveState
from dojo.vulnerability.models import FindingVulnerabilityReference
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_prioritization_fixtures import ProWorldMixin

REAL_FINDINGS = archive.get_authorized_findings
WRITE = re.compile(r'\b(?:INSERT INTO|UPDATE|DELETE FROM) "(\w+)"')


def writes(queries, table=None):
    """The SQL of every write (pghistory prefixes its context's set_config to the statement), optionally to one table."""
    return [q["sql"] for q in queries for found in [WRITE.findall(q["sql"])]
            if found and (table is None or table in found)]


class ArchiveWorld(ProWorldMixin):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        cls.f1 = cls.make_finding(cls.test_a, "High", title="Archive one", cves=("CVE-2026-0001",))
        cls.f2 = cls.make_finding(cls.test_a, "Low", title="Archive two")
        cls.fb = cls.make_finding(cls.test_b, "Medium", title="Hidden from the reader")

    def stamps(self, *objs):
        return [type(obj).objects.filter(pk=obj.pk).values_list("archive_batch", flat=True).get() for obj in objs]


class ArchiveServiceTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ArchiveWorld, DojoTestCase):
    def test_archiving_an_asset_stamps_its_tree_and_attached_rows_with_one_batch(self):
        record = archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
        self.assertEqual((ArchiveState.ARCHIVED, {"product": 1, "engagement": 1, "test": 1, "finding": 2},
                          "Pro Asset A", self.asset_a.id),
                         (record.state, record.contents, record.label, record.object_id))
        engagement = self.test_a.engagement
        self.assertEqual([record.batch] * 5, self.stamps(self.asset_a, engagement, self.test_a, self.f1, self.f2))
        reference = FindingVulnerabilityReference.objects.get(finding=self.f1)
        self.assertEqual(record.batch, reference.archive_batch)
        self.assertEqual([None, None, None], self.stamps(self.asset_b, self.test_b, self.fb))
        self.assertTrue(Finding.objects.filter(pk=self.f1.pk, archived_at__isnull=False).exists())
        self.assertEqual([self.fb.id], list(live(Finding.objects.all()).values_list("id", flat=True)))

    def test_unarchive_restores_exactly_its_batch(self):
        alone = archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        whole = archive.archive(self.admin, ArchiveModel.TEST, [self.test_a.id], "Old scan")
        self.assertEqual({"test": 1, "finding": 1}, whole.contents)
        self.assertEqual([alone.batch, whole.batch, whole.batch], self.stamps(self.f1, self.f2, self.test_a))
        self.assertIsNone(archive.unarchive(self.admin, whole.id))
        self.assertEqual([alone.batch, None, None], self.stamps(self.f1, self.f2, self.test_a))
        self.assertEqual([alone.id], list(ArchiveRecord.objects.values_list("id", flat=True)))
        self.assertIsNone(archive.unarchive(self.admin, alone.id))
        self.assertEqual([None, None], self.stamps(self.f1, self.test_a))
        self.assertFalse(Finding.objects.filter(archived_at__isnull=False).exists())

    def test_unarchive_is_refused_while_a_parent_is_archived(self):
        alone = archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
        with self.assertRaises(archive.ArchiveError) as refused:
            archive.unarchive(self.admin, alone.id)
        self.assertEqual("parent_archived", refused.exception.code)
        self.assertEqual([alone.batch], self.stamps(self.f1))
        self.assertEqual(ArchiveState.ARCHIVED, ArchiveRecord.objects.get(pk=alone.id).state)

    def test_the_whole_archive_is_refused_when_one_row_is_not_editable(self):
        def no_edit_on_f2(permission, user=None):
            found = REAL_FINDINGS(permission, user=user)
            return found.exclude(pk=self.f2.pk) if permission == Permissions.Finding_Edit else found

        with patch("dojo.pro.hierarchy.archive.get_authorized_findings", side_effect=no_edit_on_f2), \
                self.assertRaises(archive.ArchivePermissionError) as refused:
            archive.archive(self.reader, ArchiveModel.TEST, [self.test_a.id], "Old scan")
        self.assertEqual("You do not have permission to change everything this would archive.",
                         refused.exception.message)
        self.assertEqual([None, None, None], self.stamps(self.test_a, self.f1, self.f2))
        self.assertFalse(ArchiveRecord.objects.exists())

    def test_hidden_or_archived_objects_are_not_found_and_name_nothing(self):
        refusals = []
        for root, ids in ((ArchiveModel.TEST, [self.test_b.id]), (ArchiveModel.FINDING, [self.f1.id, self.fb.id]),
                          (ArchiveModel.FINDING, [10**8])):
            with self.subTest(root=root, ids=ids), self.assertRaises(archive.ArchiveNotFoundError) as refused:
                archive.archive(self.reader, root, ids, "Mine")
            refusals.append(refused.exception.message)
            with self.assertRaises(archive.ArchiveNotFoundError):
                archive.preview(self.reader, root, ids)
        self.assertEqual({"Not found."}, set(refusals))
        self.assertEqual([None, None, None], self.stamps(self.test_b, self.f1, self.fb))
        archive.archive(self.reader, ArchiveModel.FINDING, [self.f1.id], "Mine")
        with self.assertRaises(archive.ArchiveNotFoundError):
            archive.archive(self.reader, ArchiveModel.FINDING, [self.f1.id], "Again")
        self.assertEqual(1, ArchiveRecord.objects.count())

    def test_a_large_archive_and_restore_run_once_in_the_background_in_bounded_chunks(self):
        queued = []
        with patch.object(archive, "SYNC_LIMIT", 1), patch.object(archive, "CHUNK", 1), \
                patch("dojo.pro.hierarchy.archive.dojo_dispatch_task",
                      side_effect=lambda func, *args, **kwargs: queued.append((func, args, kwargs))):
            with self.captureOnCommitCallbacks(execute=True):
                record = archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
            self.assertEqual(ArchiveState.ARCHIVING, record.state)
            self.assertEqual([record.batch, None, None], self.stamps(self.asset_a, self.test_a, self.f1))
            # Hidden at once on Pro pages: everything under an archived asset is filtered by its ancestor.
            self.assertFalse(live(Finding.objects.filter(pk__in=[self.f1.pk, self.f2.pk])).exists())
            self.assertEqual([("run_archive", (record.id,))], [(f.__name__, args) for f, args, _ in queued])
            ArchiveRecord.objects.filter(pk=record.id).update(claimed_at=timezone.now())
            self.assertIsNone(archive.run(record.id))  # another run holds it
            self.assertEqual([None], self.stamps(self.f1))
            ArchiveRecord.objects.filter(pk=record.id).update(
                claimed_at=timezone.now() - datetime.timedelta(minutes=archive.STALL_MINUTES + 1))
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(ArchiveState.ARCHIVED, archive.run(record.id))
            self.assertEqual([record.batch] * 3, self.stamps(self.test_a, self.f1, self.f2))
            self.assertEqual(2, len(writes(ctx.captured_queries, "dojo_finding")))  # one per chunk of one
            self.assertIsNone(archive.run(record.id))  # nothing left to do
            queued.clear()
            with self.captureOnCommitCallbacks(execute=True):
                restoring = archive.unarchive(self.admin, record.id)
            self.assertEqual(ArchiveState.RESTORING, restoring.state)
            self.assertEqual([record.batch], self.stamps(self.f1))
            self.assertEqual(1, len(queued))
            self.assertEqual("restored", archive.run(record.id))
        self.assertEqual([None] * 4, self.stamps(self.asset_a, self.test_a, self.f1, self.f2))
        self.assertFalse(ArchiveRecord.objects.exists())

    def test_a_restore_queues_one_catch_up_for_its_assets(self):
        from dojo.pro.prioritization import sla  # noqa: PLC0415 -- test-only import
        from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- test-only import

        one = archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        other = archive.archive(self.admin, ArchiveModel.TEST, [self.test_b.id], "Old scan")
        queued = []
        with patch("dojo.pro.hierarchy.archive.dojo_dispatch_task",
                   side_effect=lambda func, *args, **_kwargs: queued.append((func.__name__, args))):
            archive.unarchive(self.admin, one.id)
            archive.unarchive(self.admin, other.id)
        self.assertEqual([("catch_up_restored", ([self.asset_a.id],)), ("catch_up_restored", ([self.asset_b.id],))],
                         queued)
        FindingPriority.objects.filter(finding__in=[self.f1, self.f2]).delete()
        with patch("dojo.pro.prioritization.sla.rewrite_findings_safely", wraps=sla.rewrite_findings_safely) as rewrite:
            self.assertEqual(1, archive.catch_up([self.asset_a.id]))
        self.assertEqual({self.f1.id, self.f2.id}, set(FindingPriority.objects.filter(
            finding__in=[self.f1, self.f2]).values_list("finding_id", flat=True)))
        # Rescoring rewrites the deadlines of the rows it changed; the catch-up then re-applies all of them.
        self.assertEqual(sorted([self.f1.id, self.f2.id]), rewrite.call_args_list[-1].args[0])

    def test_reads_write_nothing(self):
        record = archive.archive(self.admin, ArchiveModel.TEST, [self.test_b.id], "Old scan")
        client = Client()
        client.force_login(self.admin)
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual({"product": 1, "engagement": 1, "test": 1, "finding": 2},
                             archive.preview(self.admin, ArchiveModel.ASSET, [self.asset_a.id]))
            self.assertEqual(200, client.get(reverse("pro_archived")).status_code)
            self.assertEqual(200, client.get(reverse("pro_archive", args=["asset", self.asset_a.id])).status_code)
            self.assertEqual(200, client.get(reverse("pro_api_archive_records")).status_code)
            self.assertEqual(200, client.get(reverse("pro_api_archive_record", args=[record.id])).status_code)
            self.assertEqual(200, client.get(reverse("pro_api_archive_preview", args=["products", self.asset_a.id]))
                             .status_code)
        # The OSS breadcrumb trail lives in the session (add_breadcrumb): the only write a page view makes.
        self.assertEqual([], [sql for sql in writes(ctx.captured_queries) if "django_session" not in WRITE.findall(sql)])

    def test_every_change_is_audited_with_the_reason(self):
        record = archive.archive(self.admin, ArchiveModel.TEST, [self.test_a.id], "Old scan")
        event = (FindingEvent.objects.filter(pgh_obj_id=self.f1.id, archive_batch=record.batch)
                 .select_related("pgh_context").get())
        self.assertEqual(("pro_archive", "Old scan", str(record.batch)),
                         tuple(event.pgh_context.metadata.get(key) for key in ("source", "reason", "archive_batch")))
        archive.unarchive(self.admin, record.id)
        restored = (FindingEvent.objects.filter(pgh_obj_id=self.f1.id, pgh_context__metadata__source="pro_unarchive")
                    .select_related("pgh_context").get())
        self.assertEqual((None, "Old scan"), (restored.archive_batch, restored.pgh_context.metadata["reason"]))
        self.assertEqual(["insert", "update", "delete"], [label.split(".")[-1].lower() for label in ArchiveRecordEvent.objects
                         .filter(pgh_obj_id=record.id).order_by("pgh_id").values_list("pgh_label", flat=True)])


class ArchivePagesTest(PinnedMfaClockMixin, ArchiveWorld, DojoTestCase):
    def client_for(self, user, **kwargs):
        client = Client(**kwargs)
        client.force_login(user)
        return client

    def test_archived_page_lists_only_archives_the_viewer_can_restore(self):
        hidden = archive.archive(self.admin, ArchiveModel.TEST, [self.test_b.id], "Secret retirement note")
        mine = archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Reader's noise")
        page = self.client_for(self.reader).get(reverse("pro_archived"))
        self.assertEqual(200, page.status_code)
        self.assertEqual([mine.id], [row["record"].id for row in page.context["rows"]])
        self.assertEqual(1, page.context["total"])
        self.assertNotIn("Secret retirement note", page.content.decode())
        self.assertNotIn(f'data-archive-id="{hidden.id}"', page.content.decode())
        admin_page = self.client_for(self.admin).get(reverse("pro_archived"), {"model": "test"})
        self.assertEqual([hidden.id], [row["record"].id for row in admin_page.context["rows"]])
        api = self.client_for(self.reader).get(reverse("pro_api_archive_records"))
        self.assertEqual((1, [mine.id]), (api.json()["count"], [r["id"] for r in api.json()["results"]]))

    def test_unarchive_needs_permission_post_and_csrf(self):
        hidden = archive.archive(self.admin, ArchiveModel.TEST, [self.test_b.id], "Old scan")
        mine = archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        reader = self.client_for(self.reader)
        self.assertEqual(404, reader.post(reverse("pro_archived_unarchive", args=[hidden.id])).status_code)
        self.assertEqual(404, reader.post(reverse("pro_archived_unarchive", args=[10**8])).status_code)
        self.assertEqual(405, reader.get(reverse("pro_archived_unarchive", args=[mine.id])).status_code)
        self.assertEqual([hidden.batch, mine.batch], self.stamps(self.test_b, self.f1))
        strict = self.client_for(self.reader, enforce_csrf_checks=True)
        strict.get(reverse("pro_archived"))
        self.assertEqual(403, strict.post(reverse("pro_archived_unarchive", args=[mine.id])).status_code)
        self.assertEqual([mine.batch], self.stamps(self.f1))
        token = strict.cookies["csrftoken"].value
        done = strict.post(reverse("pro_archived_unarchive", args=[mine.id]), HTTP_X_CSRFTOKEN=token)
        self.assertEqual((302, reverse("pro_archived")), (done.status_code, done["Location"]))
        self.assertEqual([None, hidden.batch], self.stamps(self.f1, self.test_b))

    def test_archive_page_previews_then_archives_with_a_reason(self):
        admin = self.client_for(self.admin)
        url = reverse("pro_archive", args=["test", self.test_a.id])
        page = admin.get(url)
        self.assertEqual(200, page.status_code)
        self.assertEqual([("Test", 1), ("Findings", 2)], [(str(n), c) for n, c in page.context["counts"]])
        blank = admin.post(url, {"confirm": "1", "reason": "   "})
        self.assertEqual(200, blank.status_code)
        self.assertEqual("reason", blank.context["error"].code)
        self.assertEqual([None], self.stamps(self.test_a))
        done = admin.post(url, {"confirm": "1", "reason": "Old scan"})
        self.assertEqual((302, reverse("pro_archived")), (done.status_code, done["Location"]))
        record = ArchiveRecord.objects.get()
        self.assertEqual((ArchiveModel.TEST, "Old scan", ArchiveSource.UI, self.admin.id),
                         (record.model, record.reason, record.source, record.created_by_id))
        self.assertEqual([record.batch] * 3, self.stamps(self.test_a, self.f1, self.f2))
        self.assertEqual(404, admin.get(url).status_code)
        self.assertEqual(404, self.client_for(self.reader).get(reverse("pro_archive", args=["test", self.test_b.id]))
                         .status_code)
        self.assertEqual(404, admin.get(reverse("pro_archive", args=["widget", self.test_b.id])).status_code)

    def test_bulk_archive_of_selected_findings_is_one_archive(self):
        reader = self.client_for(self.reader)
        url = reverse("pro_archive_findings")
        preview = reader.post(url, {"finding": [self.f1.id, self.f2.id]})
        self.assertEqual(200, preview.status_code)
        self.assertEqual([("Findings", 2)], [(str(n), c) for n, c in preview.context["counts"]])
        self.assertEqual([None, None], self.stamps(self.f1, self.f2))
        mixed = reader.post(url, {"finding": [self.f1.id, self.fb.id], "confirm": "1", "reason": "Noise"})
        self.assertEqual(404, mixed.status_code)
        self.assertEqual([None, None], self.stamps(self.f1, self.fb))
        done = reader.post(url, {"finding": [self.f1.id, self.f2.id], "confirm": "1", "reason": "Noise"})
        self.assertEqual(302, done.status_code)
        record = ArchiveRecord.objects.get()
        self.assertEqual((ArchiveModel.FINDING, None, {"finding": 2}), (record.model, record.object_id, record.contents))
        self.assertEqual([record.batch] * 2, self.stamps(self.f1, self.f2))
        self.assertEqual(403, self.client_for(self.reader, enforce_csrf_checks=True).post(
            url, {"finding": [self.f1.id]}).status_code)

    def test_api_preview_archive_records_and_unarchive(self):
        admin = self.client_for(self.admin)
        preview_url = reverse("pro_api_archive_preview", args=["tests", self.test_a.id])
        self.assertEqual({"contents": {"test": 1, "finding": 2}, "purge_date": None}, admin.get(preview_url).json())
        archive_url = reverse("pro_api_archive", args=["tests", self.test_a.id])
        blank = admin.post(archive_url, {"reason": ""}, content_type="application/json")
        self.assertEqual((400, "reason"), (blank.status_code, blank.json()["code"]))
        made = admin.post(archive_url, {"reason": "Old scan", "acknowledge_retention": True},
                          content_type="application/json")
        self.assertEqual(202, made.status_code)
        body = made.json()
        self.assertEqual(("archived", "api", "test", {"test": 1, "finding": 2}, "pro-admin"),
                         (body["state"], body["source"], body["model"], body["contents"], body["archived_by"]))
        self.assertEqual((404, {"detail": "Not found.", "code": "not_found"}),
                         (admin.get(preview_url).status_code, admin.get(preview_url).json()))
        reader = self.client_for(self.reader)
        hidden = reader.get(reverse("pro_api_archive_preview", args=["tests", self.test_b.id]))
        missing = reader.get(reverse("pro_api_archive_preview", args=["tests", 10**8]))
        self.assertEqual((404, 404), (hidden.status_code, missing.status_code))
        self.assertEqual(hidden.json(), missing.json())
        other = archive.archive(self.admin, ArchiveModel.TEST, [self.test_b.id], "Not the reader's")
        refused = reader.post(reverse("pro_api_archive_unarchive", args=[other.id]))
        self.assertEqual((404, {"detail": "Not found.", "code": "not_found"}), (refused.status_code, refused.json()))
        self.assertEqual(404, reader.get(reverse("pro_api_archive_record", args=[other.id])).status_code)
        archive.unarchive(self.admin, other.id)
        restored = admin.post(reverse("pro_api_archive_unarchive", args=[body["id"]]))
        self.assertEqual((202, "restored"), (restored.status_code, restored.json()["state"]))
        self.assertEqual([None, None], self.stamps(self.test_a, self.f1))
        self.assertEqual(0, admin.get(reverse("pro_api_archive_records")).json()["count"])

    def test_actions_are_offered_to_editors_of_live_objects(self):
        admin = self.client_for(self.admin)
        finding_page = admin.get(reverse("view_finding", args=[self.f1.id])).content.decode()
        self.assertIn(reverse("pro_archive", args=["finding", self.f1.id]), finding_page)
        asset_page = admin.get(reverse("view_product", args=[self.asset_a.id])).content.decode()
        self.assertIn(reverse("pro_archive", args=["asset", self.asset_a.id]), asset_page)
        archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        finding_page = admin.get(reverse("view_finding", args=[self.f1.id])).content.decode()
        self.assertNotIn(reverse("pro_archive", args=["finding", self.f1.id]), finding_page)
        nav = admin.get(reverse("pro_archived")).content.decode()
        self.assertIn(f'href="{reverse("pro_archived")}"', nav)


class ArchivedRowsUnchangedOnOssListsTest(ArchiveWorld, DojoTestCase):
    def test_oss_lists_and_models_still_show_archived_rows(self):
        archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
        self.assertEqual(3, Finding.objects.filter(pk__in=[self.f1.pk, self.f2.pk, self.fb.pk]).count())
        self.assertTrue(Product.objects.filter(pk=self.asset_a.pk).exists())
        self.assertTrue(Engagement.objects.filter(product=self.asset_a).exists())
        self.assertTrue(Test.objects.filter(pk=self.test_a.pk).exists())
        client = Client()
        client.force_login(self.admin)
        page = client.get(reverse("all_findings"))
        self.assertEqual(200, page.status_code)
        self.assertIn("Archive One", page.content.decode())


class ArchivedRowsHiddenOnProPagesTest(PinnedMfaClockMixin, ArchiveWorld, DojoTestCase):
    def reads(self, user):
        """What a set of Pro pages, metrics, tools and the rule engine see, as {read: sorted ids}."""
        from dojo.pro.connectors import mcp  # noqa: PLC0415 -- test-only import
        from dojo.pro.explorer import queries as explorer  # noqa: PLC0415 -- test-only import
        from dojo.pro.hierarchy import queries as hierarchy  # noqa: PLC0415 -- test-only import
        from dojo.pro.insights import queries as insights  # noqa: PLC0415 -- test-only import
        from dojo.pro.rules.engine import load_findings  # noqa: PLC0415 -- test-only import
        from dojo.pro.shell.queries import quick_search  # noqa: PLC0415 -- test-only import

        client = Client()
        client.force_login(user)
        page = client.get(reverse("pro_tests"))
        search = quick_search(user, "Archive", types=("finding",), limit=10, per_type=10)
        return {
            "tests page": sorted(row["test"].id for row in page.context["rows"]),
            "insights findings": sorted(insights.authorized_findings(user).values_list("id", flat=True)),
            "vulnerability references": sorted(explorer.authorized_references(user).values_list("finding_id", flat=True)),
            "mcp finding counts": mcp.run_tool(user, "count_active_findings", {}, build_url=str)["by_severity"],
            "assets": sorted(hierarchy.viewable_products(user).values_list("id", flat=True)),
            "search": sorted(row["id"] for row in search["results"]),
            "rule engine": sorted(f.id for f in load_findings([self.f1.id, self.f2.id, self.fb.id])),
        }

    def test_pro_pages_metrics_and_rules_hide_an_archived_asset_until_it_is_restored(self):
        before = self.reads(self.admin)
        self.assertEqual({
            "tests page": sorted([self.test_a.id, self.test_b.id]),
            "insights findings": sorted([self.f1.id, self.f2.id, self.fb.id]),
            "vulnerability references": [self.f1.id],
            "mcp finding counts": {"Critical": 0, "High": 1, "Medium": 1, "Low": 1, "Info": 0},
            "assets": sorted([self.asset_a.id, self.asset_b.id]),
            "search": sorted([self.f1.id, self.f2.id]),
            "rule engine": sorted([self.f1.id, self.f2.id, self.fb.id]),
        }, before)
        record = archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
        self.assertEqual({
            "tests page": [self.test_b.id],
            "insights findings": [self.fb.id],
            "vulnerability references": [],
            "mcp finding counts": {"Critical": 0, "High": 0, "Medium": 1, "Low": 0, "Info": 0},
            "assets": [self.asset_b.id],
            "search": [],
            "rule engine": [self.fb.id],
        }, self.reads(self.admin))
        archive.unarchive(self.admin, record.id)
        self.assertEqual(before, self.reads(self.admin))

    def test_a_finding_added_under_an_archived_test_stays_hidden_until_the_test_is_restored(self):
        record = archive.archive(self.admin, ArchiveModel.TEST, [self.test_a.id], "Old scan")
        late = self.make_finding(self.test_a, "Critical", title="Imported after the archive")
        self.assertIsNone(Finding.objects.get(pk=late.pk).archive_batch)
        self.assertEqual([self.fb.id], sorted(live(Finding.objects.all()).values_list("id", flat=True)))
        with self.assertRaises(archive.ArchiveNotFoundError):
            archive.archive(self.admin, ArchiveModel.FINDING, [late.id], "Hidden already")
        archive.unarchive(self.admin, record.id)
        self.assertEqual(sorted([self.f1.id, self.f2.id, self.fb.id, late.id]),
                         sorted(live(Finding.objects.all()).values_list("id", flat=True)))

    def test_counts_and_risk_acceptances_leave_out_archived_rows(self):
        from dojo.models import Risk_Acceptance  # noqa: PLC0415 -- test-only import
        from dojo.pro.explorer import queries as explorer  # noqa: PLC0415 -- test-only import

        acceptance = Risk_Acceptance.objects.create(name="Accepted", owner=self.admin)
        acceptance.accepted_findings.add(self.f1, self.f2)
        self.test_a.engagement.risk_acceptance.add(acceptance)

        def counts():
            tests, _ = explorer.all_test_rows(self.admin)
            rows, _ = explorer.risk_acceptance_rows(self.admin)
            return ({test.id: test.active_findings for test in tests}, {ra.id: ra.accepted_count for ra in rows})

        self.assertEqual(({self.test_a.id: 2, self.test_b.id: 1}, {acceptance.id: 2}), counts())
        archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        self.assertEqual(({self.test_a.id: 1, self.test_b.id: 1}, {acceptance.id: 1}), counts())
        archive.archive(self.admin, ArchiveModel.ENGAGEMENT, [self.test_a.engagement_id], "Closed out")
        self.assertEqual(({self.test_b.id: 1}, {}), counts())


class ArchivedBackgroundWorkTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ArchiveWorld, DojoTestCase):

    """The guiding rule: archiving only hides; Pro background work treats archived rows as absent."""

    def test_the_asset_engine_page_of_an_archived_asset_is_not_found(self):
        client = Client()
        client.force_login(self.admin)
        url = reverse("pro_prioritization_asset_engine", args=[self.asset_a.id])
        self.assertEqual(200, client.get(url).status_code)
        archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
        self.assertEqual(404, client.get(url).status_code)

    def test_rescoring_leaves_archived_findings_as_they_were(self):
        from dojo.pro.prioritization import services as prioritization  # noqa: PLC0415 -- test-only import
        from dojo.pro.prioritization.models import FindingPriority  # noqa: PLC0415 -- test-only import

        archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        FindingPriority.objects.all().delete()
        prioritization.recalculate_finding_ids([self.f1.id, self.f2.id, self.fb.id])
        self.assertEqual({self.f2.id, self.fb.id}, set(FindingPriority.objects.values_list("finding_id", flat=True)))

    def test_superuser_usage_records_leave_out_archived_assets(self):
        from dojo.pro.governance.models import UsageRecord  # noqa: PLC0415 -- test-only import
        from dojo.pro.governance.services import authorized_usage_records  # noqa: PLC0415 -- test-only import

        now = timezone.now()
        rows = [UsageRecord.objects.create(event_type="import", timestamp=now, product=product)
                for product in (self.asset_a, self.asset_b, None)]
        archive.archive(self.admin, ArchiveModel.ASSET, [self.asset_a.id], "Retired asset")
        self.assertEqual({rows[1].id, rows[2].id}, set(authorized_usage_records(self.admin).values_list("id", flat=True)))

    def test_is_live_asks_the_database_once_per_object(self):
        from dojo.pro.archived import is_live  # noqa: PLC0415 -- test-only import

        finding = Finding.objects.get(pk=self.f1.pk)
        with CaptureQueriesContext(connection) as ctx:
            self.assertEqual((True, True, True), (is_live(finding), is_live(finding), is_live(finding)))
        self.assertEqual(1, len(ctx.captured_queries))

    def test_the_mitigation_default_skips_archived_findings(self):
        from dojo.pro.workflow import services as workflow  # noqa: PLC0415 -- test-only import
        from dojo.pro.workflow.models import FindingMitigationPolicy, MitigationPolicy  # noqa: PLC0415

        if not MitigationPolicy.objects.filter(is_default=True).exists():
            MitigationPolicy.objects.create(title="Ar Default", description="d", is_default=True)
        FindingMitigationPolicy.objects.all().delete()
        archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        self.assertEqual(1, workflow.apply_default_to_findings([self.f1.id, self.f2.id]))
        workflow.backfill_default()
        self.assertEqual({self.f2.id, self.fb.id},
                         set(FindingMitigationPolicy.objects.values_list("finding_id", flat=True)))

    def test_an_archived_finding_is_neither_pushed_nor_delivered(self):
        from types import SimpleNamespace  # noqa: PLC0415 -- test-only import

        from dojo.pro.connectors import tasks as connector_tasks  # noqa: PLC0415 -- test-only import
        from dojo.pro.rules import egress  # noqa: PLC0415 -- test-only import

        archive.archive(self.admin, ArchiveModel.FINDING, [self.f1.id], "Noise")
        self.assertEqual({"finding": self.f1.id, "result": "gone"}, connector_tasks.push_downstream(self.f1.id))
        with self.assertRaises(egress.PermanentError) as refused:
            egress._send_jira(SimpleNamespace(finding_id=self.f1.id, payload={}))
        self.assertEqual("The finding is archived, so nothing was sent.", str(refused.exception))

    def test_a_connector_sync_leaves_records_on_archived_rows_out(self):
        from dojo.models import Product_API_Scan_Configuration  # noqa: PLC0415 -- test-only import
        from dojo.pro.connectors.constants import RecordState  # noqa: PLC0415 -- test-only import
        from dojo.pro.connectors.models import UpstreamRecord, UpstreamRecordTest  # noqa: PLC0415
        from dojo.pro.connectors.services import syncable_records  # noqa: PLC0415 -- test-only import
        from unittests.pro.test_connectors_upstream import ConnectorWorldMixin  # noqa: PLC0415

        connector = ConnectorWorldMixin.make_connector.__func__(type(self))
        configs = [Product_API_Scan_Configuration.objects.create(
            product=product, tool_configuration=connector.tool_configuration, service_key_1=key)
            for product, key in ((self.asset_a, "a"), (self.asset_b, "b"))]
        on_a = UpstreamRecord.objects.create(connector=connector, vendor_id="a", state=RecordState.GOOD,
                                             product=self.asset_a, engagement=self.test_a.engagement,
                                             api_scan_configuration=configs[0])
        on_b = UpstreamRecord.objects.create(connector=connector, vendor_id="b", state=RecordState.GOOD,
                                             product=self.asset_b, api_scan_configuration=configs[1])
        UpstreamRecordTest.objects.create(record=on_b, subtype="default", test=self.test_b)
        self.assertEqual({on_a.id, on_b.id}, set(syncable_records(connector).values_list("id", flat=True)))
        archive.archive(self.admin, ArchiveModel.ENGAGEMENT, [self.test_a.engagement_id], "Closed out")
        archive.archive(self.admin, ArchiveModel.TEST, [self.test_b.id], "Old scan")
        self.assertEqual(set(), set(syncable_records(connector).values_list("id", flat=True)))
