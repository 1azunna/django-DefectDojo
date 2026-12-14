"""
Sensei Advisor: data minimisation, honest numbers, recommendation filtering, apply and revert, limits and access.

The LLM is faked at the httpx2 transport (``LlmTransport``); every test also runs behind a socket guard that refuses
and records any connection and resolves only the provider's host, so nothing can reach a network.
"""
import json
import re
from contextlib import ExitStack
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import IntegrityError, connection, transaction
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.announcement import os_message
from dojo.models import Finding, Test_Type, UserContactInfo
from dojo.pro.prioritization import services as prioritization
from dojo.pro.prioritization.models import PrioritizationEngine, ProductPrioritization
from dojo.pro.sensei import advisor, constants, tasks
from dojo.pro.sensei.models import AdvisorAnalysis, AdvisorRecommendation, AIModelSettings, SenseiRun
from dojo.utils import dojo_crypto_encrypt
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.sensei_fakes import ConnectRecorder, LlmTransport, fake_dns, message, sse
from unittests.pro.test_prioritization_fixtures import ProWorldMixin
from unittests.pro.test_prioritization_views import assert_denied
from unittests.pro.test_sensei_settings import form_data

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
DISPATCH = "dojo.pro.sensei.advisor.dojo_dispatch_task"
LLM_URL = "https://api.anthropic.com/v1/messages?beta=true"
DNS = {"api.anthropic.com": "160.79.104.10"}
MARKER = "ZZSECRETMARKER"
ALPHA, BETA, DEAD = "Advisor Alpha Scan", "Advisor Beta Scan", "Advisor Dead Scan"
HASHCODE = {ALPHA: ["title", "severity", "file_path", "payload"], BETA: ["title", "vulnerability_ids"],
            DEAD: ["title"]}
ALGORITHMS = {ALPHA: "hash_code", BETA: "hash_code", DEAD: "hash_code"}
ALL_DOMAINS = ["prioritization", "cross_tool_dedupe", "dedupe_hygiene"]


def reply(*items):
    return sse(message(content=[{"type": "text", "text": json.dumps({"recommendations": list(items)})}]))


def engine_item(title="Tighten thresholds", **values):
    return {"domain": "prioritization", "title": title, "rationale": "Most findings sit in one band.",
            "prioritization": {"base_engine": "Default", **values}}


def cross_item(fields, title="Merge by vulnerability id", scan_types=(ALPHA, BETA), **extra):
    return {"domain": "cross_tool_dedupe", "title": title, "rationale": "Both tools report the same CVEs.",
            "cross_tool": {"scan_types": list(scan_types), "hash_fields": fields}, **extra}


@override_settings(HASHCODE_FIELDS_PER_SCANNER=HASHCODE, DEDUPLICATION_ALGORITHM_PER_PARSER=ALGORITHMS)
class SenseiAdvisorTest(SeededBehaviourSettingsMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, ProWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()
        for user in (cls.admin, cls.reader, cls.outsider, cls.staff):
            UserContactInfo.objects.get_or_create(user=user)
        cls.ai = AIModelSettings.objects.create(provider="anthropic", api_key=dojo_crypto_encrypt("sk-ant-x"))
        cls.alpha_type = Test_Type.objects.create(name=ALPHA)
        cls.beta_type = Test_Type.objects.create(name=BETA)
        cls.t_alpha = cls.typed_test(cls.asset_a, cls.alpha_type)
        cls.t_beta = cls.typed_test(cls.asset_a, cls.beta_type)
        cls.t_alpha_b = cls.typed_test(cls.asset_b, cls.alpha_type)
        # Every content field of these findings carries the marker; only counts may leave the database
        for index, (test, cve) in enumerate(((cls.t_alpha, "CVE-2026-0001"), (cls.t_beta, "CVE-2026-0001"),
                                             (cls.t_alpha, "CVE-2026-0002"), (cls.t_alpha_b, "CVE-2026-0003"))):
            cls.make_finding(test, "Critical" if index % 2 else "High", title=f"{MARKER} title {index}",
                             cves=[cve], file_path=f"/src/{MARKER}/{index}.py", component_name=f"{MARKER}-lib")
        cls.f_plain = cls.make_finding(cls.test_a, "High", title=f"{MARKER} plain")
        Finding.objects.filter(title__startswith=MARKER).update(description=f"{MARKER} description",
                                                                mitigation=f"{MARKER} mitigation")
        cls.permitted = type(cls.reader).objects.create(username="advisor-permitted")
        cls.permitted.user_permissions.add(Permission.objects.get(codename="add_advisoranalysis",
                                                                  content_type__app_label="pro_sensei"))

    @classmethod
    def typed_test(cls, product, test_type):
        test = cls.make_test(product)
        test.test_type, test.scan_type = test_type, test_type.name
        test.save()
        return test

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.recorder = stack.enter_context(ConnectRecorder().installed())
        stack.enter_context(fake_dns(DNS))
        # The OSS open-source banner fetches a message once per cache period; serve it from the cache
        cache.set(os_message.CACHE_KEY, None, 600)
        self.addCleanup(lambda: self.assertEqual([], self.recorder.addresses, "a socket was opened"))

    # -- helpers ------------------------------------------------------------------------------------

    def start(self, domains=ALL_DOMAINS, user=None):
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            analysis = advisor.start_analysis(user or self.admin, domains)
        self.assertEqual([((tasks.run_advisor, analysis.id), {"force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])
        return analysis

    def analyse(self, *items, domains=ALL_DOMAINS, body=None):
        analysis = self.start(domains)
        llm = LlmTransport([{"method": "POST", "url": LLM_URL, "body": body or reply(*items)}])
        with llm.installed():
            tasks.run_advisor(analysis.id)
        llm.assert_complete(self)
        analysis.refresh_from_db()
        return analysis, llm

    def lowered_thresholds(self):
        return {"low_risk_threshold": 0.01, "medium_risk_threshold": 0.02, "needs_action_risk_threshold": 0.03,
                "urgent_risk_threshold": 0.04}

    # -- data minimisation -----------------------------------------------------------------------

    def test_aggregates_contain_no_finding_content(self):
        analysis, llm = self.analyse(engine_item(**self.lowered_thresholds()), cross_item(["title"]),
                                     cross_item(["vulnerability_ids"], title="By CVE"))
        self.assertEqual("success", analysis.status, analysis.message)
        self.assertNotIn(MARKER, json.dumps(analysis.aggregates))
        self.assertNotIn(MARKER, json.dumps(llm.requests))
        for rec in AdvisorRecommendation.objects.filter(analysis=analysis):
            self.assertNotIn(MARKER, json.dumps([rec.stats, rec.impact, rec.change]))
        # What was sent is exactly what is stored, and it is the allowlisted shape
        sent = llm.requests[0]["json"]["messages"][0]["content"]
        self.assertIn(json.dumps(analysis.aggregates, indent=1, sort_keys=True), sent)
        advisor.assert_allowlisted(analysis.aggregates)
        alpha = next(r for r in analysis.aggregates["deduplication"]["scan_types"] if r["scan_type"] == ALPHA)
        self.assertEqual({"scan_type": ALPHA, "findings": 3, "tests": 2, "algorithm": "hash_code",
                          "hash_fields": HASHCODE[ALPHA],
                          "field_coverage": [{"field": "title", "pct": 100.0}, {"field": "severity", "pct": 100.0},
                                             {"field": "file_path", "pct": 100.0}, {"field": "payload", "pct": 0.0}]},
                         alpha)
        self.assertEqual([DEAD], analysis.aggregates["deduplication"]["dead_entries"])
        self.assertEqual(2, analysis.aggregates["deduplication"]["cross_tool_overlap"])
        # The system prompt is the constant one, and the provider was asked for the structured schema
        body = llm.requests[0]["json"]
        self.assertEqual(advisor.SYSTEM_PROMPT, body["system"][0]["text"])
        self.assertEqual("json_schema", body["output_config"]["format"]["type"])
        self.assertEqual("high", body["output_config"]["effort"])
        self.assertTrue(body["stream"])

    def test_allowlist_rejects_unknown_keys(self):
        strings = advisor.allowed_strings()
        advisor.assert_allowlisted({"domains": ["prioritization"], "deduplication": {"scan_types": [
            {"scan_type": ALPHA, "findings": 1, "hash_fields": ["title"]}]}}, strings)
        for bad in ({"titles": []}, {"deduplication": {"scan_types": [{"sample": 1}]}},
                    {"deduplication": {"scan_types": [{"scan_type": f"{MARKER} title 0"}]}},
                    {"domains": [object()]}):
            with self.subTest(bad=bad), self.assertRaises(advisor.AllowlistError):
                advisor.assert_allowlisted(bad, strings)
        # A payload that fails the check is never sent: the analysis fails before any model call
        analysis = self.start()
        llm = LlmTransport([])
        leaked = {"domains": ["prioritization"], "sample": [f"{MARKER} title 0"]}
        with llm.installed(), patch.object(advisor, "build_aggregates", return_value=leaked):
            tasks.run_advisor(analysis.id)
        analysis.refresh_from_db()
        self.assertEqual(("failed", advisor.ALLOWLIST_FAILED), (analysis.status, analysis.message))
        self.assertEqual([], llm.requests)

    # -- honest numbers ------------------------------------------------------------------------

    def test_simulation_is_computed_not_model_supplied(self):
        item = engine_item(**self.lowered_thresholds())
        item["impact"] = {"based_on": 999, "changed": 999, "matrix": {"Low": {"Urgent": 999}}}
        item["stats"] = {"engine": "Default", "assets": 999}
        analysis, _llm = self.analyse(item, domains=["prioritization"])
        rec = AdvisorRecommendation.objects.get(analysis=analysis)
        # Recompute independently with the public scoring function
        base = PrioritizationEngine.objects.get(is_default=True)
        proposed = PrioritizationEngine(name="x", **{**advisor._engine_values(base), **self.lowered_thresholds()})
        rows = list(Finding.objects.filter(active=True).order_by("-id").values(*prioritization._FINDING_VALUES))
        expected = {}
        for row in rows:
            finding, asset = prioritization.inputs_from_values(row, 0)
            before = prioritization.compute_priority(finding, asset, base).risk
            after = prioritization.compute_priority(finding, asset, proposed).risk
            if before != after:
                expected.setdefault(before, {}).setdefault(after, 0)
                expected[before][after] += 1
        changed = sum(n for targets in expected.values() for n in targets.values())
        self.assertGreater(changed, 0)
        self.assertEqual({"based_on": len(rows), "changed": changed, "changed_pct": round(100 * changed / len(rows), 1),
                          "matrix": expected}, rec.impact)
        self.assertEqual("Default", rec.stats["engine"])
        self.assertEqual(2, rec.stats["assets"])
        self.assertFalse(rec.low_effect)
        # The card says what the simulation was based on
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_advisor_analysis", args=[analysis.id]))
        self.assertContains(page, f"Based on {len(rows)} findings. {changed} would change band.")
        # None of the model-supplied numbers is shown, in the texts that would show them. (Not a page-wide "999":
        # the session-expiry script's clock-based warningTime and reused-database ids can contain it.)
        for supplied in ("Based on 999 findings", "999 would change band", "Low → Urgent: 999",
                         "used by 999 assets"):
            self.assertNotContains(page, supplied)
        self.assertContains(page, "used by 2 assets")

    # -- recommendation filtering -------------------------------------------------------------

    def test_collapse_recommendation_dropped(self):
        analysis, _llm = self.analyse(cross_item(["severity"], title="Hash on severity"),
                                      cross_item(["vulnerability_ids"], title="By CVE"),
                                      domains=["cross_tool_dedupe"])
        self.assertEqual(["By CVE"], list(analysis.recommendations.values_list("title", flat=True)))
        self.assertIn('Dropped "Hash on severity": one hash would hold 2 of the 3 Advisor Alpha Scan findings.',
                      analysis.message)
        kept = analysis.recommendations.get()
        self.assertEqual({"pairs": 1, "merged_findings": 1, "tool_pairs": [[ALPHA, BETA]], "rehash": 4},
                         kept.impact)
        # Invalid items and range failures are discarded and counted
        analysis, _llm = self.analyse(
            cross_item(["title"], scan_types=(ALPHA, "Unknown Scan")),
            cross_item(["endpoints"]),
            {"domain": "cross_tool_dedupe", "title": "No change", "rationale": "x"},
            cross_item(["not_a_field"]),
            engine_item(title="Wrong domain"),
            domains=["cross_tool_dedupe"])
        self.assertEqual(0, analysis.recommendations.count())
        self.assertIn("5 items were discarded because they failed validation or a range check.", analysis.message)

    def test_low_effect_flagged(self):
        base = PrioritizationEngine.objects.get(is_default=True)
        analysis, _llm = self.analyse(
            engine_item(title="Nudge", urgent_risk_threshold=base.urgent_risk_threshold + 0.01),
            engine_item(title="Shift", **self.lowered_thresholds()),
            cross_item(["vulnerability_ids"], title="By CVE"),
            domains=["prioritization", "cross_tool_dedupe"])
        flags = dict(analysis.recommendations.values_list("title", "low_effect"))
        self.assertEqual({"Nudge": True, "Shift": False, "By CVE": False}, flags)
        nudge = analysis.recommendations.get(title="Nudge")
        self.assertEqual(0, nudge.impact["changed"])
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_advisor_analysis", args=[analysis.id])), "Low effect",
                            count=1)

    # -- apply and revert ----------------------------------------------------------------------

    def test_apply_creates_unassigned_engine_and_revert_deletes(self):
        analysis, _llm = self.analyse(engine_item(**self.lowered_thresholds()), domains=["prioritization"])
        rec = analysis.recommendations.get()
        base = PrioritizationEngine.objects.get(is_default=True)
        before = advisor._engine_values(base)
        engines = set(PrioritizationEngine.objects.values_list("id", flat=True))
        assignments = list(ProductPrioritization.objects.values_list("product_id", "engine_id"))
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, "apply"]))
        rec.refresh_from_db()
        created = PrioritizationEngine.objects.exclude(id__in=engines).get()
        self.assertEqual(("applied", created.id, self.admin.id), (rec.status, rec.created_engine_id, rec.applied_by_id))
        self.assertEqual("Advisor: Tighten thresholds", created.name)
        self.assertFalse(created.is_default)
        self.assertEqual(0, created.assignments.count())
        self.assertEqual({**before, **self.lowered_thresholds()}, advisor._engine_values(created))
        self.assertEqual({"base_engine": "Default", "values": before}, rec.previous)
        base.refresh_from_db()
        self.assertEqual(before, advisor._engine_values(base), "the live engine is never edited")
        self.assertEqual(assignments, list(ProductPrioritization.objects.values_list("product_id", "engine_id")))
        # Applying twice creates nothing more
        self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, "apply"]))
        self.assertEqual(len(engines) + 1, PrioritizationEngine.objects.count())
        # Revert restores exactly: the created engine is gone and nothing else changed
        self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, "revert"]))
        rec.refresh_from_db()
        self.assertEqual(("reverted", self.admin.id), (rec.status, rec.reverted_by_id))
        self.assertEqual(engines, set(PrioritizationEngine.objects.values_list("id", flat=True)))
        base.refresh_from_db()
        self.assertEqual(before, advisor._engine_values(base))
        self.assertEqual(assignments, list(ProductPrioritization.objects.values_list("product_id", "engine_id")))

    def test_revert_blocked_when_assigned(self):
        analysis, _llm = self.analyse(engine_item(**self.lowered_thresholds()), domains=["prioritization"])
        rec = analysis.recommendations.get()
        advisor.apply_recommendation(rec.id, self.admin)
        rec.refresh_from_db()
        ProductPrioritization.objects.create(product=self.asset_b, engine=rec.created_engine)
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, "revert"]), follow=True)
        self.assertContains(response, advisor.REVERT_BLOCKED)
        rec.refresh_from_db()
        self.assertEqual("applied", rec.status)
        self.assertTrue(PrioritizationEngine.objects.filter(pk=rec.created_engine_id).exists())
        self.assertTrue(ProductPrioritization.objects.filter(product=self.asset_b, engine=rec.created_engine).exists())

    def test_dedupe_apply_unavailable_with_reason(self):
        analysis, _llm = self.analyse(
            cross_item(["vulnerability_ids"], title="By CVE"),
            {"domain": "dedupe_hygiene", "title": "Remove dead entry", "rationale": "No tests.",
             "hygiene": {"kind": "remove_dead_entry", "scan_type": DEAD, "fields": []}},
            {"domain": "dedupe_hygiene", "title": "Prune payload", "rationale": "Never set.",
             "hygiene": {"kind": "prune_fields", "scan_type": ALPHA, "fields": ["payload"]}},
            {"domain": "dedupe_hygiene", "title": "Prune title", "rationale": "Set everywhere.",
             "hygiene": {"kind": "prune_fields", "scan_type": ALPHA, "fields": ["title"]}},
            domains=["cross_tool_dedupe", "dedupe_hygiene"])
        recs = {r.title: r for r in analysis.recommendations.all()}
        self.assertEqual({"By CVE", "Remove dead entry", "Prune payload"}, set(recs), "a set field is not pruned")
        for rec in recs.values():
            self.assertEqual((False, advisor.DEDUPE_UNAVAILABLE), (rec.apply_available, rec.apply_unavailable_reason))
        self.assertEqual(["title", "severity", "file_path"], recs["Prune payload"].change["rows"][0]["after"])
        engines = PrioritizationEngine.objects.count()
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_advisor_analysis", args=[analysis.id]))
        self.assertContains(page, "DD_HASHCODE_FIELDS_PER_SCANNER")
        response = self.client.post(reverse("pro_advisor_recommendation", args=[recs["By CVE"].id, "apply"]),
                                    follow=True)
        self.assertContains(response, "update DD_HASHCODE_FIELDS_PER_SCANNER")
        recs["By CVE"].refresh_from_db()
        self.assertEqual("proposed", recs["By CVE"].status)
        self.assertEqual(engines, PrioritizationEngine.objects.count())
        # Dismiss works on any proposed recommendation
        self.client.post(reverse("pro_advisor_recommendation", args=[recs["By CVE"].id, "dismiss"]))
        recs["By CVE"].refresh_from_db()
        self.assertEqual("dismissed", recs["By CVE"].status)

    # -- limits and access --------------------------------------------------------------------

    def statements_of(self, call):
        statements = []

        def record(execute, sql, params, many, context):
            statements.append((sql, tuple(connection.savepoint_ids)))
            return execute(sql, params, many, context)

        before = tuple(connection.savepoint_ids)
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True), connection.execute_wrapper(record):
            result = call()
        return result, statements, before

    def test_daily_limit(self):
        # start_analysis called directly (no view, no caller transaction): lock, count and inserts in its own savepoint
        _analysis, statements, before = self.statements_of(lambda: advisor.start_analysis(self.admin, []))

        def index(predicate, what):
            found = next((i for i, (sql, _stack) in enumerate(statements) if predicate(sql)), None)
            self.assertIsNotNone(found, what)
            return found

        lock = index(lambda sql: "pro_sensei_aimodelsettings" in sql and "FOR UPDATE" in sql,
                     "the AI settings row is not locked before the limit check")
        own = statements[lock][1]
        self.assertGreater(len(own), len(before), "the lock is not inside a transaction the service opened")
        count = index(lambda sql: "COUNT(*)" in sql and "pro_sensei_advisoranalysis" in sql, "no limit count")
        inserts = [index(lambda sql, t=table: sql.lstrip().upper().startswith("INSERT") and f'"{t}"' in sql, table)
                   for table in ("pro_sensei_senseirun", "pro_sensei_advisoranalysis")]
        released = index(lambda sql: sql.startswith(f'RELEASE SAVEPOINT "{own[len(before)]}"'), "never released")
        self.assertLess(lock, count)
        for position in inserts:
            self.assertLess(count, position)
            self.assertLess(position, released)
        for _ in range(constants.ADVISOR_DAILY_LIMIT - 1):
            self.start()
        self.assertEqual(constants.ADVISOR_DAILY_LIMIT, AdvisorAnalysis.objects.count())
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True), \
                self.assertRaisesMessage(advisor.AdvisorError, "daily limit of 5 analyses"):
            advisor.start_analysis(self.admin, [])
        self.assertEqual([], dispatch.call_args_list)
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_advisor"))
        self.assertContains(page, "Analyses left today: 0 of 5")
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_advisor_analyze"), {"domain": ["prioritization"]}, follow=True)
        self.assertContains(response, "The Advisor&#x27;s daily limit of 5 analyses is reached.")
        self.assertEqual((5, 5), (AdvisorAnalysis.objects.count(), SenseiRun.objects.filter(kind="advisor").count()))
        self.assertEqual([], dispatch.call_args_list)

    def test_permissions(self):
        analysis, _llm = self.analyse(engine_item(**self.lowered_thresholds()), domains=["prioritization"])
        rec = analysis.recommendations.get()
        gets = [reverse("pro_advisor"), reverse("pro_advisor_analysis", args=[analysis.id])]
        for user in (self.admin, self.staff, self.permitted):
            self.client.force_login(user)
            for url in gets:
                with self.subTest(user=user.username, url=url):
                    self.assertEqual(200, self.client.get(url).status_code)
        for user in (self.reader, self.outsider):
            self.client.force_login(user)
            for url in gets:
                with self.subTest(user=user.username, url=url):
                    assert_denied(self, self.client.get(url))
            with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
                assert_denied(self, self.client.post(reverse("pro_advisor_analyze"), {}))
            self.assertEqual([], dispatch.call_args_list)
            for op in ("apply", "revert", "dismiss"):
                assert_denied(self, self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, op])))
        rec.refresh_from_db()
        self.assertEqual("proposed", rec.status)
        # Apply also needs the permission of the change itself (creating an engine)
        engines = PrioritizationEngine.objects.count()
        self.client.force_login(self.permitted)
        assert_denied(self, self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, "apply"])))
        self.assertEqual(engines, PrioritizationEngine.objects.count())
        page = self.client.get(reverse("pro_advisor_analysis", args=[analysis.id]))
        self.assertContains(page, "You cannot create prioritization engines.")
        # Unknown operations and recommendations are 404; GET on a POST route is 405
        self.client.force_login(self.admin)
        self.assertEqual(404, self.client.post(reverse("pro_advisor_recommendation", args=[rec.id, "delete"]))
                         .status_code)
        self.assertEqual(404, self.client.post(reverse("pro_advisor_recommendation", args=[rec.id + 999, "apply"]))
                         .status_code)
        self.assertEqual(405, self.client.get(reverse("pro_advisor_analyze")).status_code)
        # The rail item shows for permitted users only
        from dojo.pro.shell import services as shell  # noqa: PLC0415 -- the test's own import

        def shown(user):
            return {node["key"] for _section, node in shell.iter_leaves(shell.build_nav(user=user))}
        self.assertIn("advisor", shown(self.permitted))
        self.assertIn("advisor", shown(self.staff))
        self.assertNotIn("advisor", shown(self.reader))

    def test_get_has_no_writes(self):
        analysis, _llm = self.analyse(engine_item(**self.lowered_thresholds()),
                                      cross_item(["vulnerability_ids"], title="By CVE"))
        self.client.force_login(self.admin)
        for url in (reverse("pro_advisor"), reverse("pro_advisor_analysis", args=[analysis.id])):
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(url).status_code)
            writes = [q["sql"] for q in queries.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)

    def test_page_query_bound(self):
        self.client.force_login(self.admin)
        self.start()
        self.client.get(reverse("pro_advisor"))
        with CaptureQueriesContext(connection) as one:
            self.assertContains(self.client.get(reverse("pro_advisor")), "pro-advisor-analyses")
        AdvisorAnalysis.objects.bulk_create([AdvisorAnalysis(domains=ALL_DOMAINS, status="success",
                                                             recommendation_count=i) for i in range(12)])
        with CaptureQueriesContext(connection) as many:
            self.assertContains(self.client.get(reverse("pro_advisor")), "pro-advisor-analyses")
        self.assertEqual(len(one.captured_queries), len(many.captured_queries))
        # The empty state
        AdvisorAnalysis.objects.all().delete()
        self.assertContains(self.client.get(reverse("pro_advisor")), "No analyses yet.")

    # -- the configurable daily limit ------------------------------------------------------------

    def set_limit(self, limit):
        AIModelSettings.objects.filter(pk=self.ai.pk).update(advisor_daily_limit=limit)

    def prior_analyses(self, n):
        # Created now, when the test builds them, so they count as today's
        AdvisorAnalysis.objects.bulk_create([AdvisorAnalysis(domains=ALL_DOMAINS, status="success")
                                             for _ in range(n)])

    def test_daily_limit_defaults_to_five(self):
        self.assertEqual((5, 100), (constants.ADVISOR_DAILY_LIMIT, constants.ADVISOR_DAILY_LIMIT_MAX))
        self.assertEqual(5, AIModelSettings().advisor_daily_limit)
        self.assertEqual(5, AIModelSettings.objects.get(pk=self.ai.pk).advisor_daily_limit)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_advisor")), "Analyses left today: 5 of 5")
        page = self.client.get(reverse("pro_ai_model_settings"))
        self.assertContains(page, 'name="advisor_daily_limit"')
        self.assertContains(page, "Default 5; from 1 to 100.")

    def test_saved_limit_is_enforced_under_the_lock(self):
        self.set_limit(3)
        self.prior_analyses(2)
        # The third start: the limit is read from the locked settings row, before the count and the inserts
        _analysis, statements, before = self.statements_of(lambda: advisor.start_analysis(self.admin, []))
        lock = next(i for i, (sql, _s) in enumerate(statements)
                    if "pro_sensei_aimodelsettings" in sql and "FOR UPDATE" in sql)
        count = next(i for i, (sql, _s) in enumerate(statements)
                     if "COUNT(*)" in sql and "pro_sensei_advisoranalysis" in sql)
        insert = next(i for i, (sql, _s) in enumerate(statements)
                      if sql.lstrip().upper().startswith("INSERT") and '"pro_sensei_advisoranalysis"' in sql)
        self.assertLess(lock, count)
        self.assertLess(count, insert)
        self.assertGreater(len(statements[lock][1]), len(before), "the lock is not inside the service's transaction")
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True), \
                self.assertRaisesMessage(advisor.AdvisorError, "daily limit of 3 analyses"):
            advisor.start_analysis(self.admin, [])
        self.assertEqual([], dispatch.call_args_list)
        self.assertEqual(3, AdvisorAnalysis.objects.count())
        # At the maximum, the 100th analysis starts and the 101st is refused
        self.set_limit(100)
        self.prior_analyses(96)
        self.start()
        self.assertEqual(100, AdvisorAnalysis.objects.count())
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True), \
                self.assertRaisesMessage(advisor.AdvisorError, "daily limit of 100 analyses"):
            advisor.start_analysis(self.admin, [])
        self.assertEqual([], dispatch.call_args_list)
        self.client.force_login(self.admin)
        self.assertContains(self.client.get(reverse("pro_advisor")), "Analyses left today: 0 of 100")

    def test_limit_outside_1_to_100_is_refused_everywhere(self):
        self.client.force_login(self.admin)
        url = reverse("pro_ai_model_settings")
        for value in ("0", "101", "-1", "2.5", "five", ""):
            with self.subTest(form=value):
                response = self.client.post(url, form_data(advisor_daily_limit=value))
                self.assertEqual(200, response.status_code)
                self.assertTrue(response.context["form"].errors.get("advisor_daily_limit"))
                self.assertEqual(5, AIModelSettings.objects.get(pk=self.ai.pk).advisor_daily_limit)
        for value in ("1", "100"):
            with self.subTest(form=value):
                self.assertEqual(302, self.client.post(url, form_data(advisor_daily_limit=value)).status_code)
                self.assertEqual(int(value), AIModelSettings.objects.get(pk=self.ai.pk).advisor_daily_limit)
        # Model validation (used by the admin and any form) refuses the same values
        for value in (0, 101, -1, 2.5):
            with self.subTest(model=value), self.assertRaises(ValidationError):
                AIModelSettings(provider="anthropic", advisor_daily_limit=value).full_clean()
        AIModelSettings(provider="anthropic", advisor_daily_limit=100).full_clean()
        # And the database refuses a direct write
        for value in (0, 101):
            with self.subTest(database=value), self.assertRaises(IntegrityError), transaction.atomic():
                AIModelSettings.objects.filter(pk=self.ai.pk).update(advisor_daily_limit=value)
        self.assertEqual(100, AIModelSettings.objects.get(pk=self.ai.pk).advisor_daily_limit)

    def test_limit_change_needs_the_settings_permission_and_is_audited(self):
        # Only those who may edit AI Model Settings (superusers) may change it; the Advisor permission is not enough
        for user in (self.staff, self.permitted, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.post(reverse("pro_ai_model_settings"), form_data(advisor_daily_limit="50")))
        self.assertEqual(5, AIModelSettings.objects.get(pk=self.ai.pk).advisor_daily_limit)
        self.client.force_login(self.admin)
        self.assertEqual(302, self.client.post(reverse("pro_ai_model_settings"),
                                               form_data(advisor_daily_limit="7")).status_code)
        event = AIModelSettings.objects.get(pk=self.ai.pk).events.order_by("-pgh_id").first()
        self.assertEqual(7, event.advisor_daily_limit)
        # Who may run an analysis is unchanged: the Advisor permission, not the settings page
        self.client.force_login(self.permitted)
        self.assertEqual(200, self.client.get(reverse("pro_advisor")).status_code)
        self.assertContains(self.client.get(reverse("pro_advisor")), "Analyses left today: 7 of 7")
