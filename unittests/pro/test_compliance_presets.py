"""Framework Presets (pro_compliance, PRO-FEATURE-MAP 6.3): registry, preview, apply, revert, drift, pages."""
import datetime
import re
from unittest.mock import patch

from django.contrib.auth.models import Permission
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import (
    Dojo_User,
    Engagement,
    Finding,
    Product,
    Product_Type,
    SLA_Configuration,
    System_Settings,
    Test,
    Test_Type,
)
from dojo.pro.compliance import preset_registry, presets
from dojo.pro.compliance.constants import PresetChangeAction, PresetChangeKind, PresetStatus, Scope
from dojo.pro.compliance.models import FrameworkPresetApplication, FrameworkPresetChange, ScanCadencePolicy
from dojo.pro.shell import services as shell_services
from dojo.sla_config.helpers import async_update_sla_expiration_dates_sla_config_sync
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin, SeededBehaviourSettingsMixin
from unittests.pro.test_governance_audit import assert_denied

# pghistory prepends "SELECT set_config(...);" to statements run inside a history context, so a write can follow a ";".
WRITE = re.compile(r"(^|;)\s*(INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
# OSS's SLA_Configuration.save() imports dojo_dispatch_task inside the method, so it is patched at its source.
DISPATCH = "dojo.celery_dispatch.dojo_dispatch_task"
CE = preset_registry.get("uk_cyber_essentials")
E8 = preset_registry.get("au_essential_eight")
SLA_VALUES = ("critical", "enforce_critical", "high", "enforce_high", "medium", "enforce_medium", "low", "enforce_low")


def values(config):
    config.refresh_from_db()
    return {name: getattr(config, name) for name in (*SLA_VALUES, "name", "description", "async_updating")}


def counts():
    return (SLA_Configuration.objects.count(), ScanCadencePolicy.objects.count(),
            FrameworkPresetApplication.objects.count(), FrameworkPresetChange.objects.count())


class PresetWorld:
    @classmethod
    def build_world(cls):
        cls.admin = Dojo_User.objects.create(username="preset-admin", is_superuser=True, is_staff=True)
        cls.user = Dojo_User.objects.create(username="preset-user")
        cls.staff = Dojo_User.objects.create(username="preset-staff", is_staff=True)
        cls.staff.user_permissions.add(*Permission.objects.filter(
            codename__in=["add_sla_configuration", "change_sla_configuration", "view_sla_configuration"]))
        cls.default = SLA_Configuration.objects.get(pk=presets.default_sla_configuration_id())
        cls.used = SLA_Configuration.objects.create(name="Preset Used SLA", critical=7, high=30, medium=90, low=120)
        cls.spare = SLA_Configuration.objects.create(name="Preset Spare SLA", critical=5, high=25, medium=60, low=100,
                                                     enforce_low=False)
        cls.org = Product_Type.objects.create(name="Preset Org")
        cls.asset = Product.objects.create(name="Preset Asset", prod_type=cls.org, description="a",
                                           sla_configuration=cls.used)
        cls.other_asset = Product.objects.create(name="Preset Other Asset", prod_type=cls.org, description="b",
                                                 sla_configuration=cls.default)

    def apply(self, preset, variant=None, targets=None, *, confirmed=False, user=None):
        plan = presets.plan(preset, variant, targets)
        return presets.apply(user or self.admin, preset, variant, targets, fingerprint=plan.fingerprint,
                             confirmed=confirmed)


class PresetRegistryTest(DojoTestCase):
    def test_registry_values_match_the_cited_sources(self):
        # NCSC Cyber Essentials Requirements for IT Infrastructure v3.3 (April 2026): critical/high within 14 days.
        self.assertIn("v3.3", CE.source_version)
        (variant,) = CE.variants
        (item,) = variant.sla
        self.assertEqual({"critical": 14, "high": 14}, item.days)
        self.assertEqual({"critical": 14, "enforce_critical": True, "high": 14, "enforce_high": True}, item.governed())
        self.assertEqual((), variant.cadence)  # the scheme sets no scanning interval
        # ASD Essential Eight Maturity Model (November 2023), Critical / High / Medium / Low days per asset class.
        self.assertEqual("November 2023", E8.source_version)
        expected = {
            "ml1": {"online": (2, 14, 14, 14), "untrusted": (14, 14, 14, 14), "other": (30, 30, 30, 30)},
            "ml2": {"online": (2, 14, 14, 14), "untrusted": (14, 14, 14, 14), "other": (30, 30, 30, 30)},
            "ml3": {"online": (2, 14, 14, 14), "untrusted": (2, 14, 14, 14), "other": (2, 30, 30, 30)},
        }
        self.assertEqual(list(expected), [variant.key for variant in E8.variants])
        for variant in E8.variants:
            with self.subTest(variant=variant.key):
                got = {item.key.rsplit("_", 1)[1]: tuple(item.days[s] for s in preset_registry.SEVERITIES)
                       for item in variant.sla}
                self.assertEqual(expected[variant.key], got)
                self.assertEqual([14], [item.interval_days for item in variant.cadence])
                self.assertEqual(3, len(variant.unavailable))
        self.assertIsNone(E8.variant("ml4"))

    def test_wording_never_claims_compliance_or_certification(self):
        for preset in preset_registry.PRESETS:
            texts = [str(preset.summary), str(preset.notes)]
            for variant in preset.variants:
                texts += [str(variant.description)] + [item.description + str(item.note) for item in variant.sla]
            for text in texts:
                with self.subTest(text=text[:40]):
                    self.assertNotRegex(text.lower(), r"\b(compliant|compliance|certif)")


class PresetServiceTest(PinnedRulesListenerMixin, PresetWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_preview_writes_nothing(self):
        before = counts(), values(self.used), values(self.default)
        with CaptureQueriesContext(connection) as queries:
            plan = presets.plan(CE, None, {"ce_sla": str(self.used.id)})
        self.assertEqual([], [q["sql"] for q in queries if WRITE.search(q["sql"])])
        self.assertEqual((counts(), values(self.used), values(self.default)), before)
        (step,) = plan.sla
        self.assertEqual(PresetChangeAction.UPDATE, step.action)
        self.assertEqual([("critical", 7, 14, True), ("enforce_critical", True, True, False), ("high", 30, 14, True),
                          ("enforce_high", True, True, False)], step.rows)
        self.assertEqual(1, step.asset_count)
        self.assertTrue(plan.needs_confirm)

    def test_preview_counts_every_asset_on_a_target(self):
        for name in ("Preset Count A", "Preset Count B", "Preset Count C"):
            Product.objects.create(name=name, prod_type=self.org, description="c", sla_configuration=self.spare)
        (step,) = presets.plan(CE, None, {"ce_sla": self.spare.id}).sla
        self.assertEqual(3, step.asset_count)
        self.assertTrue(step.needs_confirm)

    def test_apply_creates_named_configurations_and_a_disabled_policy(self):
        before = counts()
        assets = dict(Product.objects.values_list("id", "sla_configuration_id"))
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            application = self.apply(E8, "ml2")
        dispatch.assert_not_called()  # new configurations have no findings to recalculate
        self.assertEqual((before[0] + 3, before[1] + 1, before[2] + 1, before[3] + 4), counts())
        created = {config.name: config for config in SLA_Configuration.objects.filter(name__startswith="Essential Eight")}
        self.assertEqual(
            {"Essential Eight ML2: online services": (2, 14, 14, 14),
             "Essential Eight ML2: untrusted-content applications": (14, 14, 14, 14),
             "Essential Eight ML2: other systems": (30, 30, 30, 30)},
            {name: (c.critical, c.high, c.medium, c.low) for name, c in created.items()})
        self.assertTrue(all(c.enforce_critical and c.enforce_high and c.enforce_medium and c.enforce_low
                            for c in created.values()))
        policy = ScanCadencePolicy.objects.get(name="Essential Eight ML2: scan every asset at least fortnightly")
        self.assertEqual((Scope.ALL, 14, 0, False, False),
                         (policy.scope_type, policy.interval_days, policy.grace_days, policy.enabled, policy.notify))
        self.assertEqual(assets, dict(Product.objects.values_list("id", "sla_configuration_id")))  # nothing moved
        self.assertEqual((E8.key, E8.version, "ml2", PresetStatus.APPLIED, self.admin.id),
                         (application.preset_key, application.preset_version, application.variant, application.status,
                          application.applied_by_id))
        changes = list(application.changes.all())
        self.assertEqual({(PresetChangeKind.CADENCE_POLICY, PresetChangeAction.CREATE, policy.id)} | {
            (PresetChangeKind.SLA_CONFIGURATION, PresetChangeAction.CREATE, c.id) for c in created.values()},
            {(c.kind, c.action, c.object_id) for c in changes})
        self.assertTrue(all(c.before is None for c in changes))

    def test_new_configuration_takes_the_default_days_for_ungoverned_severities_unenforced(self):
        with patch(DISPATCH):
            self.apply(CE)
        config = SLA_Configuration.objects.get(name="UK Cyber Essentials")
        self.assertEqual((14, True, 14, True, self.default.medium, False, self.default.low, False),
                         tuple(getattr(config, name) for name in SLA_VALUES))

    def test_apply_update_dispatches_the_oss_recalculation_like_a_manual_edit(self):
        System_Settings.objects.update(enable_finding_sla=True)
        test_type, _ = Test_Type.objects.get_or_create(name="Preset Scan")
        start = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
        engagement = Engagement.objects.create(name="E", product=self.asset, target_start=start.date(),
                                               target_end=start.date())
        test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=start, target_end=start)
        finding = Finding.objects.create(title="High one", test=test, severity="High", reporter=self.admin,
                                         date=datetime.date(2026, 3, 1), active=True, verified=False)
        finding.refresh_from_db()
        self.assertEqual(datetime.date(2026, 3, 31), finding.sla_expiration_date)  # 30 days on "Preset Used SLA"
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.apply(CE, None, {"ce_sla": self.used.id}, confirmed=True)
        # OSS's own save: the configuration and its assets flagged, one recalculation for the changed severities.
        self.assertEqual(1, dispatch.call_count)
        args, kwargs = dispatch.call_args
        self.assertEqual((async_update_sla_expiration_dates_sla_config_sync, self.used.id, [self.asset.id]), args)
        self.assertEqual({"severities": ["Critical", "High"]}, kwargs)
        self.assertTrue(values(self.used)["async_updating"])
        self.asset.refresh_from_db()
        self.assertTrue(self.asset.async_updating)
        self.assertEqual((14, 14, 90, 120), (self.used.critical, self.used.high, self.used.medium, self.used.low))
        args[0](*args[1:], **kwargs)  # run the dispatched task
        finding.refresh_from_db()
        self.asset.refresh_from_db()
        self.assertEqual(datetime.date(2026, 3, 15), finding.sla_expiration_date)
        self.assertFalse(self.asset.async_updating)
        self.assertFalse(values(self.used)["async_updating"])

    def test_apply_is_atomic(self):
        before = counts(), values(self.used)
        with patch(DISPATCH, side_effect=RuntimeError("broker down")), self.assertRaises(RuntimeError):
            self.apply(E8, "ml1", {"e8_ml1_online": self.used.id}, confirmed=True)
        self.assertEqual((counts(), values(self.used)), before)

    def test_apply_needs_confirmation_for_the_default_or_a_used_configuration(self):
        for target in (self.default, self.used):
            with self.subTest(target=target.name):
                before = counts(), values(target)
                with patch(DISPATCH), self.assertRaisesMessage(presets.PresetError, "Confirm"):
                    self.apply(CE, None, {"ce_sla": target.id})
                self.assertEqual((counts(), values(target)), before)
        with patch(DISPATCH):
            self.apply(CE, None, {"ce_sla": self.spare.id})  # unused, not the default: no confirmation needed
        self.assertEqual((14, 14), (values(self.spare)["critical"], values(self.spare)["high"]))

    def test_apply_refuses_a_stale_plan_a_recalculating_target_and_a_taken_name(self):
        plan = presets.plan(CE, None, {"ce_sla": self.spare.id})
        self.spare.high = 20
        with patch(DISPATCH):
            self.spare.save()
        with patch(DISPATCH), self.assertRaisesMessage(presets.PresetError, "changed since the preview"):
            presets.apply(self.admin, CE, None, {"ce_sla": self.spare.id}, fingerprint=plan.fingerprint,
                          confirmed=False)
        SLA_Configuration.objects.filter(pk=self.spare.pk).update(async_updating=True)
        with patch(DISPATCH), self.assertRaisesMessage(presets.PresetError, "still recalculating"):
            self.apply(CE, None, {"ce_sla": self.spare.id})
        SLA_Configuration.objects.create(name="UK Cyber Essentials")
        with patch(DISPATCH), self.assertRaisesMessage(presets.PresetError, "already exists"):
            self.apply(CE, None, {"ce_sla": "new"})
        self.assertEqual(0, FrameworkPresetApplication.objects.count())
        # By default the existing configuration with the preset's name is the target.
        self.assertEqual("UK Cyber Essentials", presets.plan(CE).sla[0].target.name)

    def test_revert_restores_exactly_and_deletes_what_was_created(self):
        before_used, before_counts = values(self.used), counts()
        with patch(DISPATCH):
            application = self.apply(E8, "ml3", {"e8_ml3_other": self.used.id}, confirmed=True)
        SLA_Configuration.objects.filter(pk=self.used.pk).update(async_updating=False)  # the recalculation finished
        after = values(self.used)
        self.assertEqual((2, 30, 30, 30), (after["critical"], after["high"], after["medium"], after["low"]))
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            presets.revert(self.admin, application.id)
        # Exactly the earlier values, and OSS's recalculation flag set by the save, as on a manual edit.
        self.assertEqual({**before_used, "async_updating": True}, values(self.used))
        self.assertEqual((before_counts[0], before_counts[1]), counts()[:2])
        self.assertEqual(1, dispatch.call_count)
        self.assertEqual({"severities": ["Critical", "Medium", "Low"]}, dispatch.call_args.kwargs)
        application.refresh_from_db()
        self.assertEqual((PresetStatus.REVERTED, self.admin.id),
                         (application.status, application.reverted_by_id))
        self.assertIsNotNone(application.reverted_at)
        with self.assertRaisesMessage(presets.PresetError, "already reverted"):
            presets.revert(self.admin, application.id)

    def test_revert_after_a_manual_change_is_refused_and_changes_nothing(self):
        with patch(DISPATCH):
            application = self.apply(E8, "ml1", {"e8_ml1_online": self.spare.id})
        SLA_Configuration.objects.filter(pk=self.spare.pk).update(async_updating=False)
        self.spare.refresh_from_db()
        self.spare.high = 21
        with patch(DISPATCH):
            self.spare.save()
        SLA_Configuration.objects.filter(pk=self.spare.pk).update(async_updating=False)
        before = counts(), values(self.spare)
        with patch(DISPATCH) as dispatch, self.assertRaisesMessage(presets.PresetError, "(high)"):
            presets.revert(self.admin, application.id)
        dispatch.assert_not_called()
        self.assertEqual((counts(), values(self.spare)), before)
        application.refresh_from_db()
        self.assertEqual(PresetStatus.APPLIED, application.status)

    def test_revert_refused_while_a_created_configuration_is_in_use(self):
        with patch(DISPATCH):
            application = self.apply(CE)
        created = SLA_Configuration.objects.get(name="UK Cyber Essentials")
        Product.objects.filter(pk=self.other_asset.pk).update(sla_configuration=created)
        with self.assertRaisesMessage(presets.PresetError, "assets now use it"):
            presets.revert(self.admin, application.id)
        self.assertTrue(SLA_Configuration.objects.filter(pk=created.pk).exists())

    def test_drift_lists_changed_and_deleted_objects(self):
        with patch(DISPATCH):
            application = self.apply(E8, "ml1")
        self.assertEqual({application.id: []}, presets.drift([application]))
        online = SLA_Configuration.objects.get(name="Essential Eight ML1: online services")
        SLA_Configuration.objects.filter(pk=online.pk).update(critical=5)
        policy = ScanCadencePolicy.objects.get(name__startswith="Essential Eight ML1")
        ScanCadencePolicy.objects.filter(pk=policy.pk).update(enabled=True, notify=True)  # the user's switches
        self.assertEqual({application.id: [("critical", 2, 5)]},
                         {key: [field for item in found for field in item.fields]
                          for key, found in presets.drift([application]).items()})
        policy_id = policy.id
        policy.delete()
        found = {item.missing: item.change.object_id for item in presets.drift([application])[application.id]}
        self.assertEqual({False: online.id, True: policy_id}, found)
        with self.assertRaisesMessage(presets.PresetError, "critical"):
            presets.revert(self.admin, application.id)


class PresetPagesTest(SeededBehaviourSettingsMixin, PinnedRulesListenerMixin, PinnedMfaClockMixin, PresetWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def setUp(self):
        self.client.force_login(self.admin)

    def test_get_pages_write_nothing(self):
        with patch(DISPATCH):
            application = self.apply(CE)
        before = counts()
        for url in (reverse("pro_framework_presets"),
                    reverse("pro_framework_preset_preview", args=[E8.key]) + f"?variant=ml3&target-e8_ml3_online={self.used.id}",
                    reverse("pro_framework_preset_application", args=[application.id])):
            with self.subTest(url=url), CaptureQueriesContext(connection) as queries:
                response = self.client.get(url)
                self.assertEqual(200, response.status_code)
                self.assertEqual([], [q["sql"] for q in queries if WRITE.search(q["sql"])])
        self.assertEqual(before, counts())
        self.assertEqual(405, self.client.get(reverse("pro_framework_preset_apply", args=[CE.key])).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_framework_preset_revert", args=[application.id])).status_code)
        self.assertEqual(404, self.client.get(reverse("pro_framework_preset_preview", args=["pci_dss"])).status_code)

    def test_apply_and_revert_through_the_pages(self):
        preview = self.client.get(reverse("pro_framework_preset_preview", args=[CE.key]) + f"?target-ce_sla={self.used.id}")
        self.assertContains(preview, "data-pro-preset-impact")
        self.assertContains(preview, 'name="confirm"')
        form = {"variant": "", "target-ce_sla": str(self.used.id), "fingerprint": preview.context["plan"].fingerprint}
        url = reverse("pro_framework_preset_apply", args=[CE.key])
        with patch(DISPATCH):
            refused = self.client.post(url, form)
        self.assertEqual(400, refused.status_code)
        self.assertContains(refused, "Confirm that you want to change", status_code=400)
        self.assertEqual(0, FrameworkPresetApplication.objects.count())
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(url, {**form, "confirm": "on"})
        application = FrameworkPresetApplication.objects.get()
        self.assertRedirects(response, reverse("pro_framework_preset_application", args=[application.id]))
        # OSS's SLA recalculation once; the request also queues OSS's search-index update of the flagged asset.
        sla_calls = [c for c in dispatch.call_args_list if c.args[0] is async_update_sla_expiration_dates_sla_config_sync]
        self.assertEqual([((self.used.id, [self.asset.id]), {"severities": ["Critical", "High"]})],
                         [(c.args[1:], c.kwargs) for c in sla_calls])
        self.assertEqual((14, 14), (values(self.used)["critical"], values(self.used)["high"]))
        SLA_Configuration.objects.filter(pk=self.used.pk).update(high=13, async_updating=False)
        page = self.client.get(reverse("pro_framework_preset_application", args=[application.id]))
        self.assertContains(page, "data-pro-preset-drift")
        self.assertContains(self.client.get(reverse("pro_framework_presets")), "data-drifted")
        revert = reverse("pro_framework_preset_revert", args=[application.id])
        with patch(DISPATCH):
            refused = self.client.post(revert, follow=True)
        self.assertContains(refused, "Nothing was reverted.")
        self.assertEqual(13, values(self.used)["high"])
        SLA_Configuration.objects.filter(pk=self.used.pk).update(high=14)
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(revert)
        self.assertEqual((7, 30), (values(self.used)["critical"], values(self.used)["high"]))

    def test_application_page_lists_fields_in_order_and_drops_now_after_revert(self):
        with patch(DISPATCH):
            application = self.apply(CE, None, {"ce_sla": self.spare.id})
        url = reverse("pro_framework_preset_application", args=[application.id])
        page = self.client.get(url)
        (change,) = page.context["changes"]
        self.assertEqual(["Critical days", "Enforce Critical", "High days", "Enforce High"],
                         [str(row["field"]) for row in change["rows"]])
        self.assertContains(page, "As applied")
        SLA_Configuration.objects.filter(pk=self.spare.pk).update(async_updating=False)
        with patch(DISPATCH):
            presets.revert(self.admin, application.id)
        self.assertNotContains(self.client.get(url), "As applied")

    def test_superuser_only_with_rbac_on_and_off(self):
        with patch(DISPATCH):
            application = self.apply(CE)
        gets = [reverse("pro_framework_presets"), reverse("pro_framework_preset_preview", args=[CE.key]),
                reverse("pro_framework_preset_application", args=[application.id])]
        posts = [reverse("pro_framework_preset_apply", args=[CE.key]),
                 reverse("pro_framework_preset_revert", args=[application.id])]
        for rbac in (False, True):
            with override_settings(PRO_RBAC_ENABLED=rbac):
                for user in (self.user, self.staff):
                    with self.subTest(rbac=rbac, user=user.username):
                        self.client.force_login(user)
                        for url in gets:
                            assert_denied(self, self.client.get(url), url)
                        for url in posts:
                            with patch(DISPATCH):
                                assert_denied(self, self.client.post(url, {"variant": ""}), url)
                        keys = {node["key"] for _s, node in shell_services.iter_leaves(shell_services.build_nav(user=user))}
                        self.assertNotIn("finding_workflow.framework_presets", keys)
                self.client.force_login(self.admin)
                self.assertEqual(200, self.client.get(gets[0]).status_code)
        application.refresh_from_db()
        self.assertEqual(PresetStatus.APPLIED, application.status)
        keys = {node["key"] for _s, node in shell_services.iter_leaves(shell_services.build_nav(user=self.admin))}
        self.assertIn("finding_workflow.framework_presets", keys)

    def test_page_query_count_does_not_grow_with_applications(self):
        def measure():
            with CaptureQueriesContext(connection) as queries:
                self.assertEqual(200, self.client.get(reverse("pro_framework_presets")).status_code)
            return len(queries)

        with patch(DISPATCH):
            self.apply(CE)
            self.apply(E8, "ml1")
        two = measure()
        with patch(DISPATCH):
            for variant in ("ml2", "ml3"):
                self.apply(E8, variant)
            presets.revert(self.admin, FrameworkPresetApplication.objects.get(preset_key=CE.key).id)
            self.apply(CE)
        self.assertEqual(two, measure())
