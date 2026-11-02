"""Dashboard layouts: the seeded catalog, visibility, defaults, cloning and layout validation."""
from dojo.models import Dojo_User
from dojo.pro.dashboards import services
from dojo.pro.dashboards.catalog import TEMPLATES, build_template
from dojo.pro.dashboards.constants import STATIC_WIDGET_TYPES, WIDGET_TYPES
from dojo.pro.dashboards.models import DashboardLayout, DashboardPreference
from dojo.pro.dashboards.widgets import HANDLERS
from unittests.dojo_test_case import DojoTestCase

# Pro's catalog "Default Dashboard", widget by widget: (type, title, x, y, w, h).
PRO_DEFAULT_DASHBOARD = [
    ("count", "Passing Products", 0, 0, 3, 2),
    ("count", "Active Engagements", 3, 0, 3, 2),
    ("count", "Last 7 Days", 6, 0, 3, 2),
    ("count", "Closed in Last 7 Days", 9, 0, 3, 2),
    ("count", "Accepted in Last 7 Days", 0, 2, 3, 2),
    ("count", "Failing Products", 3, 2, 3, 2),
    ("count", "Approaching SLA Violation", 6, 2, 3, 2),
    ("count", "Active Critical Findings", 9, 2, 3, 2),
    ("count", "Active High Findings", 0, 4, 3, 2),
    ("count", "Active Medium Findings", 3, 4, 3, 2),
    ("count", "Active Low Findings", 6, 4, 3, 2),
    ("count", "Scanned in Last 3 Months", 9, 4, 3, 2),
    ("graph", "Findings by Severity", 0, 6, 4, 5),
    ("graph", "Findings by Month (Last 6 Months)", 4, 6, 8, 5),
    ("top_n", "Top 10 Graded Assets", 0, 11, 6, 5),
    ("top_n", "Bottom 10 Graded Assets", 6, 11, 6, 5),
]


class CatalogTest(DojoTestCase):
    def test_default_dashboard_is_seeded_exactly_as_pro(self):
        layout = DashboardLayout.objects.get(catalog_key="default-dashboard")
        self.assertTrue(layout.is_catalog and layout.is_shared and layout.is_starter)
        self.assertIsNone(layout.owner_id)
        self.assertEqual(("Default Dashboard", "Overview", "fas fa-house"), (layout.name, layout.category, layout.icon))
        seeded = [(w["type"], w["title"], *(layout.layout[w["id"]][k] for k in "xywh")) for w in layout.widgets]
        self.assertEqual(PRO_DEFAULT_DASHBOARD, seeded)
        by_title = {w["title"]: w["config"] for w in layout.widgets}
        self.assertEqual({"icon": "fas fa-lock", "color": "success", "model": "product", "filters": {"grade": "A,B,C"}},
                         by_title["Passing Products"])
        self.assertEqual({"severity": "Critical", "status_any": "Active"}, by_title["Active Critical Findings"]["filters"])
        self.assertEqual({"status_any": "Active", "sla_days_remaining_less_than_equal_to": 7},
                         by_title["Approaching SLA Violation"]["filters"])
        month = by_title["Findings by Month (Last 6 Months)"]
        self.assertEqual(("bar", "date", "month", True), (month["chart_type"], month["group_by"], month["time_bucket"],
                                                          month["stacked"]))
        self.assertEqual({"duplicate": "false", "date_past_days": 180}, month["filters"])
        self.assertEqual(("numeric_grade", "asc", 10), tuple(by_title["Bottom 10 Graded Assets"][k]
                                                             for k in ("metric", "sort", "limit")))

    def test_every_catalog_widget_type_is_implemented(self):
        self.assertEqual(len(TEMPLATES), DashboardLayout.objects.filter(is_catalog=True).count())
        for template in TEMPLATES:
            widgets, layout = build_template(template)
            for widget in widgets:
                self.assertIn(widget["type"], set(HANDLERS) | STATIC_WIDGET_TYPES)
                self.assertIn(widget["type"], WIDGET_TYPES)
            # The catalog itself passes the validation every saved layout goes through.
            services.clean_layout(widgets, layout)

    def test_catalog_widget_ids_are_stable(self):
        first, _ = build_template(TEMPLATES[0])
        second, _ = build_template(TEMPLATES[0])
        self.assertEqual([w["id"] for w in first], [w["id"] for w in second])


class LayoutServicesTest(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.alice = Dojo_User.objects.create(username="dash-alice")
        cls.bob = Dojo_User.objects.create(username="dash-bob")
        cls.default = DashboardLayout.objects.get(catalog_key="default-dashboard")

    def test_visibility(self):
        private = services.create_layout(self.alice, "Alice private")
        shared = services.create_layout(self.alice, "Alice shared")
        services.set_shared(shared, shared=True)
        visible_to_bob = set(services.visible_layouts(self.bob).values_list("pk", flat=True))
        self.assertIn(shared.pk, visible_to_bob)
        self.assertIn(self.default.pk, visible_to_bob)
        self.assertNotIn(private.pk, visible_to_bob)
        self.assertIsNone(services.get_visible_layout(self.bob, private.pk))
        self.assertTrue(private.can_manage(self.alice))
        self.assertFalse(shared.can_manage(self.bob))
        self.assertFalse(self.default.can_manage(self.alice))
        self.assertEqual([shared.pk], [layout.pk for layout in services.shared_layouts(self.bob)])

    def test_clone_makes_an_independent_personal_copy(self):
        copy = services.clone_layout(self.alice, self.default)
        self.assertEqual((self.alice.pk, False, False, self.default.pk),
                         (copy.owner_id, copy.is_catalog, copy.is_shared, copy.cloned_from_id))
        self.assertEqual("Default Dashboard", copy.name)
        self.assertEqual(len(self.default.widgets), len(copy.widgets))
        self.assertFalse({w["id"] for w in copy.widgets} & {w["id"] for w in self.default.widgets})
        self.assertEqual(set(copy.layout), {w["id"] for w in copy.widgets})
        self.assertEqual([w["title"] for w in self.default.widgets], [w["title"] for w in copy.widgets])
        again = services.clone_layout(self.alice, copy)
        self.assertEqual("Default Dashboard (Copy)", again.name)
        self.default.refresh_from_db()
        self.assertTrue(self.default.is_catalog)

    def test_clone_refuses_layouts_the_user_cannot_see(self):
        private = services.create_layout(self.alice, "Secret")
        with self.assertRaises(services.LayoutError):
            services.clone_layout(self.bob, private)

    def test_default_resolution_never_writes(self):
        before = (DashboardLayout.objects.count(), DashboardPreference.objects.count())
        self.assertEqual(self.default.pk, services.resolve_default(self.bob).pk)  # the starter template
        self.assertEqual(before, (DashboardLayout.objects.count(), DashboardPreference.objects.count()))
        mine = services.create_layout(self.bob, "Mine")
        self.assertEqual(mine.pk, services.resolve_default(self.bob).pk)
        services.set_default(self.bob, self.default)
        self.assertEqual(self.default.pk, services.resolve_default(self.bob).pk)

    def test_a_default_that_became_invisible_is_ignored(self):
        shared = services.create_layout(self.alice, "Team")
        services.set_shared(shared, shared=True)
        services.set_default(self.bob, shared)
        services.set_shared(shared, shared=False)
        self.assertNotEqual(shared.pk, services.resolve_default(self.bob).pk)

    def test_global_default(self):
        tool = DashboardLayout.objects.get(catalog_key="tool-layout")
        services.set_global_default(tool)
        services.set_global_default(self.default)
        self.assertEqual([self.default.pk], list(DashboardLayout.objects.filter(is_global_default=True)
                                                 .values_list("pk", flat=True)))
        self.assertEqual(self.default.pk, services.resolve_default(self.bob).pk)
        private = services.create_layout(self.alice, "Private")
        with self.assertRaises(services.LayoutError):
            services.set_global_default(private)

    def test_names_are_validated(self):
        for name in ("", "   ", "x" * 121):
            with self.subTest(name=name), self.assertRaises(services.LayoutError):
                services.create_layout(self.alice, name)
        self.assertEqual("Two words", services.create_layout(self.alice, "  Two   words ").name)


class LayoutValidationTest(DojoTestCase):
    def widget(self, wid="a", widget_type="count", **config):
        return {"id": wid, "type": widget_type, "title": "T", "config": config}

    def test_valid_layout_is_normalized(self):
        widgets, positions = services.clean_layout(
            [self.widget(), {**self.widget("b", "graph"), "extra": "dropped", "title": "  Spaced   title "}],
            {"a": {"x": 0, "y": 0, "w": 3, "h": 2}, "b": {"x": 3, "y": 0, "w": 9, "h": 5}})
        self.assertEqual({"id", "type", "title", "config", "refresh_interval"}, set(widgets[1]))
        self.assertEqual("Spaced title", widgets[1]["title"])
        self.assertEqual({"x": 0, "y": 0, "w": 3, "h": 2, "min_w": 2, "min_h": 2, "max_w": 6, "max_h": 4}, positions["a"])

    def test_invalid_layouts_are_rejected(self):
        ok = {"a": {"x": 0, "y": 0, "w": 3, "h": 2}}
        cases = [
            ([self.widget()], {"a": {"x": 10, "y": 0, "w": 3, "h": 2}}),  # past column 12
            ([self.widget()], {"a": {"x": 0, "y": 0, "w": 7, "h": 2}}),  # wider than a count allows
            ([self.widget()], {"a": {"x": 0, "y": -1, "w": 3, "h": 2}}),
            ([self.widget()], {"a": {"x": "0; drop", "y": 0, "w": 3, "h": 2}}),
            ([self.widget()], {}),  # no position
            ([self.widget(widget_type="iframe")], ok),
            ([self.widget(), self.widget()], ok),  # duplicate ids
            ([self.widget(wid="<script>")], {"<script>": ok["a"]}),
            ([{**self.widget(), "config": "x"}], ok),
            ([{**self.widget(), "config": {"blob": "x" * 9000}}], ok),
            ([self.widget(wid=f"w{i}") for i in range(41)], {f"w{i}": ok["a"] for i in range(41)}),
            ("nope", ok),
        ]
        for widgets, positions in cases:
            with self.subTest(widgets=str(widgets)[:60], positions=positions), self.assertRaises(services.LayoutError):
                services.clean_layout(widgets, positions)

    def test_stale_saves_are_refused(self):
        user = Dojo_User.objects.create(username="dash-carol")
        layout = services.create_layout(user, "Mine")
        with self.assertRaises(services.LayoutError):
            services.save_layout(layout, [], {}, expected_updated="2000-01-01T00:00:00+00:00")
        services.save_layout(layout, [self.widget()], {"a": {"x": 0, "y": 0, "w": 3, "h": 2}},
                             expected_updated=layout.updated.isoformat())
        layout.refresh_from_db()
        self.assertEqual(["a"], [w["id"] for w in layout.widgets])

    def test_save_rejects_invalid_widget_config(self):
        user = Dojo_User.objects.create(username="dash-dave")
        layout = services.create_layout(user, "Dave")
        bad_widgets = [{"id": "w1", "type": "count", "title": "Bad", "config": {"measure": "unsupported"}}]
        pos = {"w1": {"x": 0, "y": 0, "w": 3, "h": 2}}
        with self.assertRaises(services.LayoutError) as ctx:
            services.save_layout(layout, bad_widgets, pos)
        self.assertIn("Unsupported measure", str(ctx.exception))
