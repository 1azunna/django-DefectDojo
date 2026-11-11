"""
The Pro select (DDPro.select) keeps every native <select> as the form's source of truth, so the pages whose
select2 / chosen calls it replaced must still render their native selects and accept the values those selects
submit. These tests cover the server side of that contract; the widget itself is checked in a browser.
"""
from django.urls import reverse

from dojo.benchmark.models import Benchmark_Product_Summary, Benchmark_Type
from dojo.models import Dojo_User, Finding, Product, Test
from dojo.product.ui.forms import ProductForm
from unittests.dojo_test_case import DojoTestCase, versioned_fixtures


@versioned_fixtures
class SelectFormsTests(DojoTestCase):
    fixtures = ["dojo_testdata.json"]

    def setUp(self):
        self.admin = Dojo_User.objects.get(username="admin")
        self.client.force_login(self.admin)

    def test_findings_filter_applies_repeated_values_of_a_multi_select(self):
        # filter_js_snippet.html no longer turns the multi-selects into select2; the native select
        # submits one severity=<value> pair per chosen option.
        response = self.client.get(reverse("open_findings"), {"severity": ["High", "Low"]})
        self.assertEqual(200, response.status_code)
        form = response.context["filtered"].form
        self.assertEqual(["High", "Low"], sorted(form["severity"].value()))
        shown = {f.severity for f in response.context["findings"]}
        self.assertTrue(shown)
        self.assertLessEqual(shown, {"High", "Low"})
        expected = Finding.objects.filter(active=True, severity__in=["High", "Low"]).count()
        self.assertEqual(expected, response.context["findings"].paginator.count)

    def test_benchmark_target_level_update_saves_the_value_the_select_sends(self):
        # onChangeDesiredLevel posts the chosen option's text; the Pro select fires the change event it runs on.
        product = Product.objects.first()
        benchmark_type = Benchmark_Type.objects.create(name="OWASP ASVS", version="5.0.0", enabled=True)
        summary = Benchmark_Product_Summary.objects.create(product=product, benchmark_type=benchmark_type)
        page = self.client.get(reverse("view_product_benchmark", args=[product.id, benchmark_type.id]))
        self.assertEqual(200, page.status_code)
        self.assertEqual("Level 1", page.context["benchmark_summary_form"]["desired_level"].value())
        url = reverse("update_product_benchmark_summary", args=[product.id, benchmark_type.id, summary.id])
        response = self.client.post(url, {"field": "desired_level", "value": "Level 2"})
        self.assertEqual(200, response.status_code)
        self.assertEqual("Level 2", response.json()["desired_level"])
        summary.refresh_from_db()
        self.assertEqual("Level 2", summary.desired_level)

    def test_required_select_is_still_required(self):
        # The browser's required check runs on the hidden native select; the server enforces it too.
        product = Product.objects.first()
        bound = ProductForm(instance=product)
        data = {name: bound[name].value() for name in bound.fields}
        data = {k: v for k, v in data.items() if v is not None}
        self.assertTrue(ProductForm(data=data, instance=product).is_valid())
        self.assertTrue(bound.fields["prod_type"].required)
        self.assertTrue(bound["prod_type"].field.widget.use_required_attribute(bound["prod_type"].initial))
        data.pop("prod_type")
        invalid = ProductForm(data=data, instance=product)
        self.assertFalse(invalid.is_valid())
        self.assertIn("prod_type", invalid.errors)

    def test_pages_whose_chosen_calls_were_replaced_render(self):
        test = Test.objects.first()
        for url in (reverse("view_test", args=[test.id]), reverse("report_builder")):
            with self.subTest(url=url):
                self.assertEqual(200, self.client.get(url).status_code)
