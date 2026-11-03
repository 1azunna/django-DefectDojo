"""SonarQube connector tests: location normalisation, Security Issue Types, extras, attributes, and sync."""
from datetime import time
from unittest.mock import MagicMock, patch

from django.core.exceptions import ValidationError
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone

from dojo.models import (
    Product_API_Scan_Configuration,
    Test,
    Test_Import,
    Test_Type,
    Tool_Configuration,
    Tool_Type,
)
from dojo.pro.connectors import services
from dojo.pro.connectors.parsers.sonarqube import SonarQubeConnectorParser
from dojo.pro.connectors.registry import (
    get_spec,
    normalize_sonarqube_location,
    validate_sonarqube_form,
)
from dojo.pro.connectors.ui.forms import UpstreamConnectorForm
from dojo.tools.api_sonarqube.api_client import SonarQubeAPI
from dojo.tools.api_sonarqube.importer import SonarQubeApiImporter
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_partial_failure import PROJECT_DATA, CountTransport
from unittests.pro.test_connectors_upstream import SECRET, ConnectorWorldMixin, connector_data


class SonarQubeConnectorTest(ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    def test_location_without_api_is_normalised(self):
        # Direct helper check
        self.assertEqual("https://sonarcloud.io/api", normalize_sonarqube_location("https://sonarcloud.io"))
        self.assertEqual("https://sonarcloud.io/api", normalize_sonarqube_location("https://sonarcloud.io/"))
        self.assertEqual("https://my.sonarqube.com/api", normalize_sonarqube_location("https://my.sonarqube.com"))
        self.assertEqual("https://my.sonarqube.com/api", normalize_sonarqube_location("  https://my.sonarqube.com/  "))

        # Form cleaning check
        form = UpstreamConnectorForm(
            data=connector_data(
                location="https://my.sonarqube.com/",
                secret=SECRET,
                label="Sonar",
                issue_types=["VULNERABILITY", "HOTSPOT"],
            ),
            spec=get_spec("sonarqube"),
        )
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual("https://my.sonarqube.com/api", form.cleaned_data["location"])

    def test_location_ending_in_api_is_unchanged(self):
        # Direct helper check
        self.assertEqual("https://sonarcloud.io/api", normalize_sonarqube_location("https://sonarcloud.io/api"))
        self.assertEqual("https://sonarcloud.io/api", normalize_sonarqube_location("https://sonarcloud.io/api/"))
        self.assertEqual("https://my.sonarqube.com/api", normalize_sonarqube_location("https://my.sonarqube.com/api"))

        # Form cleaning check
        form = UpstreamConnectorForm(
            data=connector_data(
                location="https://sonar.example.com/api",
                secret=SECRET,
                label="Sonar",
                issue_types=["VULNERABILITY"],
            ),
            spec=get_spec("sonarqube"),
        )
        self.assertTrue(form.is_valid(), form.errors)
        self.assertEqual("https://sonar.example.com/api", form.cleaned_data["location"])

        # Edit form initial check: a stored /api URL is shown unchanged
        connector = self.make_connector(
            "sonarqube",
            label="Sonar",
            location="https://sonar.example.com/api",
            issue_types=["VULNERABILITY"],
        )
        edit_form = UpstreamConnectorForm(spec=get_spec("sonarqube"), connector=connector)
        self.assertEqual("https://sonar.example.com/api", edit_form.initial["location"])

    def test_hotspots_only_skips_the_issue_call(self):
        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration.objects.create(
            name="Sonar Test Hotspots Only",
            tool_type=tool_type,
            url="https://sonar.example.com/api",
            authentication_type="API",
            api_key=SECRET,
            extras=None,  # No OSS issue types (hotspot only)
        )
        scan_config = Product_API_Scan_Configuration.objects.create(
            product=self.asset_a,
            tool_configuration=tool_config,
            service_key_1="test_proj",
        )
        test = Test.objects.create(
            engagement=self.test_a.engagement,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=scan_config,
        )
        parser = SonarQubeConnectorParser(options={"hotspots": True})
        with (
            patch.object(SonarQubeApiImporter, "import_issues") as mock_issues,
            patch.object(SonarQubeApiImporter, "import_hotspots", return_value=[]) as mock_hotspots,
        ):
            findings = parser.get_findings(None, test)
            self.assertEqual([], findings)
            mock_issues.assert_not_called()
            mock_hotspots.assert_called_once_with(test)

    def test_vulnerabilities_only_skips_the_hotspot_call(self):
        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration.objects.create(
            name="Sonar Test Vulns Only",
            tool_type=tool_type,
            url="https://sonar.example.com/api",
            authentication_type="API",
            api_key=SECRET,
            extras="VULNERABILITY",
        )
        scan_config = Product_API_Scan_Configuration.objects.create(
            product=self.asset_a,
            tool_configuration=tool_config,
            service_key_1="test_proj",
        )
        test = Test.objects.create(
            engagement=self.test_a.engagement,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=scan_config,
        )
        parser = SonarQubeConnectorParser(options={"hotspots": False})
        with (
            patch.object(SonarQubeApiImporter, "import_issues", return_value=[]) as mock_issues,
            patch.object(SonarQubeApiImporter, "import_hotspots") as mock_hotspots,
        ):
            findings = parser.get_findings(None, test)
            self.assertEqual([], findings)
            mock_issues.assert_called_once_with(test)
            mock_hotspots.assert_not_called()

    def test_existing_connector_follows_global_hotspot_setting(self):
        spec = get_spec("sonarqube")
        # A legacy connector has options={} (no "hotspots" key)
        self.assertEqual({"hotspots": True}, spec.parse_options({}))
        with override_settings(SONARQUBE_API_PARSER_HOTSPOTS=False):
            self.assertEqual({"hotspots": False}, spec.parse_options({}))

        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration.objects.create(
            name="Sonar Test Legacy",
            tool_type=tool_type,
            url="https://sonar.example.com/api",
            authentication_type="API",
            api_key=SECRET,
            extras="VULNERABILITY",
        )
        scan_config = Product_API_Scan_Configuration.objects.create(
            product=self.asset_a,
            tool_configuration=tool_config,
            service_key_1="test_proj",
        )
        test = Test.objects.create(
            engagement=self.test_a.engagement,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=scan_config,
        )

        parser = SonarQubeConnectorParser(options={})
        # When global setting is True:
        with (
            override_settings(SONARQUBE_API_PARSER_HOTSPOTS=True),
            patch.object(SonarQubeApiImporter, "import_issues", return_value=[]) as mock_issues,
            patch.object(SonarQubeApiImporter, "import_hotspots", return_value=[]) as mock_hotspots,
        ):
            parser.get_findings(None, test)
            mock_issues.assert_called_once_with(test)
            mock_hotspots.assert_called_once_with(test)

        # When global setting is False:
        with (
            override_settings(SONARQUBE_API_PARSER_HOTSPOTS=False),
            patch.object(SonarQubeApiImporter, "import_issues", return_value=[]) as mock_issues,
            patch.object(SonarQubeApiImporter, "import_hotspots") as mock_hotspots,
        ):
            parser.get_findings(None, test)
            mock_issues.assert_called_once_with(test)
            mock_hotspots.assert_not_called()

    def test_extras_never_contain_hotspot(self):
        spec = get_spec("sonarqube")
        # 1. Selection with VULNERABILITY and HOTSPOT
        extras = spec.extras_for({"issue_types": ["VULNERABILITY", "HOTSPOT"]})
        self.assertEqual("VULNERABILITY", extras)
        self.assertNotIn("HOTSPOT", extras)

        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration(
            name="Sonar Test",
            tool_type=tool_type,
            url="https://sonar.example.com/api",
            authentication_type="API",
            api_key=SECRET,
            extras=extras,
        )
        # SonarQubeAPI accepts it without raising
        client = SonarQubeAPI(tool_config)
        self.assertEqual("VULNERABILITY", client.extras)

        # 2. Selection with only HOTSPOT
        extras_hotspot_only = spec.extras_for({"issue_types": ["HOTSPOT"]})
        self.assertIsNone(extras_hotspot_only)
        tool_config.extras = extras_hotspot_only
        client = SonarQubeAPI(tool_config)
        self.assertIsNone(client.extras)

        # 3. Via save_connector
        connector = self.make_connector(
            "sonarqube",
            label="Sonar Prod",
            location="https://sonar.example.com",
            issue_types=["VULNERABILITY", "HOTSPOT"],
        )
        self.assertNotIn("HOTSPOT", connector.tool_configuration.extras or "")
        self.assertEqual({"hotspots": True}, connector.options)
        SonarQubeAPI(connector.tool_configuration)

    def test_upgraded_connector_initial_issue_types_and_save_keeps_vulnerabilities(self):
        spec = get_spec("sonarqube")
        connector = self.make_connector(
            "sonarqube",
            label="Sonar Legacy",
            location="https://sonar.example.com/api",
        )
        connector.tool_configuration.extras = None
        connector.tool_configuration.save()
        connector.options = {}
        connector.save()

        form = UpstreamConnectorForm(spec=spec, connector=connector)
        self.assertIn("VULNERABILITY", form.initial["issue_types"])
        self.assertIn("HOTSPOT", form.initial["issue_types"])

        data = {
            "label": "Sonar Legacy",
            "location": "https://sonar.example.com/api",
            "secret": SECRET,
            "minimum_severity": "Info",
            "enabled": True,
            "sync_interval_hours": 24,
            "sync_time": time(0, 15),
            "discovery_interval_hours": 24,
            "discovery_time": time(0, 0),
            "issue_types": form.initial["issue_types"],
        }
        saved = services.save_connector(spec, data, connector=connector, user=self.admin)
        self.assertIn("VULNERABILITY", saved.tool_configuration.extras or "")

        scan_config = Product_API_Scan_Configuration.objects.create(
            product=self.asset_a,
            tool_configuration=saved.tool_configuration,
            service_key_1="test_proj",
        )
        test = Test.objects.create(
            engagement=self.test_a.engagement,
            test_type=self.test_type,
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=scan_config,
        )
        parser = SonarQubeConnectorParser(options=saved.options)
        self.assertTrue(parser._has_issue_types(test))

    def _make_legacy(self):
        # Saved before issue types were configurable: no OSS types in extras and no "hotspots" option
        connector = self.make_connector("sonarqube", label="Sonar Legacy", location="https://sonar.example.com/api")
        connector.tool_configuration.extras = None
        connector.tool_configuration.save()
        connector.options = {}
        connector.save()
        return connector

    def _initial(self, connector):
        return UpstreamConnectorForm(spec=get_spec("sonarqube"), connector=connector).initial

    def _make_sonarcloud_hotspots_only(self):
        return self.make_connector("sonarqube", label="SonarCloud Hotspots", location="https://sonarcloud.io",
                                   organization="acme", issue_types=["HOTSPOT"])

    def _edit_through_view(self, connector):
        """GET the edit page, POST the rendered form back unchanged, and return the connector as stored."""
        url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        self.client.force_login(self.admin)
        response = self.client.get(url)
        self.assertEqual(200, response.status_code)
        # The rendered values, not connector_data(), whose default issue_types include VULNERABILITY. secret and
        # auto_map_organization render as None: leaving secret out keeps the stored one.
        form = response.context["form"]
        data = {name: value for name in form.fields if (value := form[name].value()) is not None}
        response = self.client.post(url, data)
        # A 200 here means the form did not validate and nothing was saved
        self.assertRedirects(response, reverse("pro_connectors_upstream_records", kwargs={"cid": connector.id}),
                             fetch_redirect_response=False)
        connector.refresh_from_db()
        return connector

    @staticmethod
    def _imports_issues(connector):
        # Built only from the rows reloaded after the POST, never from objects loaded before it
        test = Test(api_scan_configuration=Product_API_Scan_Configuration(
            tool_configuration=connector.tool_configuration))
        return SonarQubeConnectorParser(options=connector.options)._has_issue_types(test)

    def test_edit_form_opens_legacy_connector_with_vulnerabilities_first(self):
        legacy = self._make_legacy()
        with override_settings(SONARQUBE_API_PARSER_HOTSPOTS=True):
            self.assertEqual(["VULNERABILITY", "HOTSPOT"], self._initial(legacy)["issue_types"])
        with override_settings(SONARQUBE_API_PARSER_HOTSPOTS=False):
            self.assertEqual(["VULNERABILITY"], self._initial(legacy)["issue_types"])

        # A legacy SonarCloud connector: its extras hold only the organization, which is not an issue type
        sonarcloud = self._make_sonarcloud_hotspots_only()
        sonarcloud.options = {}
        sonarcloud.save()
        self.assertEqual("OrgID=acme", sonarcloud.tool_configuration.extras)
        with override_settings(SONARQUBE_API_PARSER_HOTSPOTS=True):
            self.assertEqual(["VULNERABILITY", "HOTSPOT"], self._initial(sonarcloud)["issue_types"])
        with override_settings(SONARQUBE_API_PARSER_HOTSPOTS=False):
            self.assertEqual(["VULNERABILITY"], self._initial(sonarcloud)["issue_types"])

    def test_edit_form_opens_configured_connector_with_its_issue_types(self):
        hotspots_only = self.make_connector("sonarqube", label="Sonar Hotspots",
                                            location="https://sonar.example.com/api", issue_types=["HOTSPOT"])
        self.assertEqual(["HOTSPOT"], self._initial(hotspots_only)["issue_types"])

        both = self.make_connector("sonarqube", label="Sonar Both", location="https://sonar.example.com/api",
                                   issue_types=["VULNERABILITY", "HOTSPOT"])
        self.assertEqual(["VULNERABILITY", "HOTSPOT"], self._initial(both)["issue_types"])

        initial = self._initial(self._make_sonarcloud_hotspots_only())
        self.assertEqual(["HOTSPOT"], initial["issue_types"])
        self.assertEqual("acme", initial["organization"])

    def test_edit_view_round_trip_keeps_hotspots_only(self):
        connector = self.make_connector("sonarqube", label="Sonar Hotspots", location="https://sonar.example.com/api",
                                        issue_types=["HOTSPOT"])
        connector = self._edit_through_view(connector)
        self.assertIsNone(connector.tool_configuration.extras)
        self.assertEqual({"hotspots": True}, connector.options)
        self.assertFalse(self._imports_issues(connector))

    def test_edit_view_round_trip_keeps_legacy_vulnerabilities(self):
        connector = self._make_legacy()
        with override_settings(SONARQUBE_API_PARSER_HOTSPOTS=True):
            connector = self._edit_through_view(connector)
        self.assertEqual("VULNERABILITY", connector.tool_configuration.extras)
        self.assertEqual({"hotspots": True}, connector.options)
        self.assertTrue(self._imports_issues(connector))

    def test_discovery_sets_component_attributes(self):
        spec = get_spec("sonarqube")
        tool_type, _ = Tool_Type.objects.get_or_create(name="SonarQube")
        tool_config = Tool_Configuration.objects.create(
            name="Sonar Discovery",
            tool_type=tool_type,
            url="https://sonar.example.com/api",
            authentication_type="API",
            api_key=SECRET,
            extras="VULNERABILITY|OrgID=my-org",
        )
        fake_response = MagicMock(ok=True)
        fake_response.json.return_value = {
            "paging": {"total": 1},
            "components": [{"key": "project-alpha", "name": "Project Alpha"}],
        }

        with patch("requests.Session.get", return_value=fake_response):
            records = spec.discover(tool_config)

        self.assertEqual(1, len(records))
        record = records[0]
        self.assertEqual("project-alpha", record.vendor_id)
        self.assertEqual("Project Alpha", record.vendor_name)
        self.assertEqual("", record.vendor_key_2)
        self.assertEqual(
            {
                "COMPONENT_KEY": "project-alpha",
                "ORGANIZATION_KEY": "my-org",
                "COMPONENT_NAME": "Project Alpha",
            },
            record.attributes,
        )

    def test_sonarcloud_requires_organization(self):
        spec = get_spec("sonarqube")

        # 1. sonarcloud.io without organization fails
        with self.assertRaises(ValidationError) as ctx:
            validate_sonarqube_form({"location": "https://sonarcloud.io/api", "organization": ""})
        self.assertIn("organization", ctx.exception.message_dict)
        self.assertIn("SonarCloud needs the organization key.", ctx.exception.message_dict["organization"])

        # 2. Form submission to sonarcloud.io without organization
        form = UpstreamConnectorForm(
            data=connector_data(
                location="https://sonarcloud.io",
                secret=SECRET,
                label="SonarCloud",
                organization="",
                issue_types=["VULNERABILITY", "HOTSPOT"],
            ),
            spec=spec,
        )
        self.assertFalse(form.is_valid())
        self.assertIn("organization", form.errors)
        self.assertIn("SonarCloud needs the organization key.", form.errors["organization"])

        # 3. Form submission to sonarcloud.io with organization succeeds
        form_valid = UpstreamConnectorForm(
            data=connector_data(
                location="https://sonarcloud.io",
                secret=SECRET,
                label="SonarCloud",
                organization="my-org",
                issue_types=["VULNERABILITY", "HOTSPOT"],
            ),
            spec=spec,
        )
        self.assertTrue(form_valid.is_valid(), form_valid.errors)

        # 4. On-premise SonarQube without organization succeeds
        form_onprem = UpstreamConnectorForm(
            data=connector_data(
                location="https://sonarqube.example.com",
                secret=SECRET,
                label="OnPrem",
                organization="",
                issue_types=["VULNERABILITY", "HOTSPOT"],
            ),
            spec=spec,
        )
        self.assertTrue(form_onprem.is_valid(), form_onprem.errors)

    def test_existing_record_keeps_its_test_after_migration(self):
        connector = self.make_connector(
            "sonarqube",
            label="Sonar Keep Test",
            location="https://sonar.example.com/api",
            issue_types=["VULNERABILITY", "HOTSPOT"],
        )
        record = services.add_record(connector, vendor_id="proj-keep", product=self.asset_a)

        # An existing record from before the migration has a test in its "default" row
        spec = get_spec("sonarqube")
        engagement = services._connector_engagement(connector, spec, record, self.admin)
        existing_test = Test.objects.create(
            engagement=engagement,
            test_type=Test_Type.objects.get_or_create(name="SonarQube API Import")[0],
            target_start=timezone.now(),
            target_end=timezone.now(),
            api_scan_configuration=record.api_scan_configuration,
        )
        default_row, _ = record.tests.get_or_create(subtype="default")
        default_row.test = existing_test
        default_row.save(update_fields=["test"])
        initial_test_id = existing_test.id

        # The real OSS reimporter runs; only SonarQube itself is faked (the client methods, and the transport for
        # VC8's count requests in this strict pull)
        transport = CountTransport(issues=10, hotspots=10)
        with (
            patch("dojo.pro.connectors.services._preflight"),
            patch.object(SonarQubeApiImporter, "import_issues", return_value=[]),
            patch.object(SonarQubeApiImporter, "import_hotspots", return_value=[]),
            patch.object(SonarQubeAPI, "get_project", autospec=True, return_value=PROJECT_DATA),
            patch.object(SonarQubeAPI, "find_project", autospec=True, return_value=PROJECT_DATA),
            transport.patch(),
        ):
            result = services._import_record(
                connector,
                get_spec("sonarqube"),
                record,
                services._runtime_tool_configuration(connector),
                user=self.admin,
            )

        self.assertEqual([], transport.unexpected)
        self.assertEqual(1, Test.objects.filter(engagement=engagement).count())
        self.assertEqual(initial_test_id, result.test.id)
        default_row.refresh_from_db()
        self.assertEqual(initial_test_id, default_row.test_id)
        self.assertTrue(Test_Import.objects.filter(test=existing_test, type=Test_Import.REIMPORT_TYPE).exists())

    def test_views_show_defaults_and_unchanged_location(self):
        self.client.force_login(self.admin)

        # 1. pro_connectors_upstream_new shows Minimum Severity and Security Issue Types with defaults
        new_url = reverse("pro_connectors_upstream_new", kwargs={"key": "sonarqube"})
        response = self.client.get(new_url)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "Minimum Severity")
        self.assertContains(response, "Security Issue Types")
        self.assertContains(response, "Security Vulnerabilities")
        self.assertContains(response, "Security Hotspots")
        self.assertContains(response, 'value="VULNERABILITY"')
        self.assertContains(response, 'value="HOTSPOT"')
        self.assertContains(response, 'id="id_issue_types_0" checked')
        self.assertContains(response, 'id="id_issue_types_1" checked')

        # 2. pro_connectors_upstream_edit shows stored /api location unchanged
        connector = self.make_connector(
            "sonarqube",
            label="Sonar Edit Test",
            location="https://sonar.example.com/api",
            issue_types=["VULNERABILITY", "HOTSPOT"],
        )
        edit_url = reverse("pro_connectors_upstream_edit", kwargs={"cid": connector.id})
        response = self.client.get(edit_url)
        self.assertEqual(200, response.status_code)
        self.assertContains(response, 'value="https://sonar.example.com/api"')
