"""Governance: Login Settings (effective settings + password policy) and the Authorization Providers gallery."""
import json
import os
from unittest import TestCase
from unittest.mock import patch

from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User
from dojo.pro.governance import services
from dojo.system_settings.models import System_Settings
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied

PRO_PROVIDER_KEYS = {"saml", "oidc", "google", "azuread", "okta", "keycloak", "auth0", "gitlab", "github_enterprise",
                     "ldap", "scim"}
MODEL_BACKEND = "django.contrib.auth.backends.ModelBackend"


def configure_google(*, secret, enabled=True):
    """An enabled Google provider, saved as its settings page saves it."""
    from dojo.caching import reset_l1_cache  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity import providers  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity.sso.services import save_provider  # noqa: PLC0415 -- lazy import

    row = save_provider(providers.spec_for("google"), {"key": "client-id-123", "whitelisted_domains": "example.com"},
                        secret=secret, enabled=enabled)
    reset_l1_cache()
    return row


class LoginSettingsServiceTest(TestCase):
    def test_humanize_seconds(self):
        self.assertEqual(["12 hours", "14 days", "2 minutes", "7 seconds", "5 hours"],
                         [services.humanize_seconds(s) for s in (43200, 1209600, 120, 7, 18000)])

    @override_settings(SESSION_COOKIE_AGE=3600, FORGOT_PASSWORD=False)
    def test_effective_values_and_their_source(self):
        with patch.dict(os.environ, {"DD_FORGOT_PASSWORD": "False"}):
            settings_by_key = {s.key: s for s in services.login_settings()}
        self.assertEqual((3600, "1 hour", "DD_SESSION_COOKIE_AGE"),
                         (settings_by_key["session_age"].value, settings_by_key["session_age"].display,
                          settings_by_key["session_age"].env))
        forgot = settings_by_key["forgot_password"]
        self.assertEqual((False, "environment"), (forgot.value, forgot.source))
        self.assertEqual("default", settings_by_key["show_login_fields"].source)  # editable now; no row saved

    def test_sso_only_settings_are_unavailable_without_a_provider(self):
        settings_by_key = {s.key: s for s in services.login_settings()}
        for key in ("create_user", "sso_login_auto_redirect"):
            self.assertFalse(settings_by_key[key].available)
            self.assertTrue(settings_by_key[key].reason)

    def test_other_sections_name_their_variables(self):
        for group in (services.session_settings(), services.protection_settings()):
            for setting in group:
                self.assertTrue(setting.env.startswith("DD_"), setting.key)
        # Kept in System Settings since upstream 3.6.0: the variable only seeded the stored value
        for setting in services.api_token_settings():
            self.assertEqual(("", "system_settings"), (setting.env, setting.source), setting.key)
            self.assertIn("DD_API_TOKEN", setting.reason, setting.key)


class ProviderCatalogTest(DojoTestCase):
    def test_catalog_has_pro_providers_and_none_configured_here(self):
        catalog = services.provider_catalog()
        self.assertEqual(PRO_PROVIDER_KEYS, {p.key for p in catalog})
        self.assertEqual([p.name.lower() for p in catalog], sorted(p.name.lower() for p in catalog))
        self.assertFalse(any(p.configured for p in catalog))
        self.assertEqual([MODEL_BACKEND], services.other_backends())

    def test_payload_contract(self):
        payload = services.providers_payload()
        self.assertEqual({"providers", "configured_count", "enabled_count"}, set(payload))
        self.assertEqual({"key", "name", "protocol", "kind", "beta", "enabled", "configured", "settings_route",
                          "installed", "docs_url"}, set(payload["providers"][0]))
        scim = next(p for p in payload["providers"] if p["key"] == "scim")
        self.assertEqual(("SCIM 2.0", "provisioning", True), (scim["protocol"], scim["kind"], scim["beta"]))

    def test_configured_detection_never_exposes_values(self):
        # Google is configured on its settings page now (an IdentityProviderConfig row), not by Django settings
        configure_google(secret="very-secret-value")  # noqa: S106
        google = services.get_provider("google")
        self.assertTrue(google.configured)
        self.assertEqual(google.installed, google.enabled)
        self.assertEqual([], services.provider_settings_presence(google))
        payload = services.providers_payload()
        self.assertEqual(1, payload["configured_count"])
        self.assertNotIn("very-secret-value", json.dumps(payload))
        sso = {s.key: s for s in services.login_settings()}
        self.assertTrue(sso["create_user"].available)


class SettingsViewTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = Dojo_User.objects.create(username="gov-set-admin", is_superuser=True, is_staff=True)
        cls.staff = Dojo_User.objects.create(username="gov-set-staff", is_staff=True)
        cls.reader = Dojo_User.objects.create(username="gov-set-reader")

    def policy(self, **overrides):
        values = {"policy-minimum_password_length": 12, "policy-maximum_password_length": 40,
                  "policy-number_character_required": "on", "policy-uppercase_character_required": "on"}
        values.update(overrides)
        return values

    def test_login_settings_page_renders(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_login_settings"))
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        for text in ("Session Age", "DD_SESSION_COOKIE_AGE", "Allow Password Reset", "DD_FORGOT_PASSWORD",
                     "Create User on Successful Login", "Password Policy", "DD_API_TOKENS_ENABLED", "csrfmiddlewaretoken"):
            self.assertIn(text, content)

    def test_only_superusers_may_open_or_change_login_settings(self):
        before = System_Settings.objects.get(no_cache=True).minimum_password_length
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.get(reverse("pro_login_settings")))
            assert_denied(self, self.client.post(reverse("pro_login_settings"), self.policy(**{"policy-minimum_password_length": 30})))
        self.assertEqual(before, System_Settings.objects.get(no_cache=True).minimum_password_length)

    def test_superuser_saves_the_password_policy(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_login_settings"), self.policy())
        self.assertRedirects(response, reverse("pro_login_settings"), fetch_redirect_response=False)
        saved = System_Settings.objects.get(no_cache=True)
        self.assertEqual((12, 40, True, True, False, False, False),
                         (saved.minimum_password_length, saved.maximum_password_length, saved.number_character_required,
                          saved.uppercase_character_required, saved.special_character_required,
                          saved.lowercase_character_required, saved.non_common_password_required))

    def test_invalid_policy_is_not_saved(self):
        self.client.force_login(self.admin)
        before = System_Settings.objects.get(no_cache=True).maximum_password_length
        response = self.client.post(reverse("pro_login_settings"), self.policy(**{"policy-minimum_password_length": 40,
                                                                                  "policy-maximum_password_length": 20}))
        self.assertEqual(200, response.status_code)
        self.assertIn("The maximum length must be at least the minimum length.", response.content.decode())
        self.assertEqual(before, System_Settings.objects.get(no_cache=True).maximum_password_length)
        response = self.client.post(reverse("pro_login_settings"), self.policy(**{"policy-minimum_password_length": 3}))
        self.assertEqual(200, response.status_code)

    def test_get_writes_nothing_but_the_session(self):
        self.client.force_login(self.admin)
        for name in ("pro_login_settings", "pro_authorization_providers"):
            with CaptureQueriesContext(connection) as ctx:
                self.client.get(reverse(name))
            writes = [q["sql"] for q in ctx.captured_queries
                      if q["sql"].lstrip().upper().startswith(("INSERT", "UPDATE", "DELETE")) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, name)

    def test_providers_page_and_drawer(self):
        self.client.force_login(self.admin)
        response = self.client.get(reverse("pro_authorization_providers"))
        self.assertEqual(200, response.status_code)
        content = response.content.decode()
        for text in ("Authorization Connectors", "Configured Providers", "No identity providers are configured yet.",
                     "Available Providers", "Microsoft Entra ID", "SCIM Provisioning", MODEL_BACKEND):
            self.assertIn(text, content)
        drawer = self.client.get(reverse("pro_authorization_provider", args=["oidc"]))
        self.assertEqual(200, drawer.status_code)
        self.assertIn("/complete/oidc/", drawer.content.decode())
        self.assertEqual(404, self.client.get(reverse("pro_authorization_provider", args=["nope"])).status_code)
        self.assertEqual(11, len(self.client.get(reverse("pro_authorization_providers_data")).json()["providers"]))

    def test_providers_are_superuser_only(self):
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            for name, args in (("pro_authorization_providers", []), ("pro_authorization_providers_data", []),
                               ("pro_authorization_provider", ["google"])):
                assert_denied(self, self.client.get(reverse(name, args=args)))

    def test_configured_provider_drawer_shows_presence_not_secrets(self):
        # Every provider has a settings page (SCIM since P4 4.6 part 3): the tiles link those pages, and the drawer,
        # still served by URL, never shows a secret either
        self.client.force_login(self.admin, backend=MODEL_BACKEND)
        page = self.client.get(reverse("pro_authorization_providers")).content.decode()
        self.assertIn(f'href="{reverse("pro_sso_scim_settings")}"', page)
        self.assertNotIn(reverse("pro_authorization_provider", args=["scim"]), page)
        configure_google(secret="very-secret-value")  # noqa: S106
        page = self.client.get(reverse("pro_authorization_providers")).content.decode()
        drawer = self.client.get(reverse("pro_authorization_provider", args=["google"])).content.decode()
        for body in (page, drawer):
            self.assertNotIn("very-secret-value", body)
        self.assertIn("Manage Configuration", page)
        self.assertIn(f'href="{reverse("pro_sso_oauth_settings")}?provider=google"', page)
