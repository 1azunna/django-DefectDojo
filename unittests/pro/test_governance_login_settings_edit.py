"""Editable Login Settings (#33): the saved row, the login page it drives, superuser-only break-glass."""
import re
from contextlib import contextmanager, nullcontext

from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import connection
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.caching import reset_l1_cache
from dojo.models import Dojo_User, UserContactInfo
from dojo.pro.governance import audit, services
from dojo.pro.governance.models import LoginSettings
from dojo.pro.governance.ui.forms import LoginSettingsForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.test_governance_audit import assert_denied

PASSWORD = "correct-horse-battery-staple"
MODEL_BACKEND = "django.contrib.auth.backends.ModelBackend"
REFUSAL = "Username and password sign-in is turned off on this instance."
NO_PROVIDER = "Enable a sign-in provider before turning off password login, or no one can sign in."
LOGIN_BUTTON = 'class="btn btn-primary login-btn"'
TABLE = "pro_governance_loginsettings"
WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
# Per-render values: the CSRF mask (form field, meta tag, htmx header) and, for a signed-in session, the session
# expiry warning time (base.html), which is computed from the clock
CSRF_TOKEN = re.compile(r'(name="csrfmiddlewaretoken" value=|name="csrf-token" content=|"X-CSRFToken": |'
                        r'var warningTime = )"[^"]*"')


@contextmanager
def providers_enabled(*keys):
    """These SSO providers configured and enabled on their settings pages (IdentityProviderConfig rows)."""
    from dojo.pro.identity import providers  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity.models import IdentityProviderConfig  # noqa: PLC0415 -- lazy import
    from dojo.pro.identity.sso.services import save_provider  # noqa: PLC0415 -- lazy import

    values = {"google": {"key": "g", "whitelisted_domains": "example.com"},
              "okta": {"key": "o", "api_url": "https://example.okta.com/oauth2"}}
    for key in keys:
        save_provider(providers.spec_for(key), values[key], secret="a-secret", enabled=True)  # noqa: S106
    reset_l1_cache()
    try:
        yield
    finally:
        IdentityProviderConfig.objects.filter(key__in=keys).delete()
        reset_l1_cache()


def one_provider_enabled():
    """Google configured and enabled (the second context manager is kept for the callers' two-item with)."""
    return providers_enabled("google"), nullcontext()


class LoginSettingsWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.admin = cls.make_user("ls-admin", is_superuser=True, is_staff=True)
        cls.staff = cls.make_user("ls-staff", is_staff=True)
        cls.reader = cls.make_user("ls-reader")
        cls.inactive_admin = cls.make_user("ls-inactive-admin", is_superuser=True, is_active=False)

    @staticmethod
    def make_user(username, **fields):
        user = Dojo_User.objects.create(username=username, **fields)
        user.set_password(PASSWORD)
        user.save()
        UserContactInfo.objects.get_or_create(user=user)
        return user

    def setUp(self):
        super().setUp()
        cache.clear()
        reset_l1_cache()

    def tearDown(self):
        cache.clear()
        reset_l1_cache()
        super().tearDown()

    @staticmethod
    def save_row(**values):
        """Store a row as the database would hold it (the guards are tested through the form and service)."""
        values.setdefault("session_age", 1209600)
        row = LoginSettings.objects.create(pk=1, **values)
        reset_l1_cache()
        return row

    def post_login(self, username, password, *, force=True):
        url = reverse("login") + ("?force_login_form" if force else "")
        return self.client.post(url, {"username": username, "password": password})

    def signed_in_as(self):
        return self.client.session.get("_auth_user_id")

    def login_form(self, **overrides):
        values = {"login-session_age": 43200, "login-show_login_fields": "on", "login-classic_auth_enabled": "on",
                  "login-forgot_password": "on"}
        values.update(overrides)
        return {k: v for k, v in values.items() if v is not None}


class LoginSettingsEditTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, LoginSettingsWorld):
    def test_initial_contract(self):
        self.client.force_login(self.admin)
        data = self.client.get(reverse("pro_login_settings_data")).json()
        self.assertEqual({"defaults", "initial"}, set(data))
        choices = data["defaults"]["session_age_choices"]
        self.assertEqual(13, len(choices))
        self.assertEqual({"value": 1800, "label": "30 Minutes"}, choices[0])
        self.assertEqual({"value": 2592000, "label": "30 days"}, choices[-1])
        self.assertEqual({"session_age", "show_login_fields", "classic_auth_enabled", "forgot_password", "create_user",
                          "sso_login_auto_redirect"}, set(data["initial"]))
        with override_settings(SESSION_COOKIE_AGE=1209600, FORGOT_PASSWORD=True):
            self.assertEqual({"session_age": 1209600, "show_login_fields": True, "classic_auth_enabled": True,
                              "forgot_password": True, "create_user": False, "sso_login_auto_redirect": False},
                             self.client.get(reverse("pro_login_settings_data")).json()["initial"])
        self.save_row(session_age=3600, forgot_password=False)
        initial = self.client.get(reverse("pro_login_settings_data")).json()["initial"]
        self.assertEqual((3600, False), (initial["session_age"], initial["forgot_password"]))
        for name in ("pro_login_settings", "pro_login_settings_data"):
            self.assertEqual(200, self.client.get(reverse(name)).status_code, name)
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            for name in ("pro_login_settings", "pro_login_settings_data"):
                assert_denied(self, self.client.get(reverse(name)), name)

    def test_superuser_saves_settings_and_cache_invalidates(self):
        self.assertIsNone(services.saved_login_settings())  # warms the cache with "no row"
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_login_settings"), self.login_form(**{
            "login-session_age": 3600, "login-forgot_password": None}))
        self.assertRedirects(response, reverse("pro_login_settings"), fetch_redirect_response=False)
        row = LoginSettings.objects.get()
        self.assertEqual((1, 3600, True, True, False, self.admin.id),
                         (row.pk, row.session_age, row.show_login_fields, row.classic_auth_enabled,
                          row.forgot_password, row.updated_by_id))
        page = self.client.get(reverse("pro_login_settings"))
        self.assertContains(page, "Saved")
        # Invalidation: the same thread, no request boundary in between, sees each save at once
        self.assertFalse(services.effective_login_settings().forgot_password)
        services.update_login_settings({"session_age": 3600, "show_login_fields": True, "classic_auth_enabled": True,
                                        "forgot_password": True, "create_user": False,
                                        "sso_login_auto_redirect": False}, self.admin)
        self.assertTrue(services.effective_login_settings().forgot_password)
        LoginSettings.objects.all().delete()
        self.assertIsNone(services.saved_login_settings())

    def test_settings_changes_are_audited(self):
        self.assertIn("loginsettings", audit.audit_models())
        event_model = audit.audit_models()["loginsettings"].event_model
        self.client.force_login(self.admin)
        self.client.post(reverse("pro_login_settings"), self.login_form())
        self.client.post(reverse("pro_login_settings"), self.login_form(**{"login-forgot_password": None}))
        events = list(event_model.objects.order_by("pgh_id").values_list("pgh_label", "forgot_password"))
        self.assertEqual([("insert", True), ("update", False)], events)

    def test_non_superuser_cannot_change_login_settings(self):
        for user in (self.staff, self.reader):
            self.client.force_login(user)
            assert_denied(self, self.client.post(reverse("pro_login_settings"), self.login_form(
                **{"login-classic_auth_enabled": None, "login-show_login_fields": None})))
        self.assertFalse(LoginSettings.objects.exists())

    def test_cannot_turn_off_password_login_without_provider(self):
        self.client.force_login(self.admin)
        response = self.client.post(reverse("pro_login_settings"), self.login_form(**{"login-classic_auth_enabled": None}))
        self.assertEqual(200, response.status_code)
        self.assertContains(response, NO_PROVIDER)
        response = self.client.post(reverse("pro_login_settings"), self.login_form(**{"login-show_login_fields": None}))
        self.assertContains(response, "Enable a sign-in provider before hiding the username and password fields")
        self.assertFalse(LoginSettings.objects.exists())
        values = {"session_age": 3600, "show_login_fields": True, "classic_auth_enabled": False,
                  "forgot_password": True, "create_user": False, "sso_login_auto_redirect": False}
        with self.assertRaisesMessage(ValidationError, NO_PROVIDER):
            services.update_login_settings(values, self.admin)  # the service refuses it too, whoever calls it
        self.assertFalse(LoginSettings.objects.exists())
        backends, installed = one_provider_enabled()
        with backends, installed:
            services.update_login_settings(values, self.admin)
        self.assertFalse(LoginSettings.objects.get().classic_auth_enabled)

    def test_auto_redirect_requires_exactly_one_provider(self):
        data = {"login-session_age": 43200, "login-show_login_fields": "on", "login-classic_auth_enabled": "on",
                "login-sso_login_auto_redirect": "on"}
        form = LoginSettingsForm(data, prefix="login")
        self.assertTrue(form.fields["sso_login_auto_redirect"].disabled)  # no provider: the box cannot be ticked
        self.assertTrue(form.is_valid(), form.errors)
        self.assertFalse(form.cleaned_data["sso_login_auto_redirect"])
        with providers_enabled("google", "okta"):
            form = LoginSettingsForm(data, prefix="login")
            self.assertFalse(form.is_valid())
            self.assertIn("exactly one", str(form.errors["sso_login_auto_redirect"]))
        backends, installed = one_provider_enabled()
        with backends, installed:
            form = LoginSettingsForm(data, prefix="login")
            self.assertTrue(form.is_valid(), form.errors)
            self.assertTrue(form.cleaned_data["sso_login_auto_redirect"])

    def test_get_writes_nothing_but_the_session(self):
        self.client.force_login(self.admin)
        for url in (reverse("pro_login_settings"), reverse("pro_login_settings_data"), reverse("login")):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            # Anywhere in the statement: pghistory prefixes writes to tracked tables with its own SELECT set_config
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)
        self.assertFalse(LoginSettings.objects.exists())

    def test_login_settings_read_at_most_once_per_request(self):
        self.save_row(classic_auth_enabled=False)
        self.client.force_login(self.admin)
        for method, url, data in (("post", reverse("login"), {"username": "ls-admin", "password": "x"}),
                                  ("get", reverse("login"), None),
                                  ("get", reverse("pro_login_settings"), None)):
            with CaptureQueriesContext(connection) as ctx:
                getattr(self.client, method)(url, data)
            reads = [q["sql"] for q in ctx.captured_queries if TABLE in q["sql"]]
            self.assertEqual(1, len(reads), (method, url, reads))


@override_settings(RATE_LIMITER_BLOCK=True, RATE_LIMITER_RATE="2/m")
class LoginPageTest(LoginSettingsWorld):
    def test_login_unchanged_without_a_row(self):
        with override_settings(FORGOT_PASSWORD=True):
            page = self.client.get(reverse("login"))
        self.assertContains(page, 'name="username"')
        self.assertContains(page, LOGIN_BUTTON)
        self.assertContains(page, 'id="reset-password"')
        response = self.post_login("ls-reader", PASSWORD, force=False)
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        from django.conf import settings  # noqa: PLC0415 -- read after override_settings
        self.assertEqual(settings.SESSION_COOKIE_AGE, self.client.session.get_expiry_age())
        self.assertFalse(LoginSettings.objects.exists())

    def test_password_login_off_refuses_password_post(self):
        self.save_row(classic_auth_enabled=False)
        page = self.client.get(reverse("login"))
        self.assertNotContains(page, LOGIN_BUTTON)
        response = self.post_login("ls-admin", PASSWORD, force=False)
        self.assertEqual(403, response.status_code)
        self.assertContains(response, REFUSAL, status_code=403)
        self.assertIsNone(self.signed_in_as())

    def test_break_glass_rule(self):
        self.save_row(classic_auth_enabled=False)
        self.assertContains(self.client.get(reverse("login") + "?force_login_form"), LOGIN_BUTTON)
        cache.clear()
        response = self.post_login("ls-admin", PASSWORD)
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())

    def test_break_glass_refusal_is_identical(self):
        self.save_row(classic_auth_enabled=False)
        bodies = {}
        for case, (username, password) in {
            "unknown user": ("ls-nobody", "wrong-password-1"),
            "non-superuser, right password": ("ls-staff", PASSWORD),
            "non-superuser, wrong password": ("ls-staff", "wrong-password-2"),
            "superuser, wrong password": ("ls-admin", "wrong-password-3"),
            "inactive superuser, right password": ("ls-inactive-admin", PASSWORD),
        }.items():
            response = self.post_login(username, password)
            self.assertEqual(403, response.status_code, case)
            self.assertEqual(["dojo/login.html"], [t.name for t in response.templates][:1], case)
            self.assertIsNone(self.signed_in_as(), case)
            body = response.content.decode()
            self.assertIn(REFUSAL, body, case)
            # The CSRF token is masked afresh on every render (form field, meta tag, htmx header); nothing else may differ
            bodies[case] = CSRF_TOKEN.sub(r'\1""', body)
        self.assertEqual(1, len(set(bodies.values())), list(bodies))

    def test_break_glass_is_rate_limited(self):
        self.save_row(classic_auth_enabled=False)
        for i in range(3):
            self.post_login("ls-admin", f"wrong-{i}")
        self.post_login("ls-admin", PASSWORD)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_break_glass_attempts_are_logged(self):
        self.save_row(classic_auth_enabled=False)
        with self.assertLogs("dojo.pro.governance.middleware", "INFO") as logs:
            self.post_login("ls-staff", PASSWORD)
            self.post_login("ls-admin", PASSWORD)
        self.assertEqual(2, len(logs.records))
        refused, allowed = logs.records
        self.assertEqual(("WARNING", "INFO"), (refused.levelname, allowed.levelname))
        self.assertIn("refused (not_superuser)", refused.getMessage())
        # The account's id, never the typed username (it may be a password pasted into the wrong field)
        self.assertIn(f"user {self.staff.pk}", refused.getMessage())
        self.assertIn(f"user {self.admin.pk}", allowed.getMessage())
        for value in (PASSWORD, "ls-staff", "ls-admin"):
            self.assertNotIn(value, " ".join(r.getMessage() for r in logs.records))

    def test_fields_hidden_but_force_login_form_shows_them(self):
        self.save_row(show_login_fields=False)
        page = self.client.get(reverse("login"))
        self.assertNotContains(page, 'name="username"')
        self.assertNotContains(page, LOGIN_BUTTON)
        page = self.client.get(reverse("login") + "?force_login_form")
        self.assertContains(page, 'name="username"')
        self.assertContains(page, LOGIN_BUTTON)
        # Hiding the fields is not a refusal: password login is still on
        self.assertEqual(302, self.post_login("ls-reader", PASSWORD, force=False).status_code)

    @override_settings(FORGOT_PASSWORD=True)
    def test_password_reset_off_returns_404(self):
        self.assertEqual(200, self.client.get(reverse("password_reset")).status_code)
        self.save_row(forgot_password=False)
        self.assertEqual(404, self.client.get(reverse("password_reset")).status_code)
        self.assertEqual(404, self.client.get(reverse("password_reset_done")).status_code)
        self.assertEqual(404, self.client.post(reverse("password_reset"), {"email": "x@example.com"}).status_code)
        self.assertNotContains(self.client.get(reverse("login")), 'id="reset-password"')

    @override_settings(FORGOT_PASSWORD=False)
    def test_saved_password_reset_cannot_exceed_startup_setting(self):
        self.save_row(forgot_password=True)
        response = self.client.get(reverse("login"))
        self.assertEqual(200, response.status_code)
        self.assertNotContains(response, 'id="reset-password"')

    def test_session_age_applied_at_login(self):
        self.save_row(session_age=3600)
        self.post_login("ls-reader", PASSWORD, force=False)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        self.assertEqual(3600, self.client.session.get_expiry_age())
        self.client.logout()
        with override_settings(SESSION_EXPIRE_AT_BROWSER_CLOSE=True, SESSION_COOKIE_AGE=1209600):
            self.post_login("ls-reader", PASSWORD, force=False)
            self.assertEqual(1209600, self.client.session.get_expiry_age())  # browser close wins


@override_settings(ROOT_URLCONF="unittests.pro.admin_login_urls", RATE_LIMITER_BLOCK=True, RATE_LIMITER_RATE="2/m")
class OtherPasswordLoginViewsTest(LoginSettingsWorld):

    """
    Django admin's login (/admin/login/, mounted when DD_DJANGO_ADMIN_ENABLED) is the only other password sign-in view
    in this fork. LoginRequiredMiddleware already redirects an anonymous POST there, so the reachable case is a
    signed-in session posting another account's password to switch to it.
    """

    def admin_login(self, username, password, *, force=False):
        url = reverse("admin:login") + ("?force_login_form" if force else "")
        return self.client.post(url, {"username": username, "password": password, "next": "/admin/"})

    def test_admin_login_refused_identically_when_password_login_off(self):
        self.save_row(classic_auth_enabled=False)
        self.client.force_login(self.reader)
        bodies = {}
        for case, username in (("superuser", "ls-admin"), ("staff", "ls-staff")):
            response = self.admin_login(username, PASSWORD)
            self.assertEqual(403, response.status_code, case)
            self.assertContains(response, REFUSAL, status_code=403)
            self.assertEqual(str(self.reader.pk), self.signed_in_as(), case)  # the session did not switch
            bodies[case] = CSRF_TOKEN.sub(r'\1""', response.content.decode())
        self.assertEqual(bodies["superuser"], bodies["staff"])

    def test_admin_login_break_glass_is_superuser_only(self):
        self.save_row(classic_auth_enabled=False)
        self.client.force_login(self.reader)
        self.assertEqual(403, self.admin_login("ls-staff", PASSWORD, force=True).status_code)
        self.assertEqual(str(self.reader.pk), self.signed_in_as())
        response = self.admin_login("ls-admin", PASSWORD, force=True)
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())

    def test_admin_login_unchanged_when_password_login_on(self):
        self.client.force_login(self.reader)
        response = self.admin_login("ls-admin", PASSWORD)
        self.assertEqual(302, response.status_code)
        self.assertEqual(str(self.admin.pk), self.signed_in_as())
        self.assertFalse(LoginSettings.objects.exists())

    def test_anonymous_admin_login_post_is_redirected_to_login(self):
        self.save_row(classic_auth_enabled=False)
        response = self.admin_login("ls-admin", PASSWORD)
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(reverse("login")))
        self.assertIsNone(self.signed_in_as())

    def test_break_glass_refusal_is_identical_on_every_login_view(self):
        """Every failed break-glass case gets the same status and body on each password sign-in view (not timing)."""
        self.save_row(classic_auth_enabled=False)
        cases = {
            "unknown user": ("ls-nobody", "wrong-password-1"),
            "non-superuser, right password": ("ls-staff", PASSWORD),
            "non-superuser, wrong password": ("ls-staff", "wrong-password-2"),
            "superuser, wrong password": ("ls-admin", "wrong-password-3"),
            "inactive superuser, right password": ("ls-inactive-admin", PASSWORD),
        }
        for view, signed_in in (("login", None), ("admin:login", self.reader)):
            cache.clear()  # the break-glass rate-limit counters are shared by both views
            self.client.logout()
            if signed_in:
                self.client.force_login(signed_in)
            responses = {}
            for case, (username, password) in cases.items():
                response = self.client.post(reverse(view) + "?force_login_form",
                                            {"username": username, "password": password})
                self.assertEqual(signed_in and str(signed_in.pk), self.signed_in_as(), (view, case))
                responses[case] = (response.status_code, tuple(t.name for t in response.templates)[:1],
                                   CSRF_TOKEN.sub(r'\1""', response.content.decode()))
            self.assertEqual({(403, ("dojo/login.html",))}, {r[:2] for r in responses.values()}, view)
            self.assertEqual(1, len({r[2] for r in responses.values()}), view)
            self.assertIn(REFUSAL, next(iter(responses.values()))[2])
