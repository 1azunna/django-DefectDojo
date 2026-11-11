"""Read-only mode lets SSO and MFA sign-in through, so a superuser can always sign in and turn it off; nothing else."""
from django.http import HttpResponse
from django.test import Client, RequestFactory, override_settings
from django.urls import reverse
from rest_framework.authtoken.models import Token

from dojo.middleware import ReadOnlyModeMiddleware
from dojo.models import Product_Type, System_Settings
from dojo.pro.identity.constants import CHALLENGE, OK, SESSION_STATE, SETUP
from dojo.pro.identity.models import MFADevice, MFARecoveryCode, MFASettings
from dojo.system_settings.ui.forms import SystemSettingsForm
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_identity_mfa import CODES, KEY, PASSWORD, MFAWorld, totp_code
from unittests.pro.test_identity_sso import AUTHORIZE, SSOWorld
from unittests.pro.test_read_only_mcp import exempt_urls_under, set_read_only_mode


def read_only_mode():
    return System_Settings.objects.get(no_cache=True).read_only_mode


class SSOReadOnlyModeTest(SSOWorld):
    def test_sso_begin_and_form_post_callback_sign_in_while_read_only(self):
        self.configure_oidc()
        set_read_only_mode(enabled=True)
        response = self.begin(next_url="/product")
        self.assertEqual(302, response.status_code)
        self.assertTrue(response["Location"].startswith(AUTHORIZE), response["Location"])
        # response_mode=form_post: the provider posts the code back to complete/<backend>/
        response = self.client.post(reverse("social:complete", args=["oidc"]),
                                    {"code": "the-code", "state": self.last_authorize_params["state"][0]})
        self.assertEqual((302, "/product"), (response.status_code, response["Location"]))
        self.assertEqual(str(self.reader.pk), self.signed_in_as())

    def test_sso_query_callback_signs_in_while_read_only(self):
        self.configure_oidc()
        set_read_only_mode(enabled=True)
        response = self.sign_in(next_url="/product")
        self.assertEqual((302, "/product"), (response.status_code, response["Location"]))
        self.assertEqual(str(self.reader.pk), self.signed_in_as())


class ExemptPathsTest(DojoTestCase):
    def through_middleware(self, path):
        request = RequestFactory().post(path, HTTP_HX_REQUEST="true")  # blocked requests take the JSON branch
        return ReadOnlyModeMiddleware(lambda _request: HttpResponse("OK"))(request).status_code

    def assert_paths(self, exempt_urls, passing, refused):
        set_read_only_mode(enabled=True)
        with override_settings(READ_ONLY_MODE_EXEMPT_URLS=exempt_urls):
            for path in passing:
                with self.subTest(path=path):
                    self.assertEqual(200, self.through_middleware(path))
            for path in refused:
                with self.subTest(path=path):
                    self.assertEqual(423, self.through_middleware(path))

    def test_only_the_sso_routes_are_exempt_under_a_url_prefix(self):
        _prefix, exempt_urls = exempt_urls_under("dd/")
        backends = ("oidc", "google-oauth2", "azuread-tenant-oauth2", "okta-oauth2", "keycloak", "auth0", "gitlab",
                    "github-enterprise")
        self.assert_paths(
            exempt_urls,
            passing=[f"/dd/login/{b}/" for b in backends] + ["/dd/complete/oidc/", "/dd/complete/oidc",
                                                              "/dd/complete/github-enterprise/", "/dd/login"],
            refused=["/dd/complete/x/y", "/dd/complete/foo/extra", "/dd/complete/", "/dd/login/foo/bar",
                     "/dd/login/foo/", "/dd/login/oidc/extra", "/dd/login/oidc", "/dd/login/mfa", "/dd/login/mfa/setup",
                     "/dd/settings/mfa/setup", "/dd/settings/mfa/verify", "/dd/settings/mfa/disable",
                     "/dd/settings/mfa/recovery-codes", "/dd/user/2/reset-mfa", "/dd/api/v2/users/2/reset_mfa/"])

    def test_upstream_unanchored_complete_line_still_exempts_any_complete_path_without_a_prefix(self):
        # Upstream's own r"complete/" and r"oauth2/idpresponse" are matched with re.match (dojo/middleware.py),
        # so with no URL prefix they exempt every path that starts with them; the Pro lines narrow nothing there.
        _prefix, exempt_urls = exempt_urls_under("")
        self.assert_paths(
            exempt_urls,
            passing=["/login/oidc/", "/complete/oidc/", "/complete/x/y", "/complete/foo/extra",
                     "/oauth2/idpresponse/anything"],
            refused=["/login/foo/bar", "/login/foo/", "/login/mfa", "/login/mfa/setup", "/settings/mfa/setup",
                     "/user/2/reset-mfa", "/api/v2/users/2/reset_mfa/", "/xcomplete/oidc/"])


@override_settings(RATE_LIMITER_RATE="100/m", RATE_LIMITER_BLOCK=False)
class MFAReadOnlyModeTest(MFAWorld):

    """MFAMiddleware runs the sign-in steps itself, before ReadOnlyModeMiddleware, so they need no exemption."""

    def sign_in(self, username):
        return self.client.post(reverse("login"), {"username": username, "password": PASSWORD})

    def test_admin_with_mfa_signs_in_and_turns_read_only_mode_off(self):
        secret, _codes = self.enrol(self.admin)
        set_read_only_mode(enabled=True)
        self.assertEqual(302, self.sign_in("mfa-admin").status_code)
        self.assertEqual(CHALLENGE, self.client.session.get(SESSION_STATE))
        response = self.client.post(reverse("pro_mfa_challenge") + "?next=/system_settings", {"code": totp_code(secret)})
        self.assertRedirects(response, "/system_settings", fetch_redirect_response=False)
        self.assertEqual(OK, self.client.session.get(SESSION_STATE))
        form = SystemSettingsForm(instance=System_Settings.objects.get(no_cache=True))
        data = {field.name: field.value() for field in form if field.value() is not None and field.value() is not False}
        data.pop("read_only_mode", None)
        self.assertEqual(200, self.client.post(reverse("system_settings"), data).status_code)
        self.assertFalse(read_only_mode())
        self.client.post(reverse("add_product_type"), {"name": "After unlock"})
        self.assertTrue(Product_Type.objects.filter(name="After unlock").exists())

    def test_wrong_challenge_code_still_counts_while_read_only(self):
        self.enrol(self.admin)
        set_read_only_mode(enabled=True)
        self.sign_in("mfa-admin")
        response = self.client.post(reverse("pro_mfa_challenge"), {"code": "000000"})
        self.assertEqual(400, response.status_code)
        self.assertEqual(CHALLENGE, self.client.session.get(SESSION_STATE))

    def test_forced_setup_enrols_while_read_only(self):
        MFASettings.objects.create(pk=1, global_mfa_required=True)
        set_read_only_mode(enabled=True)
        self.sign_in("mfa-admin")
        self.assertEqual(SETUP, self.client.session.get(SESSION_STATE))
        self.assertEqual(200, self.client.get(reverse("pro_mfa_forced_setup") + "?next=/system_settings").status_code)
        step1 = self.client.post(reverse("pro_mfa_setup"), {"password": PASSWORD, "next": "/system_settings"})
        self.assertEqual(200, step1.status_code)
        secret = KEY.search(step1.content.decode()).group(1)
        step2 = self.client.post(reverse("pro_mfa_verify"), {"code": totp_code(secret), "next": "/system_settings"})
        self.assertEqual(10, len(CODES.findall(step2.content.decode())))
        self.assertTrue(MFADevice.objects.filter(user=self.admin).exists())
        self.assertEqual(OK, self.client.session.get(SESSION_STATE))

    def test_mfa_settings_and_reset_posts_are_refused_while_read_only(self):
        admin_secret, _codes = self.enrol(self.admin)
        self.enrol(self.reader)
        MFASettings.objects.create(pk=1, admin_reset_enabled=True)
        self.sign_in_verified(self.admin)
        set_read_only_mode(enabled=True)
        devices = set(MFADevice.objects.values_list("id", flat=True))
        recovery = set(MFARecoveryCode.objects.values_list("id", "used_at"))
        for url, data in ((reverse("pro_mfa_setup"), {"password": PASSWORD}),
                          (reverse("pro_mfa_verify"), {"code": totp_code(admin_secret)}),
                          (reverse("pro_mfa_regenerate"), {"code": totp_code(admin_secret)}),
                          (reverse("pro_mfa_disable"), {"code": totp_code(admin_secret)}),
                          (reverse("pro_mfa_reset", args=(self.reader.pk,)), {}),
                          (reverse("pro_mfa_reset_api", args=(self.reader.pk,)), {})):
            with self.subTest(url=url):
                self.assertEqual(423, self.client.post(url, data, HTTP_HX_REQUEST="true").status_code)
        token = Token.objects.create(user=self.staff)
        api = Client().post(reverse("pro_mfa_reset_api", args=(self.reader.pk,)),
                                       HTTP_AUTHORIZATION=f"Token {token.key}")
        self.assertEqual(423, api.status_code)
        self.assertEqual(devices, set(MFADevice.objects.values_list("id", flat=True)))
        self.assertEqual(recovery, set(MFARecoveryCode.objects.values_list("id", "used_at")))
        self.assertEqual(OK, self.client.session.get(SESSION_STATE))
        self.assertTrue(read_only_mode())
