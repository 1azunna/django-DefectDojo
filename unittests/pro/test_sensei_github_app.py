"""
Sensei GitHub App (#item 2): the manifest flow, installations, onboarding through the App, the fix agent's
repository-scoped installation tokens, disconnect, the PAT path and the read-only guard.

GitHub is faked only at ``requests.Session.request`` (``ScmTransport``) with expected-request tables; every socket is
refused and recorded (``ConnectRecorder``) and DNS answers come from ``fake_dns``, so nothing reaches the network.
The App's RSA key is generated here.
"""
import contextlib
import json
import logging
import re
import time
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import urlsplit

from django.db import connection
from django.test import override_settings
from django.urls import reverse
from django.utils import timezone
from django.utils.html import escape

from dojo.models import System_Settings
from dojo.pro import github_app as app_auth
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.sensei import app_services, github_app, scm, services, tasks
from dojo.pro.sensei.models import (
    FixCandidate,
    GitHubAppInstallation,
    GitHubAppRegistration,
    SenseiRepository,
)
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin
from unittests.pro.sensei_fakes import ConnectRecorder, ScmTransport, fake_dns
from unittests.pro.test_governance_audit import assert_denied
from unittests.pro.test_sensei_agent import (
    EDIT,
    PACKAGE,
    SenseiAgentWorld,
    proposal,
    scm_branch,
    scm_file,
    tool_turn,
)
from unittests.pro.test_sensei_repositories import TOKEN as REPO_TOKEN
from unittests.pro.test_sensei_repositories import SenseiRepositoryWorld

API = "https://api.github.com"
GHES_WEB = "https://ghe.corp.example"
GHES_API = "https://ghe.corp.example/api/v3"
SITE = "https://dojo.example.com"
PUBLIC = "140.82.112.6"
PRIVATE = "10.20.30.40"
DNS = {"api.github.com": PUBLIC, "ghe.corp.example": PRIVATE}
APP_ID = 4242
CLIENT_ID = "Iv23liSENSEI0123"
CLIENT_SECRET = "c0ffee-CLIENT-SECRET-0123456789abcdef"
WEBHOOK_SECRET = "w3bh00k-SECRET-0123456789"
INSTALLATION_ID = 77
INSTALLATION_TOKEN = "ghs_4242_" + "J" * 120  # the stateless format: not 40 characters
SENSEI_PERMISSIONS = {"contents": "write", "metadata": "read", "pull_requests": "write"}
DISPATCH = "dojo.pro.sensei.app_services.dojo_dispatch_task"
REPO_DISPATCH = "dojo.pro.sensei.services.dojo_dispatch_task"


def generate_pem():
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption()).decode()
    return pem, key.public_key()


PEM, PUBLIC_KEY = generate_pem()


def jwt_check(issuer):
    def check(header):
        import jwt  # noqa: PLC0415

        if not (header or "").startswith("Bearer "):
            return f"no Bearer JWT: {header!r}"
        try:
            claims = jwt.decode(header[len("Bearer "):], PUBLIC_KEY, algorithms=["RS256"])
        except jwt.PyJWTError as exc:
            return f"JWT rejected: {exc}"
        now = time.time()
        if claims.get("iss") != issuer or not claims["iat"] <= now - 55 or not 0 < claims["exp"] - now <= 600:
            return f"JWT claims {claims!r}"
        return None
    return check


def no_auth(header):
    return None if header is None else f"unexpected Authorization {header!r}"


def conversion(**overrides):
    body = {"id": APP_ID, "slug": "defectdojo-sensei", "name": "DefectDojo Sensei (dojo.example.com)",
            "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET, "webhook_secret": WEBHOOK_SECRET, "pem": PEM,
            "html_url": "https://github.com/apps/defectdojo-sensei",
            "owner": {"login": "acme", "type": "Organization"}}
    body.update(overrides)
    return body


def installation_body(installation_id=INSTALLATION_ID, login="acme", permissions=None):
    return {"id": installation_id, "account": {"login": login, "type": "Organization"},
            "repository_selection": "selected", "app_slug": "defectdojo-sensei",
            "permissions": SENSEI_PERMISSIONS if permissions is None else permissions}


METADATA = {"metadata": "read"}
NO_ACCESS_422 = {"message": "There is at least one repository that does not exist or is not accessible to the parent "
                            "installation."}


@contextlib.contextmanager
def captured_logs():
    """Every log record, at every level, from every logger, as formatted text."""
    records = []

    class Keep(logging.Handler):
        def emit(self, record):
            records.append(self.format(record) + repr(record.args))

    handler, root = Keep(level=logging.DEBUG), logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield records
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


class SocketGuard:

    """
    Every socket is refused and recorded, and every token request any test sends through the fake transport is
    recorded too: no test may see a token requested without naming its repositories (owner decision 2026-11-15).
    """

    def setUp(self):
        super().setUp()
        self.sockets = ConnectRecorder()
        self.enterContext(self.sockets.installed())
        self.unscoped_mints = []
        handle = ScmTransport.handle

        def recording(transport, session, method, url, *args, **kwargs):
            if urlsplit(url).hostname == "storage.googleapis.com":
                # OSS fetches its open-source message when a page renders (cached after the first page): never GitHub
                return ScmTransport._respond({"status": 404, "body": None}, method, url)
            if url.endswith("/access_tokens") and not (kwargs.get("json") or {}).get("repositories"):
                self.unscoped_mints.append(f"{method} {url} {kwargs.get('json')!r}")
            return handle(transport, session, method, url, *args, **kwargs)

        self.enterContext(patch.object(ScmTransport, "handle", recording))

    def tearDown(self):
        # OSS fetches its open-source message (storage.googleapis.com) when a page renders; the guard refused it
        self.assertEqual([], [a for a in self.sockets.addresses if a != "storage.googleapis.com"], "a socket was opened")
        self.assertEqual([], self.unscoped_mints, "a token was requested without naming its repositories")
        super().tearDown()


@override_settings(SITE_URL=SITE)
class GitHubAppWorld(SocketGuard, PinnedMfaClockMixin, SenseiRepositoryWorld):
    def registration(self, **fields):
        values = {"label": "DefectDojo Sensei", "slug": "defectdojo-sensei", "app_id": APP_ID, "client_id": CLIENT_ID,
                  "html_url": "https://github.com/apps/defectdojo-sensei", "owner_login": "acme",
                  "owner_type": "Organization", "private_key": dojo_crypto_encrypt(PEM),
                  "client_secret": dojo_crypto_encrypt(CLIENT_SECRET), "created_for_origin": SITE,
                  "requested_permissions": SENSEI_PERMISSIONS}
        values.update(fields)
        return GitHubAppRegistration.objects.create(**values)

    def installation(self, registration=None, **fields):
        values = {"installation_id": INSTALLATION_ID, "account_login": "acme", "account_type": "Organization",
                  "granted_permissions": SENSEI_PERMISSIONS}
        values.update(fields)
        return GitHubAppInstallation.objects.create(registration=registration or self.registration(), **values)

    def app_repo(self, installation, full_name="acme/shop", **fields):
        values = {"product": self.asset_a, "provider": "github", "full_name": full_name, "access_token": "",
                  "connection_kind": "github_app", "installation": installation, "status": "active",
                  "default_branch": "main"}
        values.update(fields)
        return SenseiRepository.objects.create(**values)

    def mint(self, repositories=("shop",), permissions=None, issuer=CLIENT_ID, base=API, status=201, body=None,
             installation_id=INSTALLATION_ID):
        expected = {"repositories": list(repositories), "permissions": permissions or SENSEI_PERMISSIONS}
        return {"method": "POST", "url": f"{base}/app/installations/{installation_id}/access_tokens",
                "auth": jwt_check(issuer), "json": expected, "status": status,
                "body": body or {"token": INSTALLATION_TOKEN, "expires_at": "2099-01-01T00:00:00Z"}}

    def verify(self, name="shop", status=201, body=None, installation_id=INSTALLATION_ID):
        """The access check: a token for this one repository that can only read its metadata."""
        return self.mint(repositories=(name,), permissions=METADATA, status=status, body=body,
                         installation_id=installation_id)

    def onboard(self, installation, names, expected=(), product=None):
        transport = ScmTransport(list(expected))
        with transport.installed(), patch(REPO_DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_sensei_github_app_repositories", args=[installation.id]), {
                "installation": installation.id, "product": (product or self.asset_a).id, "repositories": names})
        transport.assert_complete(self)
        return response, transport, dispatch

    def start_manifest(self, org="acme", host=""):
        with fake_dns(DNS):
            page = self.client.post(reverse("pro_sensei_github_app_manifest"), {"org": org, "host": host})
        self.assertEqual(200, page.status_code, page.content[:500])
        return page, self.client.session[app_services.MANIFEST_SESSION_KEY]["state"]

    @staticmethod
    def form_action(page):
        match = re.search(r'<form method="post" action="([^"]+)" data-sensei-manifest-form>', page.content.decode())
        return match.group(1).replace("&amp;", "&")

    @staticmethod
    def manifest_of(page):
        match = re.search(r'name="manifest" value="([^"]+)"', page.content.decode())
        import html  # noqa: PLC0415

        return json.loads(html.unescape(match.group(1)))

    def created(self, state, code="c0de123", expected=()):
        transport = ScmTransport(list(expected))
        with transport.installed():
            response = self.client.get(reverse("pro_sensei_github_app_created"), {"code": code, "state": state})
        transport.assert_complete(self)
        return response, transport


class GitHubAppManifestTest(GitHubAppWorld):
    def test_manifest_view_requires_superuser(self):
        for user in (self.staff, self.writer, self.outsider):
            self.client.force_login(user)
            with fake_dns(DNS):
                assert_denied(self, self.client.post(reverse("pro_sensei_github_app_manifest"), {"org": ""}))
            self.assertNotIn(app_services.MANIFEST_SESSION_KEY, self.client.session)
            transport = ScmTransport([])
            with transport.installed():
                for name in ("pro_sensei_github_app_created", "pro_sensei_github_app_installed"):
                    assert_denied(self, self.client.get(reverse(name), {"code": "x", "state": "y", "installation_id": "77"}))
                for name in ("pro_sensei_github_app_manual",):
                    assert_denied(self, self.client.post(reverse(name), {"app_id": "1", "private_key": PEM}))
            self.assertEqual([], transport.requests)
        self.assertFalse(GitHubAppRegistration.objects.exists())

    def test_manifest_contains_least_privilege_and_site_urls(self):
        self.client.force_login(self.admin)
        page, state = self.start_manifest(org="acme")
        self.assertGreaterEqual(len(state), 40)
        action = self.form_action(page)
        self.assertEqual(f"https://github.com/organizations/acme/settings/apps/new?state={state}", action)
        manifest = self.manifest_of(page)
        self.assertEqual(SENSEI_PERMISSIONS, manifest["default_permissions"])
        self.assertEqual({"url": f"{SITE}/", "active": False}, manifest["hook_attributes"])
        self.assertEqual(f"{SITE}/ai/sensei/github-app/created", manifest["redirect_url"])
        self.assertEqual(f"{SITE}/ai/sensei/github-app/installed", manifest["setup_url"])
        self.assertEqual([manifest["setup_url"]], manifest["callback_urls"])
        self.assertEqual((False, True, []), (manifest["public"], manifest["setup_on_update"], manifest["default_events"]))
        self.assertLessEqual(len(manifest["name"]), 34)
        self.assertNotIn("csrfmiddlewaretoken", page.content.decode().split("data-sensei-manifest-form")[1].split("</form>")[0])
        # A personal account
        page, state = self.start_manifest(org="")
        self.assertEqual(f"https://github.com/settings/apps/new?state={state}", self.form_action(page))

    def test_bad_org_or_host_refused(self):
        self.client.force_login(self.admin)
        for org, host in (("acme/../x", ""), ("", "http://github.example.com"), ("", "https://user:pw@ghe.example"),
                          ("", "https://ghe.example/path"), ("", "https://ghe.example?x=1")):
            with self.subTest(org=org, host=host), fake_dns(DNS):
                response = self.client.post(reverse("pro_sensei_github_app_manifest"), {"org": org, "host": host})
                self.assertEqual(302, response.status_code)
                self.assertNotIn(app_services.MANIFEST_SESSION_KEY, self.client.session)

    def test_ghes_manifest_url_needs_the_egress_allowlist(self):
        self.client.force_login(self.admin)
        with fake_dns(DNS):
            refused = self.client.post(reverse("pro_sensei_github_app_manifest"), {"org": "", "host": GHES_WEB})
        self.assertEqual(302, refused.status_code)
        self.assertNotIn(app_services.MANIFEST_SESSION_KEY, self.client.session)
        with override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS=["ghe.corp.example"]):
            page, state = self.start_manifest(org="platform", host=GHES_WEB)
            self.assertEqual(f"{GHES_WEB}/organizations/platform/settings/apps/new?state={state}", self.form_action(page))
            response, _t = self.created(state, expected=[
                {"method": "POST", "url": f"{GHES_API}/app-manifests/c0de123/conversions", "auth": no_auth,
                 "body": conversion(html_url=f"{GHES_WEB}/github-apps/defectdojo-sensei")}])
        self.assertIn("app=created", response["Location"])
        registration = GitHubAppRegistration.objects.get()
        self.assertEqual((GHES_WEB, GHES_API), (registration.web_base_url, registration.api_base_url))
        self.assertEqual(f"{GHES_WEB}/github-apps/defectdojo-sensei/installations/new", github_app.install_url(registration))

    def test_created_callback_stores_the_conversion_encrypted(self):
        self.client.force_login(self.admin)
        with captured_logs() as logs:
            _page, state = self.start_manifest()
            response, transport = self.created(state, expected=[
                {"method": "POST", "url": f"{API}/app-manifests/c0de123/conversions", "auth": no_auth,
                 "body": conversion()}])
            setup = self.client.get(response["Location"])
        self.assertEqual(f"{reverse('pro_sensei_github_app_setup')}?provider=github&app=created", response["Location"])
        self.assertNotIn("c0de123", response["Location"])
        self.assertNotIn(app_services.MANIFEST_SESSION_KEY, self.client.session)
        registration = GitHubAppRegistration.objects.get()
        self.assertEqual((APP_ID, "defectdojo-sensei", CLIENT_ID, "acme", "Organization", SITE, SENSEI_PERMISSIONS),
                         (registration.app_id, registration.slug, registration.client_id, registration.owner_login,
                          registration.owner_type, registration.created_for_origin, registration.requested_permissions))
        for field, secret in (("private_key", PEM), ("client_secret", CLIENT_SECRET), ("webhook_secret", WEBHOOK_SECRET)):
            stored = getattr(registration, field)
            self.assertNotIn(secret.strip()[:40], stored)
            self.assertEqual(secret, prepare_for_view(stored))
        # Nothing in clear in the database (the audit trail included), the pages or the logs
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM pro_sensei_githubappregistration")
            rows = repr(cursor.fetchall())
            cursor.execute("SELECT * FROM pro_sensei_githubappregistrationevent")
            events = repr(cursor.fetchall())
        self.assertIn("defectdojo-sensei", events)
        for secret in ("PRIVATE KEY", CLIENT_SECRET, WEBHOOK_SECRET):
            self.assertNotIn(secret, rows)
            self.assertNotIn(secret, events)
            self.assertNotIn(secret, setup.content.decode())
            self.assertNotIn(secret, "\n".join(logs))
        self.assertContains(setup, "GitHub App Created")
        self.assertContains(setup, "Next, install the App on the repositories.")
        self.assertContains(setup, 'href="https://github.com/apps/defectdojo-sensei/installations/new"')
        self.assertNotIn("PRIVATE KEY", repr(transport.requests))

    def test_wrong_reused_expired_or_foreign_state_refused(self):
        self.client.force_login(self.admin)
        _page, state = self.start_manifest()
        response, transport = self.created(state + "x")
        self.assertIn("app=error&reason=state_invalid", response["Location"])
        self.assertEqual([], transport.requests)
        # Single use: the right state after a wrong one is refused too
        response, _t = self.created(state)
        self.assertIn("reason=state_invalid", response["Location"])
        # Reused after success
        _page, state = self.start_manifest()
        self.created(state, expected=[{"method": "POST", "url": f"{API}/app-manifests/c0de123/conversions",
                                       "body": conversion()}])
        response, transport = self.created(state, code="c0de456")
        self.assertIn("reason=state_invalid", response["Location"])
        self.assertEqual([], transport.requests)
        # Expired (GitHub's code lasts an hour; so does the state)
        _page, state = self.start_manifest()
        session = self.client.session
        session[app_services.MANIFEST_SESSION_KEY]["at"] = (timezone.now() - timedelta(minutes=61)).isoformat()
        session.save()
        response, transport = self.created(state)
        self.assertIn("reason=state_expired", response["Location"])
        self.assertEqual([], transport.requests)
        # Another user's state in this session (bound to the user who started the flow)
        other = self.make_user("sr-admin-2", is_superuser=True)
        _page, state = self.start_manifest()
        session = self.client.session
        session[app_services.MANIFEST_SESSION_KEY]["user"] = other.id
        session.save()
        response, transport = self.created(state)
        self.assertIn("reason=state_invalid", response["Location"])
        self.assertEqual(1, GitHubAppRegistration.objects.count())

    def test_vendor_errors_become_fixed_reason_codes(self):
        self.client.force_login(self.admin)
        _page, state = self.start_manifest()
        response, _t = self.created(state, expected=[{"method": "POST", "url": f"{API}/app-manifests/c0de123/conversions",
                                                      "status": 422, "body": {"message": "<script>RAW</script>"}}])
        self.assertIn("reason=validation_failed", response["Location"])
        page = self.client.get(response["Location"])
        self.assertContains(page, "Could not complete the flow (validation_failed).")
        self.assertNotContains(page, "RAW")
        self.assertFalse(GitHubAppRegistration.objects.exists())

    def test_app_jwt_claims_and_issuer_fallback(self):
        import jwt  # noqa: PLC0415

        registration = self.registration()
        claims = jwt.decode(github_app.app_bearer(registration), PUBLIC_KEY, algorithms=["RS256"])
        now = time.time()
        self.assertEqual(CLIENT_ID, claims["iss"])
        self.assertLessEqual(claims["iat"], now - 55)
        self.assertLessEqual(claims["exp"] - now, 600)
        registration.client_id = ""
        self.assertEqual(str(APP_ID), jwt.decode(github_app.app_bearer(registration), PUBLIC_KEY,
                                                 algorithms=["RS256"])["iss"])

    def test_private_key_of_4kb_round_trips(self):
        from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
        from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: PLC0415

        big = rsa.generate_private_key(public_exponent=65537, key_size=4096).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
        self.assertGreater(len(big), 3200)
        self.assertEqual(big, prepare_for_view(dojo_crypto_encrypt(big)))
        app_auth.load_private_key(prepare_for_view(dojo_crypto_encrypt(big)))


class GitHubAppManualTest(GitHubAppWorld):
    def test_manual_configure_rejects_bad_pem_and_non_https_host(self):
        self.client.force_login(self.admin)
        url = reverse("pro_sensei_github_app_manual")
        bad = "-----BEGIN RSA PRIVATE KEY-----\nNOTAKEY-SECRET-MATERIAL\n-----END RSA PRIVATE KEY-----"
        for data in ({"app_id": "12", "private_key": bad}, {"app_id": "x12", "private_key": PEM},
                     {"app_id": "12", "private_key": PEM, "host": "http://ghe.corp.example"},
                     {"app_id": "12", "private_key": PEM, "host": "https://a:b@ghe.corp.example"}):
            with self.subTest(data={k: v[:12] for k, v in data.items()}), patch(DISPATCH) as dispatch:
                response = self.client.post(url, data, follow=True)
                self.assertEqual(200, response.status_code)
                self.assertNotContains(response, "NOTAKEY")
                self.assertNotContains(response, "PRIVATE KEY")
                dispatch.assert_not_called()
        self.assertFalse(GitHubAppRegistration.objects.exists())

    def test_manual_configure_saves_encrypted_and_verifies_in_a_task(self):
        self.client.force_login(self.admin)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True), fake_dns(DNS):
            response = self.client.post(reverse("pro_sensei_github_app_manual"), {
                "app_id": str(APP_ID), "private_key": PEM, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
                "webhook_secret": "", "host": ""}, follow=True)
        self.assertContains(response, "GitHub App Configured. Credentials saved.")
        registration = GitHubAppRegistration.objects.get()
        self.assertEqual(PEM.strip(), prepare_for_view(registration.private_key).strip())
        self.assertNotIn("PRIVATE KEY", registration.private_key)
        self.assertEqual([((tasks.verify_github_app, registration.id), {"force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])
        transport = ScmTransport([
            {"method": "GET", "url": f"{API}/app", "auth": jwt_check(CLIENT_ID),
             "body": {"id": APP_ID, "slug": "acme-sensei", "name": "Acme Sensei",
                      "html_url": "https://github.com/apps/acme-sensei", "owner": {"login": "acme", "type": "User"}}},
            {"method": "GET", "url": f"{API}/app/installations", "auth": jwt_check(CLIENT_ID),
             "params": {"per_page": 100, "page": 1}, "body": [installation_body()]}])
        with transport.installed():
            tasks.verify_github_app(registration.id)
        transport.assert_complete(self)
        registration.refresh_from_db()
        self.assertEqual(("acme-sensei", "Acme Sensei", ""), (registration.slug, registration.label, registration.last_error))
        self.assertEqual(["acme"], list(registration.installations.values_list("account_login", flat=True)))


class GitHubAppInstallationTest(GitHubAppWorld):
    def installed(self, installation_id, expected):
        transport = ScmTransport(expected)
        with transport.installed():
            response = self.client.get(reverse("pro_sensei_github_app_installed"),
                                       {"installation_id": installation_id, "setup_action": "install"})
        transport.assert_complete(self)
        return response, transport

    def test_setup_callback_verifies_the_installation_with_the_jwt_and_mints_no_token(self):
        registration = self.registration()
        self.client.force_login(self.admin)
        # The callback asks GitHub one thing, with the App's JWT; onboarded repositories are re-checked in a task
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response, _t = self.installed(str(INSTALLATION_ID), [
                {"method": "GET", "url": f"{API}/app/installations/{INSTALLATION_ID}", "auth": jwt_check(CLIENT_ID),
                 "body": installation_body()}])
        installation = GitHubAppInstallation.objects.get(registration=registration)
        self.assertEqual(f"{reverse('pro_sensei_github_app_repositories', args=[installation.id])}?app=installed",
                         response["Location"])
        self.assertEqual(SENSEI_PERMISSIONS, installation.granted_permissions)
        self.assertEqual([((tasks.refresh_github_app_repositories, installation.id), {"force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])
        page = self.client.get(response["Location"])
        self.assertContains(page, "App Installed")
        self.assertContains(page, "Manage repository access for 77")
        self.assertContains(page, 'href="https://github.com/organizations/acme/settings/installations/77"')
        self.assertContains(page, 'name="repositories"')
        self.assertContains(page, f'<option value="{installation.id}" selected>')

    def test_setup_callback_rejects_a_spoofed_installation_id(self):
        self.registration()
        self.registration(app_id=APP_ID + 1, client_id="Iv23liOTHER")
        self.client.force_login(self.admin)
        response, _t = self.installed("999", [
            {"method": "GET", "url": f"{API}/app/installations/999", "auth": jwt_check(CLIENT_ID), "status": 404,
             "body": {"message": "Not Found"}},
            {"method": "GET", "url": f"{API}/app/installations/999", "auth": jwt_check("Iv23liOTHER"), "status": 404,
             "body": {"message": "Not Found"}}])
        self.assertIn("app=error&reason=unknown_installation", response["Location"])
        self.assertFalse(GitHubAppInstallation.objects.exists())
        for raw in ("abc", "-1", ""):
            response, transport = self.installed(raw, [])
            self.assertIn("reason=unknown_installation", response["Location"])
            self.assertEqual([], transport.requests)

    def test_installations_list_is_synced_and_a_vanished_one_detaches_its_repositories(self):
        registration = self.registration()
        gone = self.installation(registration, installation_id=55, account_login="gone")
        repo = self.app_repo(gone, "gone/repo")
        transport = ScmTransport([{"method": "GET", "url": f"{API}/app/installations", "auth": jwt_check(CLIENT_ID),
                                   "params": {"per_page": 100, "page": 1},
                                   "body": [installation_body(), installation_body(88, "beta", {"metadata": "read"})]}])
        with transport.installed():
            self.assertEqual(2, tasks.sync_github_app_installations(registration.id))
        transport.assert_complete(self)
        self.assertEqual(["acme", "beta"], sorted(registration.installations.values_list("account_login", flat=True)))
        repo.refresh_from_db()
        self.assertEqual((None, "not_configured", app_services.REMOVED), (repo.installation, repo.status, repo.last_error))
        status = app_services.permissions_status(registration)
        self.assertTrue(status["needs_update"])
        beta = next(row for row in status["installations"] if row["installation_id"] == 88)
        self.assertEqual({"contents", "pull_requests"}, {m["permission"] for m in beta["missing"]})
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_sensei_github_app_setup"))
        self.assertContains(page, "Permissions Outdated")
        self.assertContains(page, "Permission update needed.")
        self.assertContains(page, "Review & approve")

    def test_truncated_installation_listing_removes_nothing_and_a_complete_one_still_does(self):
        registration = self.registration()
        unlisted = self.installation(registration, installation_id=55, account_login="later-page")
        repo = self.app_repo(unlisted, "later-page/repo")
        page = {"method": "GET", "url": f"{API}/app/installations", "auth": jwt_check(CLIENT_ID)}
        # Two pages of two, both full: GitHub may hold more installations after the page cap
        transport = ScmTransport([
            {**page, "params": {"per_page": 2, "page": 1}, "body": [installation_body(1, "a"), installation_body(2, "b")]},
            {**page, "params": {"per_page": 2, "page": 2}, "body": [installation_body(3, "c"), installation_body(4, "d")]},
            # Refresh then re-checks the repository onboarded through the installation it kept
            self.verify("repo", installation_id=55)])
        with patch.object(github_app, "PAGE_SIZE", 2), patch.object(github_app, "INSTALLATION_PAGES", 2), \
                transport.installed():
            tasks.sync_github_app_installations(registration.id)
        transport.assert_complete(self)
        self.assertEqual([1, 2, 3, 4, 55], sorted(registration.installations.values_list("installation_id", flat=True)))
        repo.refresh_from_db()
        self.assertEqual((unlisted.id, "active", ""), (repo.installation_id, repo.status, repo.last_error))
        # A complete listing (its last page not full) still forgets a vanished installation
        transport = ScmTransport([
            {**page, "params": {"per_page": 2, "page": 1}, "body": [installation_body(1, "a"), installation_body(2, "b")]},
            {**page, "params": {"per_page": 2, "page": 2}, "body": [installation_body(3, "c")]}])
        with patch.object(github_app, "PAGE_SIZE", 2), patch.object(github_app, "INSTALLATION_PAGES", 2), \
                transport.installed():
            self.assertEqual(3, tasks.sync_github_app_installations(registration.id))
        transport.assert_complete(self)
        self.assertEqual([1, 2, 3], sorted(registration.installations.values_list("installation_id", flat=True)))
        repo.refresh_from_db()
        self.assertEqual((None, "not_configured", app_services.REMOVED), (repo.installation_id, repo.status, repo.last_error))

    def test_remove_installation_runs_in_a_task_and_keeps_repositories(self):
        installation = self.installation()
        repo = self.app_repo(installation)
        self.client.force_login(self.admin)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_sensei_github_app_remove_installation", args=[installation.id]))
        self.assertTrue(GitHubAppInstallation.objects.filter(pk=installation.pk).exists(), "no HTTP in the request")
        transport = ScmTransport([{"method": "DELETE", "url": f"{API}/app/installations/{INSTALLATION_ID}",
                                   "auth": jwt_check(CLIENT_ID), "status": 204, "body": None}])
        with transport.installed():
            for call in dispatch.call_args_list:
                call.args[0](*call.args[1:])
        transport.assert_complete(self)
        self.assertFalse(GitHubAppInstallation.objects.filter(pk=installation.pk).exists())
        repo.refresh_from_db()
        self.assertEqual((None, "not_configured"), (repo.installation, repo.status))


class GitHubAppOnboardingTest(GitHubAppWorld):
    def test_onboarding_by_owner_repo_verifies_each_with_a_single_repository_metadata_token(self):
        installation = self.installation()
        pat = self.repo(self.asset_a, "acme/shop")
        self.client.force_login(self.admin)
        # Trimmed, one per line or comma separated, deduplicated without regard to case
        response, transport, dispatch = self.onboard(installation, "  acme/shop \n\nacme/api, ACME/Shop\n", [
            self.verify("shop"), self.verify("api")])
        self.assertEqual(302, response.status_code, response.content[:400])
        self.assertEqual(f"{reverse('pro_sensei')}?tab=targets", response["Location"])
        self.assertEqual([{"repositories": ["shop"], "permissions": METADATA},
                          {"repositories": ["api"], "permissions": METADATA}], [r["json"] for r in transport.requests])
        pat.refresh_from_db()
        self.assertEqual(("github_app", installation.id, "", "", ""),
                         (pat.connection_kind, pat.installation_id, pat.access_token, pat.token_base_url, pat.token_provider))
        api = SenseiRepository.objects.get(full_name="acme/api")
        self.assertEqual(("github_app", installation.id, "not_configured", self.asset_a.id),
                         (api.connection_kind, api.installation_id, api.status, api.product_id))
        self.assertEqual(2, SenseiRepository.objects.count())
        self.assertEqual({pat.id, api.id}, {c.args[1] for c in dispatch.call_args_list})
        self.assertTrue(DiagnosticEvent.objects.filter(operation="repo.token_replaced_by_app", object_id=pat.id).exists())
        self.assertTrue(DiagnosticEvent.objects.filter(operation="repo.link", object_id=api.id).exists())
        page = self.client.get(reverse("pro_sensei_github_app_repositories", args=[installation.id]))
        self.assertContains(page, "Configured")
        self.assertContains(page, 'class="dd-select')
        self.assertContains(page, 'class="font-mono dd-input w-full"')

    def test_a_repository_of_another_owner_is_refused_before_any_request(self):
        installation = self.installation()
        self.client.force_login(self.admin)
        response, transport, _d = self.onboard(installation, "evil/shop\nAcme-Other/api")
        self.assertEqual(200, response.status_code)
        self.assertEqual([], transport.requests)
        self.assertContains(response, "evil/shop is not a repository of acme, the account this installation is on.")
        self.assertFalse(SenseiRepository.objects.exists())

    def test_github_refusing_a_repository_is_a_row_error_and_saves_nothing_for_it(self):
        installation = self.installation()
        self.client.force_login(self.admin)
        response, _t, dispatch = self.onboard(installation, "acme/gone\nacme/hidden\nacme/api", [
            self.verify("gone", status=404, body={"message": "Not Found"}),
            self.verify("hidden", status=422, body=NO_ACCESS_422), self.verify("api")])
        self.assertEqual(200, response.status_code)
        for name in ("acme/gone", "acme/hidden"):
            self.assertContains(response, f"The GitHub App installation cannot access {name}, or it does not exist.")
        self.assertNotContains(response, "not accessible to the parent installation")
        self.assertEqual(["acme/api"], list(SenseiRepository.objects.values_list("full_name", flat=True)))
        self.assertEqual(1, len(dispatch.call_args_list))
        # The refused rows stay in the box to correct and submit again; the saved one is gone from it
        self.assertContains(response, "acme/gone\nacme/hidden</textarea>")
        self.assertContains(response, "1 repositories onboarded. Sensei is checking access.")

    def test_a_transient_error_saves_nothing_and_checks_no_further_row(self):
        installation = self.installation()
        self.client.force_login(self.admin)
        response, _t, _d = self.onboard(installation, "acme/shop\nacme/api", [
            self.verify("shop", status=502, body={"message": "Bad Gateway"})])
        self.assertEqual(200, response.status_code)
        self.assertContains(response, "GitHub returned an error (HTTP 502).")
        self.assertContains(response, "Not checked. Nothing was saved for it: submit it again.")
        self.assertFalse(SenseiRepository.objects.exists())

    def test_invalid_repository_names_are_refused_without_a_request(self):
        installation = self.installation()
        self.client.force_login(self.admin)
        for text in ("https://github.com/acme/shop", "acme", "acme/shop/tree", "acme/..", "acme/a..b", "../shop",
                     "acme/.", "acme/sh op", "-acme/shop", "acme/shop?x=1", "git@github.com:acme/shop.git",
                     "acme/" + "x" * 101, "a" * 40 + "/shop", "acme/shop%2F", "", "  \n , "):
            with self.subTest(text=text):
                response, transport, _d = self.onboard(installation, text)
                self.assertEqual(200, response.status_code)
                self.assertEqual([], transport.requests)
        self.assertContains(self.onboard(installation, "acme/shop\nacme/../x")[0],
                            "Enter each repository as owner/repo, for example acme/shop: acme/../x")
        too_many = "\n".join(f"acme/r{i}" for i in range(app_services.MAX_ONBOARD + 1))
        self.assertContains(self.onboard(installation, too_many)[0], "Enter at most 10 repositories at a time.")
        self.assertFalse(SenseiRepository.objects.exists())

    def test_onboarding_without_contents_write_sends_nothing(self):
        installation = self.installation(granted_permissions={"metadata": "read", "contents": "read"})
        self.client.force_login(self.admin)
        response, transport, _d = self.onboard(installation, "acme/shop")
        self.assertEqual([], transport.requests)
        self.assertContains(response, "The GitHub App installation does not grant Contents (write)")
        self.assertFalse(SenseiRepository.objects.exists())

    def test_onboarding_needs_edit_on_the_asset(self):
        installation = self.installation()
        self.client.force_login(self.writer)  # no global Maintainer/Owner
        assert_denied(self, self.client.get(reverse("pro_sensei_github_app_repositories", args=[installation.id])))
        for user in (self.writer, self.outsider):
            self.client.force_login(user)
            transport = ScmTransport([])
            with transport.installed():
                assert_denied(self, self.client.post(reverse("pro_sensei_github_app_repositories", args=[installation.id]),
                                                     {"installation": installation.id, "product": self.asset_a.id,
                                                      "repositories": "acme/shop"}))
            self.assertEqual([], transport.requests)
        self.assertFalse(SenseiRepository.objects.exists())

    def test_check_repository_through_the_app_mints_a_repository_scoped_token(self):
        repo = self.app_repo(self.installation(), status="not_configured", default_branch="")
        transport = ScmTransport([
            self.mint(),
            {"method": "GET", "url": f"{API}/repos/acme/shop", "auth": f"Bearer {INSTALLATION_TOKEN}",
             "body": {"default_branch": "trunk", "html_url": "https://github.com/acme/shop"}}])
        with transport.installed():
            tasks.check_repository(repo.id)
        transport.assert_complete(self)
        repo.refresh_from_db()
        self.assertEqual(("active", "trunk"), (repo.status, repo.default_branch))

    def test_missing_permission_422_is_a_clear_error(self):
        repo = self.app_repo(self.installation())
        transport = ScmTransport([self.mint(status=422, body={
            "message": "The permissions requested are not granted to this installation."})])
        with transport.installed(), self.assertRaises(scm.ScmError) as raised:
            scm.client_for(repo)
        transport.assert_complete(self)
        self.assertIn("does not grant every permission Sensei needs", raised.exception.message)
        self.assertIn("Contents (write)", raised.exception.message)
        self.assertNotIn("granted to this installation", raised.exception.message)

    def test_a_token_is_never_minted_unscoped(self):
        installation = self.installation()
        transport = ScmTransport([])
        with transport.installed():
            for name in ("", "acme", "acme/a/b", "other/shop"):
                with self.subTest(name=name), self.assertRaises(github_app.GitHubAppError):
                    github_app.repository_token(installation, name)
            for name in ("", "acme", "acme/a/b", "other/shop", "acme/.."):
                with self.subTest(name=name), self.assertRaises(github_app.GitHubAppError):
                    github_app.verify_repository(installation, name)
        self.assertEqual([], transport.requests)
        # No token without named repositories, not even one that only reads metadata (owner decision 2026-11-15)
        for permissions in (SENSEI_PERMISSIONS, METADATA):
            for repositories in ((), [""], None):
                with self.subTest(permissions=permissions, repositories=repositories), \
                        self.assertRaises(app_auth.UnscopedTokenError):
                    app_auth.access_token_request(INSTALLATION_ID, repositories=repositories, permissions=permissions)
        with self.assertRaises(app_auth.UnscopedTokenError):
            app_auth.access_token_request(INSTALLATION_ID, repositories=["shop"], permissions={})
        self.assertEqual((f"/app/installations/{INSTALLATION_ID}/access_tokens",
                          {"repositories": ["shop"], "permissions": METADATA}),
                         app_auth.access_token_request(INSTALLATION_ID, repositories=["shop"], permissions=METADATA))

    def test_disconnect_keeps_repositories_not_configured(self):
        registration = self.registration()
        installation = self.installation(registration)
        repo = self.app_repo(installation)
        pat = self.repo(self.asset_a, "acme/pat-only")
        self.client.force_login(self.staff)
        assert_denied(self, self.client.post(reverse("pro_sensei_github_app_disconnect", args=[registration.id])))
        self.client.force_login(self.admin)
        transport = ScmTransport([])
        with transport.installed():
            response = self.client.post(reverse("pro_sensei_github_app_disconnect", args=[registration.id]), follow=True)
        self.assertEqual([], transport.requests, "disconnect sends nothing to GitHub")
        self.assertContains(response, "GitHub App Disconnected. Local config cleared. Reinstall when ready.")
        self.assertFalse(GitHubAppRegistration.objects.exists())
        self.assertFalse(GitHubAppInstallation.objects.exists())
        repo.refresh_from_db()
        self.assertEqual(("github_app", None, "not_configured", app_services.DISCONNECTED),
                         (repo.connection_kind, repo.installation, repo.status, repo.last_error))
        with self.assertRaises(scm.ScmError) as raised:
            scm.client_for(repo)
        self.assertEqual("The GitHub App connection was disconnected.", raised.exception.message)
        pat.refresh_from_db()
        self.assertEqual(("pat", "active"), (pat.connection_kind, pat.status))

    def test_pat_path_still_works_and_replacing_a_token_leaves_the_app(self):
        pat = self.repo(self.asset_a, "acme/pat-only")
        transport = ScmTransport([{"method": "GET", "url": f"{API}/repos/acme/pat-only", "auth": f"Bearer {REPO_TOKEN}",
                                   "body": {"default_branch": "main", "html_url": "https://github.com/acme/pat-only"}}])
        with transport.installed():
            scm.client_for(pat).get_repo()
        transport.assert_complete(self)
        repo = self.app_repo(self.installation())
        with patch(REPO_DISPATCH):
            services.replace_token(repo, REPO_TOKEN, user=self.admin)
        repo.refresh_from_db()
        self.assertEqual(("pat", None, REPO_TOKEN), (repo.connection_kind, repo.installation, prepare_for_view(repo.access_token)))

    def test_pages_render_without_secrets(self):
        registration = self.registration(webhook_secret=dojo_crypto_encrypt(WEBHOOK_SECRET))
        installation = self.installation(registration)
        self.app_repo(installation)
        self.client.force_login(self.admin)
        pages = [self.client.get(reverse("pro_sensei_github_app_setup")),
                 self.client.get(reverse("pro_sensei_github_app_setup") + "?register=1"),
                 self.client.get(reverse("pro_sensei_github_app_repositories", args=[installation.id])),
                 self.client.get(reverse("pro_sensei") + "?tab=targets")]
        for page in pages:
            self.assertEqual(200, page.status_code)
            for secret in ("PRIVATE KEY", CLIENT_SECRET, WEBHOOK_SECRET, registration.private_key[:30]):
                self.assertNotContains(page, secret)
        self.assertContains(pages[0], "Installed on (for <strong>DefectDojo Sensei</strong>):", html=False)
        self.assertContains(pages[0], "Install on Another Account")
        self.assertContains(pages[1], "This adds a <strong>new</strong> App registration.", html=False)
        self.assertContains(pages[1], "Set Up Manually Instead")
        self.assertContains(pages[3], "GitHub App")
        # Django admin never lists or edits the key or the secrets
        from django.contrib import admin  # noqa: PLC0415
        from django.test import RequestFactory  # noqa: PLC0415

        request = RequestFactory().get("/")
        request.user = self.admin
        fields = admin.site._registry[GitHubAppRegistration].get_fields(request, registration)
        self.assertFalse({"private_key", "client_secret", "webhook_secret"} & set(fields))
        # A viewer without the configuration permission sees no configuration actions
        self.client.force_login(self.staff)
        page = self.client.get(reverse("pro_sensei_github_app_setup"))
        self.assertEqual(200, page.status_code)
        self.assertNotContains(page, "Disconnect This App")
        self.assertNotContains(page, "Create GitHub App")
        self.client.force_login(self.outsider)
        assert_denied(self, self.client.get(reverse("pro_sensei_github_app_setup")))

    def test_setup_page_without_an_app(self):
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_sensei_github_app_setup"))
        self.assertContains(page, "Create GitHub App")
        self.assertContains(page, "Leave blank to create on a personal account")
        self.assertContains(page, 'value="https://github.com"')
        self.client.force_login(self.staff)
        self.assertContains(self.client.get(reverse("pro_sensei_github_app_setup")),
                            "The GitHub App isn't configured yet. Ask an administrator to set it up.")


class GitHubAppReadOnlyTest(GitHubAppWorld):
    def test_read_only_mode_refuses_the_callbacks_and_the_tasks(self):
        registration = self.registration()
        self.client.force_login(self.admin)
        _page, state = self.start_manifest()
        System_Settings.objects.update(read_only_mode=True)
        from dojo.caching import reset_l1_cache  # noqa: PLC0415

        reset_l1_cache()
        try:
            response, transport = self.created(state)
            self.assertIn("reason=read_only", response["Location"])
            response = self.client.get(reverse("pro_sensei_github_app_installed"), {"installation_id": "77"})
            self.assertIn("reason=read_only", response["Location"])
            installation = self.installation(registration)
            repo = self.app_repo(installation)
            transport = ScmTransport([])
            with transport.installed():
                self.assertIsNone(tasks.verify_github_app(registration.id))
                self.assertIsNone(tasks.sync_github_app_installations(registration.id))
                self.assertIsNone(tasks.refresh_github_app_repositories(installation.id))
                self.client.post(reverse("pro_sensei_github_app_repositories", args=[installation.id]), {
                    "installation": installation.id, "product": self.asset_a.id, "repositories": "acme/api"})
            self.assertEqual([], transport.requests)
        finally:
            System_Settings.objects.update(read_only_mode=False)
            reset_l1_cache()
        self.assertEqual(1, GitHubAppRegistration.objects.count())
        self.assertEqual([installation.id], list(GitHubAppInstallation.objects.values_list("id", flat=True)))
        self.assertEqual([repo.id], list(SenseiRepository.objects.values_list("id", flat=True)))
        repo.refresh_from_db()
        self.assertEqual((installation.id, "active"), (repo.installation_id, repo.status))


class GitHubAppPollTest(GitHubAppWorld):

    """
    The daily poll (no webhook, D2.1): installations with the App's JWT, then each onboarded repository re-checked
    with a token for that one repository that only reads metadata. No installation's repositories are ever listed.
    """

    LIST_INSTALLATIONS = {"method": "GET", "url": f"{API}/app/installations", "auth": jwt_check(CLIENT_ID),
                          "params": {"per_page": 100, "page": 1}}

    def poll(self, expected):
        transport = ScmTransport(expected)
        with transport.installed():
            result = tasks.poll_github_app_installations(async_user_id=None)
        transport.assert_complete(self)
        for request in transport.requests:
            if request["url"].endswith("/access_tokens"):
                # The poll mints no write-capable token: one repository, metadata only
                self.assertEqual(METADATA, request["json"]["permissions"])
                self.assertEqual(1, len(request["json"]["repositories"]))
        return result, transport

    def assert_kept(self, repo, installation):
        repo.refresh_from_db()
        self.assertEqual((installation.id, "active", ""), (repo.installation_id, repo.status, repo.last_error))

    def assert_lost(self, repo, message=app_services.LOST_ACCESS):
        repo.refresh_from_db()
        self.assertEqual(("github_app", None, "not_configured", message),
                         (repo.connection_kind, repo.installation_id, repo.status, repo.last_error))

    def test_poll_marks_a_repository_github_refuses_not_configured(self):
        registration = self.registration()
        installation = self.installation(registration, granted_permissions={"metadata": "read"})
        shop, api, hidden = (self.app_repo(installation), self.app_repo(installation, "acme/api"),
                             self.app_repo(installation, "acme/hidden"))
        renamed = self.app_repo(installation, "other/repo")
        pat = self.repo(self.asset_a, "acme/pat-only")
        result, _t = self.poll([{**self.LIST_INSTALLATIONS, "body": [installation_body()]},
                                self.verify("shop"), self.verify("api", status=404, body={"message": "Not Found"}),
                                self.verify("hidden", status=422, body=NO_ACCESS_422)])
        self.assertEqual({"registrations": 1, "installations": 1, "failed": 0, "verified": 1, "lost": 3,
                          "transient": 0, "deferred": 0, "invalid": 0}, result)
        installation.refresh_from_db()
        self.assertEqual(SENSEI_PERMISSIONS, installation.granted_permissions)
        self.assert_kept(shop, installation)
        for repo in (api, hidden, renamed):  # a repository of another account is refused without a request
            self.assert_lost(repo)
        self.assertTrue(SenseiRepository.objects.filter(pk__in=[api.pk, hidden.pk, renamed.pk]).count() == 3,
                        "never deleted")
        pat.refresh_from_db()
        self.assertEqual(("pat", "active"), (pat.connection_kind, pat.status))

    def test_poll_changes_nothing_on_transient_errors_and_stops_at_the_rate_limit(self):
        registration = self.registration()
        installation = self.installation(registration)
        first, second, third = (self.app_repo(installation, f"acme/r{i}") for i in range(3))
        result, _t = self.poll([{**self.LIST_INSTALLATIONS, "status": 500, "body": {"message": "down"}}])
        self.assertEqual(1, result["failed"])
        self.assert_kept(first, installation)
        result, _t = self.poll([{**self.LIST_INSTALLATIONS, "body": [installation_body()]},
                                self.verify("r0", status=503, body={"message": "unavailable"}),
                                self.verify("r1", status=429, body={"message": "slow down"})])
        self.assertEqual((0, 0, 2, 1), (result["verified"], result["lost"], result["transient"], result["deferred"]))
        for repo in (first, second, third):
            self.assert_kept(repo, installation)

    def test_poll_keeps_a_vanished_installations_repositories_not_configured(self):
        registration = self.registration()
        repo = self.app_repo(self.installation(registration))
        self.poll([{**self.LIST_INSTALLATIONS, "body": []}])
        self.assertFalse(GitHubAppInstallation.objects.exists())
        self.assert_lost(repo, app_services.REMOVED)

    def test_poll_without_contents_write_marks_every_repository_not_configured(self):
        installation = self.installation(self.registration())
        repo = self.app_repo(installation)
        self.poll([{**self.LIST_INSTALLATIONS, "body": [installation_body(permissions={"metadata": "read"})]}])
        self.assert_lost(repo)

    def test_poll_bounds_its_requests_and_spreads_them_over_the_repositories(self):
        installation = self.installation(self.registration())
        repos = [self.app_repo(installation, f"acme/r{i}") for i in range(3)]
        seen = []
        for day in range(3):
            # Same URL for every repository: the requests' bodies are compared below, not matched in the table
            transport = ScmTransport([{**self.verify(f"r{i}"), "json": None} for i in range(3)])
            with patch.object(app_services, "MAX_VERIFY_PER_RUN", 2), transport.installed():
                result = app_services.verify_repositories(day=timezone.localdate() + timedelta(days=day))
            self.assertEqual((2, 1), (result["verified"], result["deferred"]))
            self.assertEqual([], transport.unexpected + transport.mismatches)
            seen.append([r["json"]["repositories"][0] for r in transport.requests])
        self.assertEqual({"r0", "r1", "r2"}, {name for names in seen for name in names})
        self.assertEqual(3, len({tuple(names) for names in seen}), seen)
        for repo in repos:
            self.assert_kept(repo, installation)

    def test_refresh_and_the_setup_callback_recheck_onboarded_repositories(self):
        registration = self.registration()
        installation = self.installation(registration)
        repo = self.app_repo(installation)
        transport = ScmTransport([{**self.LIST_INSTALLATIONS, "body": [installation_body()]},
                                  self.verify("shop", status=404, body={"message": "Not Found"})])
        self.client.force_login(self.admin)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_sensei_github_app_refresh", args=[registration.id]))
        with transport.installed():
            for call in dispatch.call_args_list:
                call.args[0](*call.args[1:])
        transport.assert_complete(self)
        self.assert_lost(repo)
        again = self.app_repo(installation, "acme/api")
        transport = ScmTransport([self.verify("api")])
        with transport.installed():
            self.assertEqual({"verified": 1, "lost": 0, "transient": 0, "deferred": 0, "invalid": 0},
                             tasks.refresh_github_app_repositories(installation.id))
        transport.assert_complete(self)
        self.assert_kept(again, installation)

    def test_a_blank_account_login_fails_closed_everywhere(self):
        installation = self.installation(self.registration(), account_login="")
        repo = self.app_repo(installation)
        self.client.force_login(self.admin)
        transport = ScmTransport([])
        with transport.installed():
            # The fix agent's job and its pull request
            with self.assertRaises(scm.ScmError) as raised:
                scm.client_for(repo)
            self.assertEqual(app_services.ACCOUNT_UNKNOWN, raised.exception.message)
            for mint in (github_app.repository_token, github_app.verify_repository):
                with self.subTest(mint=mint.__name__), self.assertRaises(github_app.GitHubAppError) as raised:
                    mint(installation, "acme/shop")
                self.assertEqual("account_unknown", raised.exception.code)
            # The re-check: cannot verify, so nothing changes
            result = tasks.refresh_github_app_repositories(installation.id)
        self.assertEqual([], transport.requests, "no token is requested for an installation without an account")
        self.assertEqual({"verified": 0, "lost": 0, "transient": 0, "deferred": 0, "invalid": 1}, result)
        self.assert_kept(repo, installation)
        event = DiagnosticEvent.objects.get(operation="github_app.verify_repository", object_id=repo.id)
        self.assertEqual(("failed", app_services.ACCOUNT_UNKNOWN), (event.status, event.summary))
        # Onboarding: a row error before any request
        response, transport, _d = self.onboard(installation, "acme/api")
        self.assertEqual([], transport.requests)
        self.assertContains(response, escape(app_services.ACCOUNT_UNKNOWN))
        self.assertFalse(SenseiRepository.objects.filter(full_name="acme/api").exists())

    def test_malformed_stored_names_are_never_detached(self):
        installation = self.installation(self.registration())
        bad = [self.app_repo(installation, name) for name in ("acme", "acme/a..b", "acme/sh op")]
        gone = self.app_repo(installation, "acme/gone")
        foreign = self.app_repo(installation, "other/repo")
        transport = ScmTransport([self.verify("gone", status=404, body={"message": "Not Found"})])
        with transport.installed():
            result = tasks.refresh_github_app_repositories(installation.id)
        transport.assert_complete(self)
        self.assertEqual({"verified": 0, "lost": 2, "transient": 0, "deferred": 0, "invalid": 3}, result)
        for repo in bad:
            self.assert_kept(repo, installation)
            self.assertTrue(DiagnosticEvent.objects.filter(operation="github_app.verify_repository", object_id=repo.id,
                                                           status="failed").exists())
        # GitHub's 404, and a repository of another account than the installation's known one, still detach
        self.assert_lost(gone)
        self.assert_lost(foreign)

    def test_stored_names_with_trailing_whitespace_are_invalid_and_never_requested(self):
        installation = self.installation(self.registration())
        names = ("acme/repo\n", "acme/tab\t", "acme/space ", "acme\n/repo", "acme/repo\r\n")
        repos = [self.app_repo(installation, name) for name in names]
        transport = ScmTransport([])
        with transport.installed():
            result = tasks.refresh_github_app_repositories(installation.id)
            for repo in repos:
                with self.subTest(name=repo.full_name):
                    self.assertIsNone(github_app.split_full_name(repo.full_name))
                    with self.assertRaises(scm.ScmError):  # the fix agent's job
                        scm.client_for(repo)
                    with self.assertRaises(github_app.GitHubAppError) as raised:
                        github_app.verify_repository(installation, repo.full_name)
                    self.assertEqual("unscoped", raised.exception.code)
        self.assertEqual([], transport.requests, "a malformed stored name is never sent to GitHub")
        self.assertEqual({"verified": 0, "lost": 0, "transient": 0, "deferred": 0, "invalid": len(names)}, result)
        for repo in repos:
            self.assert_kept(repo, installation)
            self.assertEqual(SenseiRepository.objects.get(pk=repo.pk).full_name, repo.full_name, "never normalized")
        for login in ("acme\n", "acme "):
            self.assertFalse(github_app.valid_org(login))

    def test_poll_skips_in_read_only_mode(self):
        repo = self.app_repo(self.installation(self.registration()))
        System_Settings.objects.update(read_only_mode=True)
        from dojo.caching import reset_l1_cache  # noqa: PLC0415

        reset_l1_cache()
        try:
            transport = ScmTransport([])
            with transport.installed():
                self.assertIsNone(tasks.poll_github_app_installations(async_user_id=None))
            self.assertEqual([], transport.requests)
        finally:
            System_Settings.objects.update(read_only_mode=False)
            reset_l1_cache()
        repo.refresh_from_db()
        self.assertEqual("active", repo.status)
        self.assertTrue(DiagnosticEvent.objects.filter(operation="dojo.pro.sensei.tasks.poll_github_app_installations",
                                                       status="skipped").exists())


INSTALLATION = "Bearer " + INSTALLATION_TOKEN


@override_settings(SITE_URL=SITE)
class GitHubAppFixAgentTest(SocketGuard, PinnedMfaClockMixin, SenseiAgentWorld, DojoTestCase):

    """The fix agent and its pull request through the App: one repository-scoped token per job, never unscoped."""

    @classmethod
    def setUpTestData(cls):
        cls.build_sensei()
        registration = GitHubAppRegistration.objects.create(
            label="Sensei", slug="defectdojo-sensei", app_id=APP_ID, client_id=CLIENT_ID,
            private_key=dojo_crypto_encrypt(PEM), requested_permissions=SENSEI_PERMISSIONS)
        cls.app_installation = GitHubAppInstallation.objects.create(
            registration=registration, installation_id=INSTALLATION_ID, account_login="acme",
            granted_permissions=SENSEI_PERMISSIONS)
        SenseiRepository.objects.filter(pk=cls.repo_a.pk).update(
            access_token="", token_provider="", connection_kind="github_app", installation=cls.app_installation)
        cls.repo_a.refresh_from_db()

    def mint(self):
        return {"method": "POST", "url": f"{API}/app/installations/{INSTALLATION_ID}/access_tokens",
                "auth": jwt_check(CLIENT_ID), "json": {"repositories": ["shop"], "permissions": SENSEI_PERMISSIONS},
                "status": 201, "body": {"token": INSTALLATION_TOKEN, "expires_at": "2099-01-01T00:00:00Z"}}

    @staticmethod
    def as_installation(entries):
        return [{**entry, "auth": INSTALLATION} for entry in entries]

    def test_fix_and_pull_request_use_a_token_scoped_to_the_repository(self):
        from unittests.pro.test_sensei_agent import SenseiAgentTest  # noqa: PLC0415

        fix = self.start()
        _llm, transport = self.run_agent(fix, [tool_turn(("read_file", {"path": "package.json"}), msg_id="m1"),
                                               tool_turn(("propose_fix", proposal([EDIT])), msg_id="m2")],
                                         [self.mint(), *self.as_installation([scm_branch(), scm_file("package.json", PACKAGE)])])
        transport.assert_complete(self)
        self.assertEqual("awaiting_review", fix.status, fix.failure_reason)
        pr = self.as_installation(SenseiAgentTest.pr_requests(self, fix))
        _response, transport = SenseiAgentTest.open_pr(self, fix, self.writer, [self.mint(), *pr])
        transport.assert_complete(self)
        fix = FixCandidate.objects.get(pk=fix.pk)
        self.assertEqual(("pr_open", 7), (fix.status, fix.pr_number))
        mints = [r for r in transport.requests if r["url"].endswith("/access_tokens")]
        self.assertEqual(1, len(mints), "one token per job")
        self.assertTrue(all(r["headers"]["Authorization"] == INSTALLATION for r in transport.requests[1:]))
        for request in transport.requests:
            self.assertNotIn("PRIVATE KEY", repr(request))
