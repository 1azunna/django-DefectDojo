"""Sensei repository connections (#36): the hub's Targets tab, linking, tokens, asset consent and the SCM clients."""
import re
from unittest.mock import patch

from django.apps import apps
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from dojo.models import Dojo_User, Product, Product_Type, UserContactInfo
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.sensei import scm, services, tasks
from dojo.pro.sensei.models import AIModelSettings, SenseiAssetSettings, SenseiRepository
from dojo.utils import dojo_crypto_encrypt, prepare_for_view
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.sensei_fakes import ConnectRecorder, ScmTransport, fake_dns
from unittests.pro.test_governance_audit import assert_denied

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM)\b", re.IGNORECASE)
DISPATCH = "dojo.pro.sensei.services.dojo_dispatch_task"
TOKEN = "ghp_PLAINTEXTtoken0123456789abcdefABCDEF"
NEW_TOKEN = "github_pat_SECONDtoken0123456789abcdef"
PUBLIC = "140.82.112.6"
GH = "https://api.github.com"


def repo_form(product, **overrides):
    data = {"product": product.id, "provider": "github", "full_name": "acme/shop", "api_base_url": "",
            "access_token": TOKEN}
    data.update(overrides)
    return data


class SenseiRepositoryWorld(DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Product_Type.objects.create(name="Sensei Org")
        cls.asset_a = Product.objects.create(name="Sensei A", description="a", prod_type=cls.org)
        cls.asset_b = Product.objects.create(name="Sensei B", description="b", prod_type=cls.org)
        cls.admin = cls.make_user("sr-admin", is_superuser=True, is_staff=True)
        cls.staff = cls.make_user("sr-staff", is_staff=True)
        cls.writer = cls.make_user("sr-writer")
        cls.outsider = cls.make_user("sr-outsider")
        cls.asset_a.authorized_users.add(cls.writer)

    @staticmethod
    def make_user(username, **fields):
        user = Dojo_User.objects.create(username=username, **fields)
        user.set_password("pw-sensei-0123")
        user.save()
        UserContactInfo.objects.get_or_create(user=user)
        return user

    def repo(self, product=None, full_name="acme/shop", **fields):
        values = {"product": product or self.asset_a, "provider": "github", "full_name": full_name,
                  "access_token": dojo_crypto_encrypt(TOKEN), "token_base_url": "", "status": "active",
                  "default_branch": "main"}
        values.update(fields)
        values.setdefault("token_provider", values["provider"] if values["access_token"] else "")
        return SenseiRepository.objects.create(**values)

    def configure_ai(self, **fields):
        values = {"provider": "anthropic", "api_key": dojo_crypto_encrypt("sk-ant-x"), "daily_fix_quota": 3}
        values.update(fields)
        return AIModelSettings.objects.create(**values)

    def run_dispatched(self, dispatch, task):
        for call in dispatch.call_args_list:
            self.assertIs(task, call.args[0])
            self.assertTrue(call.kwargs.get("force_async"), "repository HTTP must never run inline")
            call.args[0](*call.args[1:])


class SenseiHubTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, SenseiRepositoryWorld):
    def test_hub_scoped_to_authorized_assets(self):
        self.repo(self.asset_a, "acme/visible")
        self.repo(self.asset_b, "acme/hidden")
        for user, expected, hidden in ((self.writer, ["acme/visible"], ["acme/hidden"]),
                                       (self.outsider, [], ["acme/visible", "acme/hidden"]),
                                       (self.admin, ["acme/hidden", "acme/visible"], [])):
            self.client.force_login(user)
            page = self.client.get(reverse("pro_sensei"))
            self.assertEqual(200, page.status_code)
            self.assertEqual(expected, [row["repo"].full_name for row in page.context["rows"]], user)
            for name in hidden:
                self.assertNotContains(page, name)
        self.client.force_login(self.outsider)
        self.assertContains(self.client.get(reverse("pro_sensei")),
                            "Onboarded repositories, cloud accounts and the fixes Sensei has applied appear here.")

    def test_get_writes_nothing(self):
        repo = self.repo()
        self.client.force_login(self.admin)
        for url in (reverse("pro_sensei"), reverse("pro_sensei") + "?tab=targets",
                    reverse("pro_sensei_repository_add"), reverse("pro_sensei_repository_edit", args=[repo.id])):
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(url).status_code, url)
            writes = [q["sql"] for q in ctx.captured_queries
                      if WRITES.search(q["sql"]) and "django_session" not in q["sql"]]
            self.assertEqual([], writes, url)
        self.assertFalse(AIModelSettings.objects.exists())
        self.assertFalse(SenseiAssetSettings.objects.exists())
        self.assertFalse(DiagnosticEvent.objects.filter(source="sensei").exists())

    def test_hub_query_bound(self):
        self.configure_ai()
        self.client.force_login(self.writer)

        def count():
            with CaptureQueriesContext(connection) as ctx:
                self.assertEqual(200, self.client.get(reverse("pro_sensei")).status_code)
            return len(ctx.captured_queries)

        self.repo(self.asset_a, "acme/r0")
        one = count()
        for i in range(14):
            product = Product.objects.create(name=f"Sensei Q{i}", description="q", prod_type=self.org)
            product.authorized_users.add(self.writer)
            self.repo(product, f"acme/r{i + 1}")
            SenseiAssetSettings.objects.create(product=product, fixes_enabled=True,
                                               egress_destination=services.destination_label(AIModelSettings.load()))
        self.assertEqual(15, len(self.client.get(reverse("pro_sensei")).context["rows"]))
        self.assertEqual(one, count())


class SenseiRepositoryWritesTest(SenseiRepositoryWorld):
    def test_link_requires_global_and_asset_edit(self):
        repo_b = self.repo(self.asset_b, "acme/other")
        # A non-staff asset editor: every write route answers 403 and changes nothing
        self.client.force_login(self.writer)
        repo_a = self.repo(self.asset_a, "acme/mine")
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            assert_denied(self, self.client.get(reverse("pro_sensei_repository_add")))
            assert_denied(self, self.client.post(reverse("pro_sensei_repository_add"), repo_form(self.asset_a)))
            assert_denied(self, self.client.post(reverse("pro_sensei_repository_edit", args=[repo_a.id]),
                                                 repo_form(self.asset_a)))
            assert_denied(self, self.client.post(reverse("pro_sensei_repository_token", args=[repo_a.id]),
                                                 {"op": "remove"}))
            assert_denied(self, self.client.post(reverse("pro_sensei_repository_delete", args=[repo_a.id])))
            assert_denied(self, self.client.post(reverse("pro_sensei_asset_opt_in", args=[self.asset_a.id]),
                                                 {"enabled": "true", "acknowledge": "yes"}))
            # A repository on an asset the user cannot view is a 404
            for name, args in (("pro_sensei_repository_edit", [repo_b.id]), ("pro_sensei_repository_token", [repo_b.id]),
                               ("pro_sensei_repository_delete", [repo_b.id]),
                               ("pro_sensei_asset_opt_in", [self.asset_b.id])):
                self.assertEqual(404, self.client.post(reverse(name, args=args), {"op": "remove"}).status_code, name)
        dispatch.assert_not_called()
        self.assertEqual(2, SenseiRepository.objects.count())
        self.assertTrue(SenseiRepository.objects.get(pk=repo_a.pk).access_token)
        # Staff (global edit, and edit on every asset) can link
        self.client.force_login(self.staff)
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_sensei_repository_add"), repo_form(self.asset_a, full_name="acme/new"))
        self.assertEqual(302, response.status_code)
        linked = SenseiRepository.objects.get(full_name="acme/new")
        self.assertEqual(("not_configured", self.staff), (linked.status, linked.created_by))
        self.assertEqual([((tasks.check_repository, linked.id), {"force_async": True})],
                         [(c.args, c.kwargs) for c in dispatch.call_args_list])
        self.assertTrue(DiagnosticEvent.objects.filter(source="sensei", operation="repo.link",
                                                       object_id=linked.id).exists())

    def test_token_encrypted_and_write_only(self):
        self.client.force_login(self.admin)
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_sensei_repository_add"), repo_form(self.asset_a))
        repo = SenseiRepository.objects.get()
        self.assertTrue(repo.access_token.startswith("AES.2:"))
        self.assertEqual(TOKEN, prepare_for_view(repo.access_token))
        for url in (reverse("pro_sensei"), reverse("pro_sensei_repository_edit", args=[repo.id])):
            page = self.client.get(url).content.decode()
            self.assertNotIn(TOKEN, page)
            self.assertNotIn(repo.access_token, page)
        # Blank keeps it; a rejected POST does not echo a typed token
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_sensei_repository_edit", args=[repo.id]),
                             repo_form(self.asset_a, access_token=""))
        repo.refresh_from_db()
        self.assertEqual(TOKEN, prepare_for_view(repo.access_token))
        page = self.client.post(reverse("pro_sensei_repository_edit", args=[repo.id]),
                                repo_form(self.asset_a, full_name="not a repo", access_token=NEW_TOKEN))
        self.assertNotIn(NEW_TOKEN, page.content.decode())
        # Replace and remove
        with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("pro_sensei_repository_token", args=[repo.id]),
                             {"op": "replace", "access_token": NEW_TOKEN})
        repo.refresh_from_db()
        self.assertEqual(NEW_TOKEN, prepare_for_view(repo.access_token))
        self.client.post(reverse("pro_sensei_repository_token", args=[repo.id]), {"op": "remove"})
        repo.refresh_from_db()
        self.assertEqual(("", "not_configured"), (repo.access_token, repo.status))
        # Never in the audit trail or Diagnostics
        event_model = apps.get_model("pro_sensei", "SenseiRepositoryEvent")
        self.assertNotIn("access_token", {f.name for f in event_model._meta.fields})
        for text in [str(v) for v in event_model.objects.values()] + [
                f"{e.summary} {e.detail}" for e in DiagnosticEvent.objects.filter(source="sensei")]:
            self.assertNotIn(TOKEN, text)
            self.assertNotIn(NEW_TOKEN, text)
        self.assertEqual({"repo.link", "repo.configure", "repo.token_replace", "repo.token_remove"},
                         set(DiagnosticEvent.objects.filter(source="sensei").values_list("operation", flat=True)))

    def test_token_base_url_rule(self):
        repo = self.repo()
        self.client.force_login(self.admin)
        with fake_dns({"ghes.example.com": PUBLIC}):
            page = self.client.post(reverse("pro_sensei_repository_edit", args=[repo.id]),
                                    repo_form(self.asset_a, api_base_url="https://ghes.example.com/api/v3",
                                              access_token=""))
            self.assertIn(scm.TOKEN_FOR_OTHER_BASE_URL, page.context["form"].errors["access_token"])
            repo.refresh_from_db()
            self.assertEqual("", repo.api_base_url)
            with patch(DISPATCH), self.captureOnCommitCallbacks(execute=True):
                self.assertEqual(302, self.client.post(
                    reverse("pro_sensei_repository_edit", args=[repo.id]),
                    repo_form(self.asset_a, api_base_url="https://ghes.example.com/api/v3",
                              access_token=NEW_TOKEN)).status_code)
        repo.refresh_from_db()
        self.assertEqual(("https://ghes.example.com/api/v3",) * 2, (repo.api_base_url, repo.token_base_url))
        # Clearing the URL would send a GHES token to github.com: re-entry is required here (stricter than AI)
        page = self.client.post(reverse("pro_sensei_repository_edit", args=[repo.id]),
                                repo_form(self.asset_a, api_base_url="", access_token=""))
        self.assertIn(scm.TOKEN_FOR_OTHER_BASE_URL, page.context["form"].errors["access_token"])
        # The client applies the rule to a row changed outside the form
        SenseiRepository.objects.filter(pk=repo.pk).update(api_base_url="https://other.example.com")
        repo.refresh_from_db()
        with self.assertRaises(scm.ScmError) as raised:
            scm.client_for(repo)
        self.assertEqual(scm.TOKEN_FOR_OTHER_BASE_URL, raised.exception.message)

    def edit_and_run_checks(self, repo, transport, **overrides):
        """POST the edit form, then run any dispatched check_repository under ``transport``."""
        with patch(DISPATCH) as dispatch, self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(reverse("pro_sensei_repository_edit", args=[repo.id]),
                                        repo_form(self.asset_a, **overrides))
        with transport.installed():
            self.run_dispatched(dispatch, tasks.check_repository)
        repo.refresh_from_db()
        return response

    def assert_old_token_never_left_github(self, transport):
        for request in transport.requests:
            if request["headers"].get("Authorization") == f"Bearer {TOKEN}":
                self.assertTrue(request["url"].startswith(f"{GH}/"), f"the GitHub token went to {request['url']}")

    def test_provider_or_base_url_change_requires_a_fresh_token(self):
        repo = self.repo()
        self.client.force_login(self.admin)
        gitlab = "https://gitlab.com/api/v4/projects/g%2Fp"
        transport = ScmTransport([])
        with fake_dns({"ghes.example.com": PUBLIC, "gitlab.example.com": PUBLIC}):
            # The provider changes, the API Base URL stays blank (so the default host changes): a token is required
            for overrides in ({"provider": "gitlab", "full_name": "g/p"},
                              {"provider": "gitlab", "full_name": "g/p", "api_base_url": "https://gitlab.example.com/api/v4"},
                              {"api_base_url": "https://ghes.example.com/api/v3"}):
                for token in ("", TOKEN):
                    with self.subTest(overrides=overrides, token=bool(token)):
                        page = self.edit_and_run_checks(repo, transport, access_token=token, **overrides)
                        self.assertEqual(200, page.status_code)
                        self.assertTrue(page.context["form"].errors)
                        self.assertEqual(("github", "", TOKEN), (repo.provider, repo.api_base_url,
                                                                 prepare_for_view(repo.access_token)))
            self.assertEqual([], transport.requests, "no request carries the old token to the new host")
            # The service applies the same rule to any caller
            for provider, base_url, token in (("gitlab", "", ""), ("gitlab", "", TOKEN),
                                              ("github", "https://ghes.example.com/api/v3", TOKEN)):
                with self.subTest(service=(provider, base_url, bool(token))), \
                        self.assertRaises(services.SenseiError):
                    services.update_repository(repo, product=self.asset_a, provider=provider, full_name="g/p",
                                               api_base_url=base_url, token=token, user=self.admin)
            repo.refresh_from_db()
            self.assertEqual(("github", "", TOKEN), (repo.provider, repo.api_base_url,
                                                     prepare_for_view(repo.access_token)))
            # A fresh token rebinds; only the new token goes to the new host
            transport = ScmTransport([{"method": "GET", "url": gitlab, "auth": f"Bearer {NEW_TOKEN}",
                                       "body": {"default_branch": "main", "web_url": "https://gitlab.com/g/p"}}])
            self.assertEqual(302, self.edit_and_run_checks(repo, transport, provider="gitlab", full_name="g/p",
                                                           access_token=NEW_TOKEN).status_code)
        transport.assert_complete(self)
        self.assert_old_token_never_left_github(transport)
        self.assertEqual(("gitlab", NEW_TOKEN, "active"), (repo.provider, prepare_for_view(repo.access_token),
                                                           repo.status))
        # The client refuses a token whose provider was changed outside the form (the admin can edit provider)
        SenseiRepository.objects.filter(pk=repo.pk).update(provider="github", full_name="acme/shop")
        repo.refresh_from_db()
        transport = ScmTransport([])
        with transport.installed(), self.assertRaises(scm.ScmError):
            scm.client_for(repo).get_repo()
        self.assertEqual([], transport.requests)

    def test_private_api_base_url_rejected(self):
        self.client.force_login(self.admin)
        with fake_dns({"git.internal.example": "10.1.2.3", "meta.example": "169.254.169.254",
                       "gitlab.example.com": PUBLIC}):
            for url in ("https://git.internal.example/api/v4", "https://meta.example", "https://127.0.0.1",
                        "http://gitlab.example.com/api/v4", "https://user:pw@gitlab.example.com/api/v4"):
                with self.subTest(url=url):
                    page = self.client.post(reverse("pro_sensei_repository_add"),
                                            repo_form(self.asset_a, provider="gitlab", full_name="g/p", api_base_url=url))
                    self.assertIn("api_base_url", page.context["form"].errors)
        self.assertFalse(SenseiRepository.objects.exists())
        with self.assertRaises(services.SenseiError):
            services.link_repository(self.asset_a, provider="gitlab", full_name="g/p",
                                     api_base_url="https://127.0.0.1", token=TOKEN, user=self.admin)

    def test_opt_in_records_acknowledgement_and_event(self):
        self.configure_ai()
        self.repo()
        self.client.force_login(self.staff)
        url = reverse("pro_sensei_asset_opt_in", args=[self.asset_a.id])
        self.client.post(url, {"enabled": "true"})
        self.assertFalse(SenseiAssetSettings.objects.exists(), "turning on needs the acknowledgement")
        self.client.post(url, {"enabled": "true", "acknowledge": "yes"})
        consent = SenseiAssetSettings.objects.get(product=self.asset_a)
        self.assertEqual((True, self.staff, "Claude (Anthropic) at https://api.anthropic.com"),
                         (consent.fixes_enabled, consent.egress_acknowledged_by, consent.egress_destination))
        self.assertIsNotNone(consent.egress_acknowledged_at)
        self.assertTrue(services.asset_opted_in(self.asset_a, AIModelSettings.load()))
        event = DiagnosticEvent.objects.get(source="sensei", operation="asset.opt_in")
        self.assertEqual((self.staff.id, self.asset_a.id), (event.actor_id, event.product_id))
        self.assertContains(self.client.get(reverse("pro_sensei")), "Claude (Anthropic) at https://api.anthropic.com")
        self.client.post(url, {"enabled": "false"})
        self.assertFalse(services.asset_opted_in(Product.objects.get(pk=self.asset_a.pk), AIModelSettings.load()))
        self.assertTrue(DiagnosticEvent.objects.filter(operation="asset.opt_out").exists())

    def test_provider_change_voids_opt_in(self):
        ai = self.configure_ai()
        services.set_asset_opt_in(self.asset_a, enabled=True, user=self.admin, ai_settings=ai)
        self.assertTrue(services.asset_opted_in(self.asset_a, AIModelSettings.load()))
        for change in ({"base_url": "https://llm-proxy.example.com", "api_key_base_url": "https://llm-proxy.example.com"},
                       {"provider": "bedrock", "aws_region": "us-east-1"},
                       {"provider": "vertex", "vertex_project_id": "p"}):
            with self.subTest(change=change):
                AIModelSettings.objects.filter(pk=ai.pk).update(**change)
                self.assertFalse(services.asset_opted_in(self.asset_a, AIModelSettings.load()))
                AIModelSettings.objects.filter(pk=ai.pk).update(provider="anthropic", base_url="", api_key_base_url="")
        self.assertTrue(services.asset_opted_in(self.asset_a, AIModelSettings.load()))
        # Without a configured provider nothing is opted in, and turning on is refused
        AIModelSettings.objects.all().delete()
        self.assertFalse(services.asset_opted_in(self.asset_a, AIModelSettings.load()))
        with self.assertRaises(services.SenseiError):
            services.set_asset_opt_in(self.asset_b, enabled=True, user=self.admin, ai_settings=AIModelSettings.load())


class SenseiScmTest(SenseiRepositoryWorld):
    def test_check_repository_sets_status(self):
        repo = self.repo(status="not_configured", default_branch="")
        transport = ScmTransport([{"method": "GET", "url": f"{GH}/repos/acme/shop", "auth": f"Bearer {TOKEN}",
                                   "body": {"default_branch": "trunk", "html_url": "https://github.com/acme/shop"}}])
        with transport.installed():
            tasks.check_repository(repo.id)
        transport.assert_complete(self)
        repo.refresh_from_db()
        self.assertEqual(("active", "trunk", "https://github.com/acme/shop", ""),
                         (repo.status, repo.default_branch, repo.web_url, repo.last_error))
        self.assertIsNotNone(repo.last_checked_at)
        transport = ScmTransport([{"method": "GET", "url": f"{GH}/repos/acme/shop", "status": 401,
                                   "body": {"message": "Bad credentials RAW"}}])
        with transport.installed():
            tasks.check_repository(repo.id)
        transport.assert_complete(self)
        repo.refresh_from_db()
        self.assertEqual(("error", "The access token was rejected."), (repo.status, repo.last_error))
        gitlab = self.repo(full_name="group/sub/project", provider="gitlab", status="not_configured")
        transport = ScmTransport([{"method": "GET", "url": "https://gitlab.com/api/v4/projects/group%2Fsub%2Fproject",
                                   "auth": f"Bearer {TOKEN}",
                                   "body": {"default_branch": "main", "web_url": "https://gitlab.com/group/sub/project"}}])
        with transport.installed():
            tasks.check_repository(gitlab.id)
        transport.assert_complete(self)
        gitlab.refresh_from_db()
        self.assertEqual(("active", "main"), (gitlab.status, gitlab.default_branch))

    def test_scm_errors_map_to_fixed_messages(self):
        repo = self.repo()
        cases = ((401, scm.TOKEN_REJECTED), (404, scm.NOT_FOUND),
                 (403, "The access token is not allowed to do this, or the rate limit was reached."),
                 (422, "The provider refused the change (HTTP 422)."), (500, "The provider returned an error (HTTP 500)."),
                 (301, "The provider redirected the request. Check the repository name and API Base URL."))
        for status, message in cases:
            with self.subTest(status=status):
                transport = ScmTransport([{"method": "GET", "url": f"{GH}/repos/acme/shop/branches/main",
                                           "status": status, "body": {"message": "RAW provider text"},
                                           "headers": {"Location": "https://attacker.example/x"}}])
                with transport.installed(), self.assertRaises(scm.ScmError) as raised:
                    scm.client_for(repo).get_branch("main")
                transport.assert_complete(self)
                self.assertEqual(message, raised.exception.message)
                self.assertNotIn("RAW", raised.exception.message)
        self.assertEqual(1, len(transport.requests), "a redirect is never followed")

    def test_scm_connection_is_pinned_to_public_addresses(self):
        repo = self.repo(api_base_url="https://ghes.example.com/api/v3",
                         token_base_url="https://ghes.example.com/api/v3")  # noqa: S106 -- a URL
        recorder = ConnectRecorder()
        with fake_dns({"ghes.example.com": "169.254.169.254"}), recorder.installed(), \
                self.assertRaises(scm.ScmError) as raised:
            scm.client_for(repo).get_repo()
        self.assertIn("public address", raised.exception.message)
        self.assertEqual([], recorder.addresses)
        with fake_dns({"ghes.example.com": PUBLIC}), recorder.installed(), self.assertRaises(scm.ScmError):
            scm.client_for(repo).get_repo()
        self.assertEqual([PUBLIC], recorder.addresses[:1], "the socket opens to the checked address")

    def test_writes_only_to_sensei_branches(self):
        client = scm.client_for(self.repo())
        transport = ScmTransport([])
        with transport.installed():
            for call in (lambda: client.create_branch("main", "abc"),
                         lambda: client.commit_files("main", "abc", [{"path": "a", "content": "b"}], "m"),
                         lambda: client.open_pull_request("t", "b", "feature/x", "main"),
                         lambda: client.create_branch("sensei/../main", "abc")):
                with self.assertRaises(scm.ScmError):
                    call()
        transport.assert_complete(self)
        self.assertEqual([], transport.requests)
        self.assertNotIn(TOKEN, repr(client))
