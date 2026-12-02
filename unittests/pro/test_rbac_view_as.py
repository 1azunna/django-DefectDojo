"""
RBAC R5b, View As User (P4 4.5; dojo/pro/rbac/view_as.py): a superuser browses as another user, read-only, for at most
an hour, audited. Start and Stop rules, the one-hour cap (the session's start time moved back, no clock patch), identity
(every check and list is the target's), every write refused (a representative set, then every registered URL pattern
with POST, PUT, PATCH and DELETE under a query capture), GET handlers with side effects refused, Celery publishing
refused, the user's own credential pages refused, the banner, the audit, logout and session restore, finding images
shown without a file access token, and the write guard's statement lexer. RBAC mode only: with it off nothing starts
and leftover state is dropped.
"""
import io
import re
import time
from unittest import TestCase, mock

from django.conf import settings
from django.contrib.auth.models import AnonymousUser, Permission
from django.core.files.base import ContentFile
from django.db import connection, reset_queries
from django.template import Context, Template
from django.test import Client, RequestFactory, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import Resolver404, URLPattern, URLResolver, get_resolver, resolve, reverse
from django.urls.resolvers import RoutePattern
from django.utils import timezone
from PIL import Image as PILImage
from rest_framework.authtoken.models import Token

from dojo.celery import app
from dojo.models import (
    Dojo_User,
    Engagement,
    FileAccessToken,
    FileUpload,
    Finding,
    Product,
    Product_Type,
    Test,
    Test_Type,
)
from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.identity.constants import CHALLENGE, SESSION_STATE
from dojo.pro.identity.models import ServiceUser
from dojo.pro.rbac import view_as
from dojo.pro.rbac.models import Product_Member
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.query_counts import PinnedMfaClockMixin, PinnedRulesListenerMixin
from unittests.pro.rbac_world import RbacShadowMixin, mark_switched_over, role
from unittests.pro.test_identity_mfa import MFAWorld

WRITES = re.compile(r"\b(INSERT\s+INTO|UPDATE\s+\"|DELETE\s+FROM|TRUNCATE)\b", re.IGNORECASE)
AUDIT_TABLES = ("pro_diagnostics_diagnosticevent", "django_session")
UNSAFE = ("post", "put", "patch", "delete")
PROFILE_URL = "/api/v2/user_profile/"


def writes(queries):
    """Data-changing statements other than the audit's own row and the superuser's session."""
    statements = [q["sql"] or "" for q in queries]
    return [sql for sql in statements if WRITES.search(sql) and not any(t in sql for t in AUDIT_TABLES)]


def events(operation):
    return DiagnosticEvent.objects.filter(operation=operation).order_by("pk")


class ViewAsMixin(RbacShadowMixin):

    """RBAC on (the shadow installed, as ready() does) and View As's Celery guard and banner installed."""

    def setUp(self):
        super().setUp()
        if not view_as.is_installed():
            view_as.install()
            self.addCleanup(view_as.uninstall)
        self.client.force_login(self.admin)

    def start(self, target=None):
        return self.client.post(reverse("pro_view_as_start", args=((target or self.target).pk,)))

    def state(self):
        return self.client.session.get(view_as.SESSION_KEY)

    def age(self, seconds):
        """Moves this session's View As start back by ``seconds`` (the server clock is not patched)."""
        session = self.client.session
        state = session[view_as.SESSION_KEY]
        state["started"] -= seconds
        session[view_as.SESSION_KEY] = state
        session.save()

    def profile_username(self, client=None):
        return (client or self.client).get(PROFILE_URL).json()["user"]["username"]


class ViewAsWorld(DojoTestCase):

    """
    admin and admin2 superusers; target: Writer on asset A1 only; other: Writer on asset B1 only; disabled (inactive);
    service (a service user); staff (is_staff, no role). One finding on each asset.
    """

    @classmethod
    def setUpTestData(cls):
        mark_switched_over()
        cls.admin = Dojo_User.objects.create(username="r5b-admin", is_superuser=True, is_staff=True)
        cls.admin2 = Dojo_User.objects.create(username="r5b-admin2", is_superuser=True, is_staff=True)
        cls.target = Dojo_User.objects.create(username="r5b-target", last_login=None)
        cls.target.set_password("target-password-r5b")
        cls.target.save()
        cls.other = Dojo_User.objects.create(username="r5b-other")
        cls.disabled = Dojo_User.objects.create(username="r5b-disabled", is_active=False)
        cls.service = Dojo_User.objects.create(username="r5b-service")
        ServiceUser.objects.create(user=cls.service, label="r5b service")
        cls.staff = Dojo_User.objects.create(username="r5b-staff", is_staff=True)
        pt = Product_Type.objects.create(name="r5b Org")
        cls.a1 = Product.objects.create(name="r5b Asset A1", prod_type=pt, description="a1")
        cls.b1 = Product.objects.create(name="r5b Asset B1", prod_type=pt, description="b1")
        Product_Member.objects.create(product=cls.a1, user=cls.target, role=role("Writer"))
        Product_Member.objects.create(product=cls.b1, user=cls.other, role=role("Writer"))
        test_type = Test_Type.objects.get_or_create(name="r5b scan")[0]
        cls.findings = {}
        for product in (cls.a1, cls.b1):
            engagement = Engagement.objects.create(name=f"{product.name} eng", product=product,
                                                   target_start="2026-01-01", target_end="2026-12-31")
            test = Test.objects.create(engagement=engagement, test_type=test_type, target_start=timezone.now(),
                                       target_end=timezone.now())
            cls.findings[product.pk] = Finding.objects.create(
                title=f"{product.name} finding", test=test, severity="High", reporter=cls.admin)
        cls.token = Token.objects.create(user=cls.target)


@override_settings(PRO_RBAC_ENABLED=True)
class ViewAsStartStopTest(ViewAsMixin, ViewAsWorld):

    def test_only_a_superuser_starts_and_never_as_a_superuser_a_disabled_or_a_service_user(self):
        for user in (self.target, self.staff):
            client = Client()
            client.force_login(user)
            response = client.post(reverse("pro_view_as_start", args=(self.other.pk,)))
            self.assertEqual(404, response.status_code, user.username)
            self.assertIsNone(client.session.get(view_as.SESSION_KEY))
        for target in (self.admin2, self.admin, self.disabled, self.service):
            response = self.start(target)
            self.assertRedirects(response, reverse("pro_user_access", args=(target.pk,)),
                                 fetch_redirect_response=False)
            self.assertIsNone(self.state(), target.username)
        self.assertEqual(404, self.client.post(reverse("pro_view_as_start", args=(999999,))).status_code)
        self.assertEqual(405, self.client.get(reverse("pro_view_as_start", args=(self.target.pk,))).status_code)
        self.assertFalse(events(view_as.OPERATION_START).exists())

    def test_start_and_stop_change_the_session_key_and_are_audited_by_id(self):
        key = self.client.session.session_key
        response = self.start()
        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        state = self.state()
        self.assertEqual((self.admin.pk, self.target.pk), (state["by"], state["target"]))
        started_key = self.client.session.session_key
        self.assertNotEqual(key, started_key)
        self.assertEqual(self.target.username, self.profile_username())
        # Starting again while viewing as someone is a write: refused
        self.start(self.other)
        self.assertEqual(self.target.pk, self.state()["target"])

        response = self.client.post(reverse("pro_view_as_stop"))
        self.assertRedirects(response, reverse("pro_user_access", args=(self.target.pk,)),
                             fetch_redirect_response=False)
        self.assertIsNone(self.state())
        self.assertNotEqual(started_key, self.client.session.session_key)
        self.assertEqual(self.admin.username, self.profile_username())
        # The superuser's own session is back: writes run again
        self.assertEqual(201, self.client.post("/api/v2/product_types/", {"name": "r5b after stop"}).status_code)

        start, stop = events(view_as.OPERATION_START).get(), events(view_as.OPERATION_STOP).get()
        for event in (start, stop):
            self.assertEqual(self.admin.pk, event.actor_id)
            self.assertEqual(self.target.pk, event.detail["target_id"])
            self.assertEqual(state["id"], event.correlation_id)
            self.assertNotIn(self.target.username, event.summary + str(event.detail))
            self.assertNotIn(self.admin.username, event.summary + str(event.detail))
        self.assertEqual("stopped", stop.detail["reason"])
        self.assertEqual(state["started"] + view_as.MAX_SECONDS, start.detail["expires_at"])

    def test_the_target_signs_in_nowhere_and_keeps_its_credentials(self):
        before = Dojo_User.objects.values("last_login", "password").get(pk=self.target.pk)
        self.start()
        self.client.get("/")
        self.client.get(PROFILE_URL)
        self.client.post(reverse("pro_view_as_stop"))
        self.assertEqual(before, Dojo_User.objects.values("last_login", "password").get(pk=self.target.pk))
        self.assertEqual([self.token.key], list(Token.objects.filter(user=self.target).values_list("key", flat=True)))
        from django.contrib.sessions.models import Session  # noqa: PLC0415 -- test-local import

        for session in Session.objects.all():
            self.assertNotEqual(str(self.target.pk), session.get_decoded().get("_auth_user_id"))

    def test_one_hour_cap(self):
        self.start()
        self.age(view_as.MAX_SECONDS - 5)
        self.assertEqual(self.target.username, self.profile_username())
        self.age(5)
        self.assertEqual(self.admin.username, self.profile_username())
        self.assertIsNone(self.state())
        self.assertEqual("expired", events(view_as.OPERATION_STOP).get().detail["reason"])

    def test_a_write_sent_after_the_hour_is_refused_not_run_as_the_superuser(self):
        self.start()
        self.age(view_as.MAX_SECONDS)
        response = self.client.post("/api/v2/product_types/", {"name": "r5b late"})
        self.assertEqual(403, response.status_code)
        self.assertFalse(Product_Type.objects.filter(name="r5b late").exists())
        self.assertIsNone(self.state())
        self.assertEqual("expired", events(view_as.OPERATION_STOP).get().detail["reason"])

    def test_view_as_ends_when_either_user_no_longer_qualifies(self):
        for change in ({"is_superuser": True}, {"is_active": False}):
            self.start()
            Dojo_User.objects.filter(pk=self.target.pk).update(**change)
            self.assertEqual(self.admin.username, self.profile_username())
            self.assertIsNone(self.state())
            Dojo_User.objects.filter(pk=self.target.pk).update(is_superuser=False, is_active=True)
        self.start()
        Dojo_User.objects.filter(pk=self.admin.pk).update(is_superuser=False)
        self.client.get(PROFILE_URL)
        self.assertIsNone(self.state())
        self.assertEqual(["ended", "ended", "ended"],
                         [e.detail["reason"] for e in events(view_as.OPERATION_STOP)])

    def test_logout_ends_view_as_and_signs_the_superuser_out(self):
        self.start()
        response = self.client.get(reverse("logout"))
        self.assertRedirects(response, reverse("login"), fetch_redirect_response=False)
        self.assertIsNone(self.client.session.get("_auth_user_id"))
        self.assertEqual("logged_out", events(view_as.OPERATION_STOP).get().detail["reason"])
        self.assertIsNone(Dojo_User.objects.get(pk=self.target.pk).last_login)

    def test_api_token_requests_are_unaffected(self):
        self.start()
        token = Token.objects.create(user=self.admin)
        api = Client(HTTP_AUTHORIZATION=f"Token {token.key}")
        self.assertEqual(self.admin.username, self.profile_username(api))
        self.assertEqual(201, api.post("/api/v2/product_types/", {"name": "r5b by token"}).status_code)
        self.assertEqual(self.target.username, self.profile_username())


@override_settings(PRO_RBAC_ENABLED=True)
class ViewAsIdentityTest(ViewAsMixin, ViewAsWorld):

    def test_every_check_and_list_is_the_targets(self):
        a1_finding, b1_finding = self.findings[self.a1.pk], self.findings[self.b1.pk]
        self.assertEqual(200, self.client.get(reverse("view_product", args=(self.b1.pk,))).status_code)
        self.start()
        profile = self.client.get(PROFILE_URL).json()["user"]
        self.assertEqual((self.target.username, False, False),
                         (profile["username"], profile["is_superuser"], profile["is_staff"]))
        # Object checks, UI (OSS url permissions and views) and API
        self.assertEqual(200, self.client.get(reverse("view_product", args=(self.a1.pk,))).status_code)
        self.assertIn(self.client.get(reverse("view_product", args=(self.b1.pk,))).status_code, {400, 403, 404})
        self.assertEqual(200, self.client.get(f"/api/v2/findings/{a1_finding.pk}/").status_code)
        self.assertEqual(404, self.client.get(f"/api/v2/findings/{b1_finding.pk}/").status_code)
        # Lists
        ids = {row["id"] for row in self.client.get("/api/v2/findings/?limit=100").json()["results"]}
        self.assertEqual({a1_finding.pk}, ids)
        products = {row["id"] for row in self.client.get("/api/v2/products/?limit=100").json()["results"]}
        self.assertEqual({self.a1.pk}, products)
        # Superuser-only pages and template checks see the target
        response = self.client.get("/")
        self.assertEqual(self.target, response.context["user"])
        self.assertEqual(self.target, response.context["request"].user)
        self.assertEqual(self.admin, response.context["request"].pro_view_as.real)
        self.assertIn(self.client.get(reverse("pro_unowned_content")).status_code, {400, 403, 404})
        self.assertIn(self.client.get(reverse("system_settings")).status_code, {400, 403, 404})

    def test_off_mode_is_inert(self):
        with override_settings(PRO_RBAC_ENABLED=False):
            self.assertEqual(404, self.start().status_code)
            self.assertIsNone(self.state())
            access = self.client.get(reverse("pro_user_access", args=(self.target.pk,)))
            self.assertNotContains(access, "data-pro-view-as-start")
        # State left from an RBAC-on session is dropped and the request runs as the superuser
        self.start()
        with override_settings(PRO_RBAC_ENABLED=False):
            self.assertEqual(self.admin.username, self.profile_username())
            self.assertIsNone(self.state())
        self.assertEqual("ended", events(view_as.OPERATION_STOP).get().detail["reason"])

    def test_access_page_no_longer_offers_view_as(self):
        # Owner decision 2026-12-02: View As starts from the OSS user page, as in Pro (ViewAsUserPageTest)
        page = reverse("pro_user_access", args=(self.target.pk,))
        self.assertEqual(200, self.client.get(page).status_code)
        self.assertNotContains(self.client.get(page), reverse("pro_view_as_start", args=(self.target.pk,)))
        for user in (self.target, self.admin2, self.disabled, self.service):
            self.assertNotContains(self.client.get(reverse("pro_user_access", args=(user.pk,))),
                                   "data-pro-view-as-start")
        self.assertNotContains(self.client.get(reverse("pro_my_access")), "data-pro-view-as-start")
        self.start()
        self.assertNotContains(self.client.get(reverse("pro_my_access")), "data-pro-view-as-start")

    def test_banner_and_stop_on_every_page_while_active(self):
        self.assertNotContains(self.client.get("/"), view_as.BANNER_SOURCE)
        self.start()
        for path in ("/", reverse("view_product", args=(self.a1.pk,)), reverse("pro_my_access")):
            response = self.client.get(path)
            banners = response.context["shell"]["banners"]
            self.assertEqual([view_as.BANNER_SOURCE], [b["source"] for b in banners], path)
            self.assertIn(self.target.username, banners[0]["message"])
            self.assertIn("Read-only", banners[0]["message"])
            self.assertContains(response, f'data-source="{view_as.BANNER_SOURCE}"')
            self.assertEqual(reverse("pro_view_as_stop"), response.context["shell"]["client"]["viewAs"]["stopUrl"])
            self.assertIn("no-store", response["Cache-Control"])


# The one line dojo/templates/dojo/view_user.html carries (owner approval 2026-12-02)
VIEW_AS_LINE = '{% include "pro/rbac/_view_as_menu_item.html" with target=user %}{# Pro: View As (R5b) #}'
START_FORM = re.compile(r'<form method="post" action="(?P<action>[^"]+)"[^>]*data-pro-view-as-start>\s*'
                        r'<input type="hidden" name="csrfmiddlewaretoken" value="(?P<token>[^"]+)">')


def render_view_as_line(viewer, target):
    """The OSS user page's `Pro:` line on its own, for ``viewer`` looking at ``target``."""
    request = RequestFactory().get("/")
    request.user = viewer
    return Template(VIEW_AS_LINE).render(Context({"request": request, "user": target}))


@override_settings(PRO_RBAC_ENABLED=True)
class ViewAsUserPageTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ViewAsMixin, ViewAsWorld):

    """
    Owner decision 2026-12-02: the View As button is on the OSS user page (one `Pro:` line in view_user.html), shown
    only where a start would be allowed: a superuser, RBAC mode, another user who may be viewed as.
    """

    def user_page(self, user, client=None):
        response = (client or self.client).get(reverse("view_user", args=(user.pk,)))
        self.assertEqual(200, response.status_code, user.username)
        return response

    def test_user_page_offers_view_as_only_where_it_can_start(self):
        start = reverse("pro_view_as_start", args=(self.target.pk,))
        page = self.user_page(self.target)
        self.assertContains(page, "data-pro-view-as-start", count=1)
        self.assertEqual(start, START_FORM.search(page.content.decode())["action"])
        self.assertContains(page, "View As")
        # Never for the superuser's own page, another superuser, a disabled user or a service user
        for user in (self.admin, self.admin2, self.disabled, self.service):
            with self.subTest(target=user.username):
                self.assertNotContains(self.user_page(user), "data-pro-view-as-start")
        # A non-superuser allowed to open user pages never sees it
        self.staff.user_permissions.add(Permission.objects.get(content_type__app_label="auth", codename="view_user"))
        staff = Client()
        staff.force_login(self.staff)
        page = self.user_page(self.target, staff)
        self.assertNotContains(page, "data-pro-view-as-start")
        self.assertNotContains(page, start)
        # Nor while this session is already viewing as someone
        self.start(self.other)
        self.assertNotIn(start, self.client.get(reverse("view_user", args=(self.target.pk,))).content.decode())

    def test_the_button_posts_to_the_start_route_with_csrf(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.admin)
        form = START_FORM.search(self.user_page(self.target, client).content.decode())
        self.assertIsNotNone(form)
        self.assertEqual(403, client.post(form["action"]).status_code)  # no CSRF token
        self.assertIsNone(client.session.get(view_as.SESSION_KEY))
        response = client.post(form["action"], {"csrfmiddlewaretoken": form["token"]})
        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        self.assertEqual(self.target.pk, client.session[view_as.SESSION_KEY]["target"])

    def test_rbac_off_the_user_page_has_no_button(self):
        with override_settings(PRO_RBAC_ENABLED=False):
            page = self.user_page(self.target)
            self.assertNotContains(page, "data-pro-view-as-start")
            self.assertNotContains(page, reverse("pro_view_as_start", args=(self.target.pk,)))

    def test_not_eligible_the_line_renders_nothing_and_runs_no_query(self):
        with self.assertNumQueries(0):
            self.assertEqual("", render_view_as_line(self.staff, self.target).strip())
            self.assertEqual("", render_view_as_line(AnonymousUser(), self.target).strip())
        with override_settings(PRO_RBAC_ENABLED=False), self.assertNumQueries(0):
            self.assertEqual("", render_view_as_line(self.admin, self.target).strip())
        for target in (self.admin, self.admin2, self.disabled, self.service):
            with self.subTest(target=target.username):
                self.assertEqual("", render_view_as_line(self.admin, target).strip())
        self.assertIn("data-pro-view-as-start", render_view_as_line(self.admin, self.target))

    def test_a_request_without_a_user_renders_nothing(self):
        request = RequestFactory().get("/")  # no AuthenticationMiddleware ran: the request has no user
        with self.assertNumQueries(0):
            try:
                rendered = Template(VIEW_AS_LINE).render(Context({"request": request, "user": self.target}))
            except AttributeError as exc:
                self.fail(f"the View As line needs request.user: {exc}")
        self.assertEqual("", rendered.strip())


@override_settings(PRO_RBAC_ENABLED=True, ROOT_URLCONF="unittests.pro.view_as_urls")
class ViewAsReadOnlyTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ViewAsMixin, ViewAsWorld):

    def test_representative_writes_are_refused_and_audited(self):
        finding = self.findings[self.a1.pk]
        title = finding.title
        self.start()
        requests = [
            ("post", reverse("edit_product", args=(self.a1.pk,)), {"name": "renamed", "description": "x"}, 302),
            ("post", reverse("close_finding", args=(finding.pk,)), {"close_reason": "x"}, 302),
            ("patch", f"/api/v2/findings/{finding.pk}/", {"title": "renamed"}, 403),
            ("delete", f"/api/v2/findings/{finding.pk}/", None, 403),
            ("post", "/api/v2/product_types/", {"name": "r5b new"}, 403),
            ("post", reverse("pro_shell_prefs"), {"theme": "dark"}, 403),
            ("post", "/mcp", {}, 403),
            ("post", reverse("api_v2_key"), {"id": self.target.pk}, 302),
            ("post", reverse("change_password"), {"new_password": "x"}, 302),
            ("post", reverse("pro_view_as_start", args=(self.other.pk,)), {}, 302),
        ]
        for method, path, data, status in requests:
            with self.subTest(path=path, method=method), CaptureQueriesContext(connection) as queries:
                response = getattr(self.client, method)(path, data, content_type="application/json") \
                    if method in {"patch", "delete"} or path.startswith(("/api/v", "/mcp", "/shell/")) \
                    else getattr(self.client, method)(path, data)
                self.assertEqual(status, response.status_code)
                self.assertEqual([], writes(queries.captured_queries))
        self.assertEqual("r5b Asset A1", Product.objects.get(pk=self.a1.pk).name)
        finding.refresh_from_db()
        self.assertEqual((True, title), (finding.active, finding.title))
        self.assertFalse(Product_Type.objects.filter(name="r5b new").exists())
        self.assertEqual(self.target.pk, self.state()["target"])
        refused = list(events(view_as.OPERATION_REFUSED))
        self.assertEqual(len(requests), len(refused))
        self.assertEqual([path for _m, path, _d, _s in requests], [e.detail["path"] for e in refused])
        for event in refused:
            self.assertEqual((self.admin.pk, self.target.pk), (event.actor_id, event.detail["target_id"]))
        page = self.client.post(reverse("edit_product", args=(self.a1.pk,)), {"name": "renamed"}, follow=True)
        self.assertContains(page, "View As is read-only: nothing was saved.")

    def test_a_get_that_writes_is_refused_and_nothing_is_written(self):
        finding = self.findings[self.a1.pk]
        self.assertEqual(200, self.client.get(reverse("view_as_test_write", args=(finding.pk,))).status_code)
        Finding.objects.filter(pk=finding.pk).update(title="r5b Asset A1 finding")
        self.start()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("view_as_test_write", args=(finding.pk,)))
        self.assertEqual(403, response.status_code)
        self.assertContains(response, "data-pro-view-as-stop", status_code=403)
        self.assertEqual([], writes(queries.captured_queries))
        self.assertEqual("r5b Asset A1 finding", Finding.objects.get(pk=finding.pk).title)
        event = events(view_as.OPERATION_REFUSED).get()
        self.assertEqual(("GET", "UPDATE dojo_finding"), (event.detail["method"], event.detail["statement"]))
        # A handler that swallows the refusal keeps its answer; still nothing is written, and it is audited
        response = self.client.get(reverse("view_as_test_swallow", args=(finding.pk,)))
        self.assertEqual((200, b"swallowed"), (response.status_code, response.content))
        self.assertEqual("r5b Asset A1 finding", Finding.objects.get(pk=finding.pk).title)
        self.assertEqual(2, events(view_as.OPERATION_REFUSED).count())

    def test_a_parenthesised_data_modifying_with_is_refused(self):
        """A raw cursor sends ``(WITH w AS (UPDATE ...) SELECT ...)``: refused, and the finding keeps its title."""
        finding = self.findings[self.a1.pk]
        title = finding.title
        self.start()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("view_as_test_raw", args=(finding.pk,)))
        self.assertEqual(403, response.status_code)
        self.assertEqual(title, Finding.objects.get(pk=finding.pk).title)
        self.assertEqual([], writes(queries.captured_queries))
        self.assertEqual("UPDATE dojo_finding", events(view_as.OPERATION_REFUSED).get().detail["statement"])

    def test_ad_hoc_finding_get_creates_no_engagement(self):
        """OSS ad_hoc_finding creates an "Ad Hoc Engagement" on GET: refused, and nothing is created."""
        before = Engagement.objects.filter(product=self.a1).count()
        self.start()
        response = self.client.get(reverse("ad_hoc_finding", args=(self.a1.pk,)))
        self.assertEqual(403, response.status_code)
        self.assertEqual(before, Engagement.objects.filter(product=self.a1).count())
        self.assertEqual("INSERT dojo_engagement", events(view_as.OPERATION_REFUSED).get().detail["statement"])

    def test_a_streamed_body_stays_under_the_guard(self):
        finding = self.findings[self.a1.pk]
        title = finding.title
        self.start()
        response = self.client.get(reverse("view_as_test_stream", args=(finding.pk,)))
        self.assertEqual(b"first\n", b"".join(response.streaming_content))
        self.assertEqual(title, Finding.objects.get(pk=finding.pk).title)
        self.assertEqual("UPDATE dojo_finding", events(view_as.OPERATION_REFUSED).get().detail["statement"])

    def test_a_get_that_queues_a_task_is_refused_and_nothing_is_published(self):
        with mock.patch.object(app.amqp, "send_task_message") as publish:
            self.assertEqual(b"queued", self.client.get(reverse("view_as_test_queue")).content)
            self.assertEqual(1, publish.call_count)
            self.start()
            response = self.client.get(reverse("view_as_test_queue"))
            self.assertEqual(403, response.status_code)
            self.assertEqual(1, publish.call_count)
        self.assertEqual("TASK dojo.tasks.clear_sessions", events(view_as.OPERATION_REFUSED).get().detail["statement"])

    def test_the_users_own_credentials_are_never_shown(self):
        self.start()
        for name in ("api_v2_key", "pro_mfa_settings", "pro_mcp_my_clients", "change_password"):
            response = self.client.get(reverse(name))
            self.assertContains(response, "data-pro-view-as-stop", status_code=403)  # the page, with Stop
            self.assertNotContains(response, self.token.key, status_code=403)
        self.assertEqual([self.token.key], list(Token.objects.filter(user=self.target).values_list("key", flat=True)))
        self.assertEqual(["credentials"] * 4, [e.detail["statement"] for e in events(view_as.OPERATION_REFUSED)])

    def test_mfa_challenged_superuser_cannot_start(self):
        MFAWorld.enrol(self.admin)
        session = self.client.session
        session[SESSION_STATE] = CHALLENGE
        session.save()
        self.start()
        self.assertIsNone(self.state())


# ---------- every registered URL pattern ----------

_CONVERTER = re.compile(r"<(?:(\w+):)?(\w+)>")
_NAMED = re.compile(r"\(\?P<(\w+)>((?:[^()]|\([^()]*\))*)\)")
_GROUP = re.compile(r"\((?!\?)((?:[^()]|\([^()]*\))*)\)")
_OPTIONAL = re.compile(r"\(\?:[^()]*\)\?")
# A URL argument's name -> the fixture it names (the first match wins); any other number is 1
_ID_NAMES = (("fid finding", "finding"), ("eid engagement eng", "engagement"), ("tid test", "test"),
             ("ptid product_type prod_type organization", "product_type"), ("pid product asset", "product"),
             ("uid user", "user"))


def _number(name, ids):
    lowered = name.lower()
    for words, key in _ID_NAMES:
        if key in ids and any(word in lowered for word in words.split()):
            return str(ids[key])
    return "1"


def _fill(pattern, ids):
    text = str(pattern)
    if isinstance(pattern, RoutePattern):  # path()
        return _CONVERTER.sub(lambda m: _number(m.group(2), ids) if m.group(1) == "int" else "x", text)

    def named(match):
        name, body = match.groups()
        if name == "format":
            return "json"
        numeric = "\\d" in body or "0-9" in body or body in {"[^/.]+", "[^/]+"}
        return _number(name, ids) if numeric and "a-z" not in body else "x"

    text = _OPTIONAL.sub("", text)
    text = _NAMED.sub(named, text)
    text = _GROUP.sub("x", text)
    text = text.replace("^", "").replace("$", "").replace("\\A", "").replace("\\Z", "")
    text = re.sub(r"(.)\?", r"\1", text)
    return text.replace("\\.", ".").replace("\\-", "-").replace("\\/", "/")


def url_paths(ids=None, patterns=None, prefix=""):
    """One concrete path per registered URL pattern (include()s walked), with its name; ``ids`` fill known arguments."""
    for entry in patterns if patterns is not None else get_resolver().url_patterns:
        if isinstance(entry, URLResolver):
            yield from url_paths(ids, entry.url_patterns, prefix + _fill(entry.pattern, ids or {}))
        elif isinstance(entry, URLPattern):
            yield "/" + (prefix + _fill(entry.pattern, ids or {})).lstrip("/"), entry.name


@override_settings(PRO_RBAC_ENABLED=True)
class ViewAsUrlSweepTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ViewAsMixin, ViewAsWorld):

    def test_every_url_pattern_refuses_every_unsafe_method_and_writes_nothing(self):
        paths = sorted({(path, name) for path, name in url_paths()
                        if name not in {"logout", "pro_view_as_stop"}})
        self.assertGreater(len(paths), 1000)
        unresolved = []
        for path, name in paths:
            try:
                resolve(path)
            except Resolver404:
                unresolved.append(name)
        # A pattern whose segments only take fixed words or token formats gets no concrete path here; it is
        # still sent (the middleware refuses before the URL is resolved)
        self.assertLess(len(unresolved), 10, unresolved)
        self.start()
        refused_before = events(view_as.OPERATION_REFUSED).count()
        failures = []
        started = time.monotonic()
        for path, name in paths:
            for method in UNSAFE:
                reset_queries()  # thousands of requests: keep the connection's query log under its limit
                with CaptureQueriesContext(connection) as queries:
                    response = getattr(self.client, method)(path)
                self.client.cookies.pop("messages", None)  # one refusal message each; never read here
                written = writes(queries.captured_queries)
                if response.status_code not in {302, 403} or written:
                    failures.append((method.upper(), path, name, response.status_code, written[:1]))
        self.assertEqual([], failures)
        self.assertEqual(len(paths) * len(UNSAFE), events(view_as.OPERATION_REFUSED).count() - refused_before)
        self.assertEqual(self.target.pk, self.state()["target"])
        self.assertLess(time.monotonic() - started, 600)

    def test_every_url_pattern_answers_a_get_without_writing(self):
        """GET handlers with side effects (found by this sweep: ad_hoc_finding's Ad Hoc engagement) are refused."""
        finding = self.findings[self.a1.pk]
        ids = {"finding": finding.pk, "test": finding.test_id, "engagement": finding.test.engagement_id,
               "product": self.a1.pk, "product_type": self.a1.prod_type_id, "user": self.target.pk}
        paths = sorted({(path, name) for path, name in url_paths(ids) if name not in {"logout", "pro_view_as_stop"}})
        self.client = Client(raise_request_exception=False)  # some OSS GETs answer 500 for any user; not ours
        self.client.force_login(self.admin)
        self.start()
        failures = []
        for path, name in paths:
            reset_queries()
            with CaptureQueriesContext(connection) as queries:
                self.client.get(path)
            self.client.cookies.pop("messages", None)
            if written := writes(queries.captured_queries):
                failures.append((path, name, written[:1]))
        self.assertEqual([], failures)
        self.assertEqual(self.target.pk, self.state()["target"])
        refused = {event.detail["path"]: event.detail["statement"] for event in events(view_as.OPERATION_REFUSED)}
        self.assertEqual("INSERT dojo_engagement", refused[reverse("ad_hoc_finding", args=(self.a1.pk,))])

    def test_logout_and_stop_are_the_only_unsafe_requests_that_pass(self):
        self.start()
        self.assertEqual(302, self.client.post(reverse("pro_view_as_stop")).status_code)
        self.assertIsNone(self.state())
        self.start()
        self.assertEqual(302, self.client.post(reverse("logout")).status_code)
        self.assertIsNone(self.client.session.get("_auth_user_id"))
        self.assertEqual(["stopped", "logged_out"], [e.detail["reason"] for e in events(view_as.OPERATION_STOP)])
        self.assertEqual(settings.SESSION_ENGINE, "django.contrib.sessions.backends.db")


# ---------- finding images ----------

def _png():
    buffer = io.BytesIO()
    PILImage.new("RGB", (2, 2), "red").save(buffer, "PNG")
    return buffer.getvalue()


PNG = _png()


@override_settings(PRO_RBAC_ENABLED=True)
class ViewAsFileImagesTest(PinnedRulesListenerMixin, PinnedMfaClockMixin, ViewAsMixin, ViewAsWorld):

    """
    OSS ``pic_token`` writes a FileAccessToken per image while a report renders (and ``download_finding_pic`` deletes
    it): while viewing as someone the image is linked through ``access_file`` instead, which checks the target's
    permission when it is fetched, and only for an owner the target may view.
    """

    def setUp(self):
        super().setUp()
        self.images = {}
        for product in (self.a1, self.b1):
            image = FileUpload.objects.create(title=f"r5b {product.name} image",
                                              file=ContentFile(PNG, name="r5b-image.png"))
            self.addCleanup(image.file.delete, save=False)
            self.findings[product.pk].files.add(image)
            self.images[product.pk] = image

    def report(self, product):
        test = self.findings[product.pk].test
        return reverse("test_report", args=(test.pk,)) + "?_generate=1&report_type=HTML&include_finding_images=1"

    def access_url(self, product):
        return reverse("access_file", args=(self.images[product.pk].pk, self.findings[product.pk].pk, "Finding"))

    def test_a_report_with_images_renders_without_a_token(self):
        self.start()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(self.report(self.a1))
        self.assertEqual(200, response.status_code)
        self.assertEqual([], writes(queries.captured_queries))
        self.assertFalse(FileAccessToken.objects.exists())
        self.assertContains(response, f'src="{self.access_url(self.a1)}"')
        self.assertNotContains(response, "/finding/image/")
        self.assertFalse(events(view_as.OPERATION_REFUSED).exists())
        # The link answers for the target, and writes nothing either
        with CaptureQueriesContext(connection) as queries:
            image = self.client.get(self.access_url(self.a1))
        self.assertEqual(200, image.status_code)
        self.assertEqual(PNG, b"".join(image.streaming_content))
        self.assertEqual([], writes(queries.captured_queries))

    def test_the_targets_unauthorized_finding_and_its_image_stay_hidden(self):
        self.start()
        self.assertIn(self.client.get(self.report(self.b1)).status_code, {400, 403, 404})
        self.assertIn(self.client.get(self.access_url(self.b1)).status_code, {400, 403, 404})
        self.assertIn(self.client.get(reverse("view_finding", args=(self.findings[self.b1.pk].pk,))).status_code,
                      {400, 403, 404})
        # The tag itself, for an image only on an asset the target cannot see: no link and no token
        template = Template("{% load display_tags %}[{% pic_token image 'original' %}]")
        session = view_as.Session(self.admin, self.target, {})
        with view_as.read_only(session):
            rendered = template.render(Context({"user_id": self.target.pk, "image": self.images[self.b1.pk]}))
        self.assertEqual("[]", rendered)
        self.assertEqual([], session.refused)
        self.assertFalse(FileAccessToken.objects.exists())
        # An image on both assets is linked through the one the target may view
        shared = self.images[self.b1.pk]
        self.findings[self.a1.pk].files.add(shared)
        with view_as.read_only(session):
            rendered = template.render(Context({"user_id": self.target.pk, "image": shared}))
        self.assertEqual(f"[{reverse('access_file', args=(shared.pk, self.findings[self.a1.pk].pk, 'Finding'))}]",
                         rendered)

    def test_a_finding_page_with_an_image_renders_without_writing(self):
        self.start()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("view_finding", args=(self.findings[self.a1.pk].pk,)))
        self.assertEqual(200, response.status_code)
        self.assertEqual([], writes(queries.captured_queries))
        self.assertContains(response, self.access_url(self.a1))
        self.assertFalse(FileAccessToken.objects.exists())

    def test_download_finding_pic_stays_refused_and_keeps_its_token(self):
        token = FileAccessToken.objects.create(user=self.target, file=self.images[self.a1.pk], size="original")
        # OSS turns the refused DELETE into PermissionDenied; its error pages then fail in the broken transaction
        # (Django reports that to the test client), and the middleware answers with the refusal page
        self.client = Client(raise_request_exception=False)
        self.client.force_login(self.admin)
        self.start()
        with CaptureQueriesContext(connection) as queries:
            response = self.client.get(reverse("download_finding_pic", args=(token.token,)))
        self.assertContains(response, "data-pro-view-as-stop", status_code=403)
        self.assertEqual([], writes(queries.captured_queries))
        self.assertTrue(FileAccessToken.objects.filter(pk=token.pk).exists())
        self.assertEqual("DELETE dojo_fileaccesstoken", events(view_as.OPERATION_REFUSED).get().detail["statement"])

    def test_without_view_as_reports_still_use_a_token(self):
        response = self.client.get(self.report(self.b1))
        self.assertEqual(200, response.status_code)
        token = FileAccessToken.objects.get()
        self.assertEqual((self.admin.pk, self.images[self.b1.pk].pk), (token.user_id, token.file_id))
        self.assertContains(response, reverse("download_finding_pic", args=(token.token,)))
        self.assertEqual(200, self.client.get(reverse("download_finding_pic", args=(token.token,))).status_code)
        self.assertFalse(FileAccessToken.objects.exists())


# ---------- the statement lexer ----------

class WriteStatementTest(TestCase):

    def test_writes_are_named_whatever_precedes_them(self):
        cases = {
            "INSERT INTO dojo_finding (title) VALUES (%s)": "INSERT dojo_finding",
            'UPDATE "dojo_finding" SET "title" = %s': "UPDATE dojo_finding",
            "  -- a comment\n /* another */ DELETE FROM dojo_test": "DELETE dojo_test",
            "(WITH w AS (INSERT INTO t (a) VALUES (1) RETURNING 1) SELECT * FROM w)": "INSERT t",
            "( /* c */ ( -- c\n WITH w AS (DELETE FROM t RETURNING 1) SELECT * FROM w))": "DELETE t",
            "WITH a AS (WITH b AS (UPDATE ONLY t AS x SET a = 1 RETURNING 1) SELECT * FROM b) SELECT * FROM a":
                "UPDATE t",
            "WITH w AS (MERGE INTO t USING s ON true WHEN MATCHED THEN DELETE) SELECT 1": "MERGE t",
            "WITH w AS (DELETE/**/FROM t RETURNING 1) SELECT * FROM w": "DELETE t",
            "SELECT 1; (INSERT INTO t VALUES (1))": "INSERT t",
            "/* ; */ INSERT INTO t VALUES (1)": "INSERT t",
            "EXPLAIN ANALYZE INSERT INTO t VALUES (1)": "INSERT t",
            "((TRUNCATE t))": "TRUNCATE t",
        }
        for sql, statement in cases.items():
            with self.subTest(sql=sql):
                self.assertEqual(statement, view_as.write_statement(sql))

    def test_an_unrecognised_leading_token_with_a_write_is_refused(self):
        for sql in ("*/ INSERT INTO t VALUES (1)", "1 WITH w AS (UPDATE t SET a = 1) SELECT 1",
                    "FOO w AS (DELETE FROM t) SELECT 1"):
            with self.subTest(sql=sql):
                self.assertIsNotNone(view_as.write_statement(sql))

    def test_reads_pass(self):
        for sql in ('SELECT "dojo_finding"."id" FROM "dojo_finding" WHERE "dojo_finding"."title" = %s',
                    "(SELECT 1) UNION (SELECT 2)", "WITH w AS (SELECT 1) SELECT * FROM w", "SAVEPOINT s1",
                    "RELEASE SAVEPOINT s1", "SET TIME ZONE 'UTC'", "SHOW server_version", "", "  ( "):
            with self.subTest(sql=sql):
                self.assertIsNone(view_as.write_statement(sql))
