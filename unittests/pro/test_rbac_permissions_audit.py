"""
RBAC-native replay of the upstream permission audit (``unittests/test_permissions_audit.py``; R1b review follow-up).

Under the R1b triage (rbac.md §4.2) the upstream audit, run with RBAC on, never reached its guards: its fixtures grant
access through ``Product_Member`` rows that nothing backs at switch-over, so the switch-over prunes them and every user
is denied before the guard runs. Here every upstream class is replayed, test for test and unchanged, on an instance
that is already switched over, with its memberships rebuilt after the switch-over through the R3a services
(``member_services.add_membership``): each upstream Owner membership becomes a **Maintainer** one (so no grant here
needs the Owner role), Writer and Reader stay, and access is confined to the products the fixture named (product A;
product B is never granted). So each cross-product, cross-engagement, IDOR and BFLA case asks a user who may act on A
to act on B's object and must be denied by the guard itself, and each allowed case must succeed for its role.

Adaptations, each the RBAC equivalent of the upstream intent (the test bodies are upstream's):
- ``LegacyAuthMirrorMixin`` writes ``authorized_users`` in ``setUp``; RBAC never reads it, and while RBAC is on the
  list is the mirror's alone, so the write runs inside ``mirror.mirroring()`` and grants nothing.
- ``TestRelatedObjectPermissions`` skips its Reader tests under legacy authorization (OSS has no roles); they assert
  RBAC role semantics, so they run here.
- File uploads (the ``files`` API actions and ``manage_files``) need Product_Tracking_Files_Add (2603). Pro's built-in
  Writer set (identity.md, captured from the Pro demo) does not hold it; Maintainer does. So the user an allowed upload
  test names is a Maintainer on product A for that test (``_raise_to_maintainer``), and
  ``test_writer_cannot_upload_files`` asserts the Writer is refused. ``_authorize_reader_user`` (upstream: make the
  Reader a full OSS member) is used only by upload tests, so it too gives Maintainer.
- ``test_non_member_cannot_see_finding_at_all_legacy`` asserts that a Reader is a non-member (legacy only). Under RBAC
  the Reader sees the finding without its accepted risks (the serializer gates them on Finding edit), and a user with
  no membership gets a 404; the override asserts both.
"""
from django.urls import reverse

from dojo.models import Dojo_User
from dojo.pro.rbac import member_services, mirror, shadow
from dojo.pro.rbac.models import Product_Member, Product_Type_Member
from unittests import test_permissions_audit as upstream
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import mark_switched_over, role

# Upstream role -> the role the rebuilt membership gets (Writer / Maintainer at most).
ROLE_MAP = {"Owner": "Maintainer", "Maintainer": "Maintainer", "Writer": "Writer", "Reader": "Reader",
            "API_Importer": "API_Importer"}


def rebuild_memberships_after_switch_over():
    """Replace every membership the fixture wrote with one made through the R3a services, Owner -> Maintainer."""
    actor = Dojo_User.objects.create(username="r3audit-membership-admin", is_superuser=True, is_active=True)
    for model, parent_attr in ((Product_Member, "product"), (Product_Type_Member, "product_type")):
        rows = list(model.objects.select_related("role", parent_attr, "user"))
        model.objects.filter(pk__in=[row.pk for row in rows]).delete()
        for row in rows:
            member_services.add_membership(actor, model, getattr(row, parent_attr), row.user,
                                           role(ROLE_MAP[row.role.name]))
    actor.delete()


def _raise_to(product, user, role_name):
    admin = Dojo_User.objects.get_or_create(username=f"r3audit-admin-{user.pk}",
                                            defaults={"is_superuser": True, "is_active": True})[0]
    row = Product_Member.objects.get(product=product, user=user)
    member_services.change_membership_role(admin, row, role(role_name))


def _raise_to_maintainer(product, user):
    _raise_to(product, user, "Maintainer")


class RbacNativeMixin:

    @classmethod
    def setUpTestData(cls):
        mark_switched_over()
        super().setUpTestData()
        rebuild_memberships_after_switch_over()

    def setUp(self):
        if not shadow.is_installed():
            shadow.install()
            self.addCleanup(shadow.uninstall)
        with mirror.mirroring():
            super().setUp()


class RbacRiskAcceptanceExposure(RbacNativeMixin, upstream.TestRiskAcceptanceExposure):

    def test_non_member_cannot_see_finding_at_all_legacy(self):
        response = self._get_finding_as_user(self.reader_user)
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response.json()["accepted_risks"], [])
        stranger = Dojo_User.objects.create_user(username="r3audit-stranger", password="x", is_active=True)  # noqa: S106
        self.assertEqual(self._get_finding_as_user(stranger).status_code, 404)


class RbacMetadataBatchPermissions(RbacNativeMixin, upstream.TestMetadataBatchPermissions):
    pass


class RbacNoteRelationshipVerification(RbacNativeMixin, upstream.TestNoteRelationshipVerification):
    pass


class RbacBenchmarkIDOR(RbacNativeMixin, upstream.TestBenchmarkIDOR):
    pass


class RbacObjectProductParentCheck(RbacNativeMixin, upstream.TestObjectProductParentCheck):
    pass


class RbacRiskAcceptanceCrossEngagementIDOR(RbacNativeMixin, upstream.TestRiskAcceptanceCrossEngagementIDOR):
    pass


class RbacRiskAcceptanceRemoveFindingGuard(RbacNativeMixin, upstream.TestRiskAcceptanceRemoveFindingGuard):
    pass


class RbacEngagementPresetsCrossProductIDOR(RbacNativeMixin, upstream.TestEngagementPresetsCrossProductIDOR):

    def test_delete_preset_cross_product(self):
        # Since upstream 3.6.0 (#16974) the page needs Product delete on the URL's asset. Upstream reaches the scoped
        # lookup with a staff user (legacy authorization); under RBAC staff grants nothing, so the user holds Owner
        # (Product_Delete) on asset B and the preset of asset A must still be a 404 there.
        _raise_to(self.product_b, self.user, "Owner")
        super().test_delete_preset_cross_product()


class RbacQuestionnaireCrossEngagementIDOR(RbacNativeMixin, upstream.TestQuestionnaireCrossEngagementIDOR):
    pass


class RbacFindingTemplatesGlobalPermission(RbacNativeMixin, upstream.TestFindingTemplatesGlobalPermission):
    pass


class RbacJiraEpicBFLA(RbacNativeMixin, upstream.TestJiraEpicBFLA):
    pass


class RbacRelatedObjectPermissions(RbacNativeMixin, upstream.TestRelatedObjectPermissions):

    def setUp(self):
        # Upstream's setUp only skips the Reader tests under legacy authorization; RBAC has roles, so they run.
        if not shadow.is_installed():
            shadow.install()
            self.addCleanup(shadow.uninstall)
        DojoTestCase.setUp(self)

    def _authorize_reader_user(self):
        _raise_to_maintainer(self.product, self.reader_user)

    def _writer_upload(self, test_name):
        _raise_to_maintainer(self.product, self.writer_user)
        getattr(super(), test_name)()

    def test_engagement_files_post_writer_allowed(self):
        self._writer_upload("test_engagement_files_post_writer_allowed")

    def test_finding_files_post_writer_allowed(self):
        self._writer_upload("test_finding_files_post_writer_allowed")

    def test_test_files_post_writer_allowed(self):
        self._writer_upload("test_test_files_post_writer_allowed")

    def test_writer_cannot_upload_files(self):
        client = self._client_for_user(self.writer_user)
        for name, obj in (("engagement-files", self.engagement), ("finding-files", self.finding),
                          ("test-files", self.test)):
            with self.subTest(route=name):
                response = client.post(reverse(name, args=(obj.id,)), data={"title": "t"}, format="multipart")
                self.assertEqual(response.status_code, 403, response.content)


class RbacEngagementMovePermission(RbacNativeMixin, upstream.TestEngagementMovePermission):

    # Skipped upstream under legacy authorization only (EngagementForm under legacy semantics); run under RBAC.
    test_ui_move_to_authorized_product = upstream.TestEngagementMovePermission.test_ui_move_to_authorized_product \
        .__wrapped__


class RbacManageFilesScopedCleanup(RbacNativeMixin, upstream.TestManageFilesScopedCleanup):

    def test_post_leaves_files_of_other_objects_alone(self):
        _raise_to_maintainer(self.product, self.member)
        super().test_post_leaves_files_of_other_objects_alone()
