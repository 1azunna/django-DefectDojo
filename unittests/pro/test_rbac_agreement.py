"""
RBAC list/object agreement (R1a; build plan §4.3), table-driven over every registered ``get_authorized_*`` key: for
each user of the RBAC world and each permission tried, the rows a list returns are exactly the objects
``user_has_permission`` allows (on the object itself, or on the object OSS checks for it). A completeness check
compares the table with the registry, so a new upstream key fails this test until it has an RBAC implementation.
"""
from crum import impersonate
from django.test import override_settings

from dojo.authorization import authorization as oss_authorization
from dojo.authorization import query_filters
from dojo.authorization.roles_permissions import Permissions
from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.models import (
    App_Analysis,
    Dojo_User,
    DojoMeta,
    Endpoint,
    Endpoint_Status,
    Engagement_Presets,
    Finding,
    Finding_Group,
    JIRA_Issue,
    JIRA_Project,
    Language_Type,
    Languages,
    Product_API_Scan_Configuration,
    Product_Type,
    Risk_Acceptance,
    Test_Import,
    Tool_Configuration,
    Tool_Product_Settings,
    Tool_Type,
)
from dojo.pro.rbac.models import (
    Dojo_Group_Member,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
)
from dojo.vulnerability.models import FindingVulnerabilityReference, Vulnerability
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld

P = Permissions
PRODUCT_PERMS = (P.Product_View, P.Product_Edit, P.Product_Delete, P.Engagement_Edit, P.Import_Scan_Result)
FINDING_PERMS = (P.Finding_View, P.Finding_Edit, P.Finding_Delete, P.Note_Add, P.Product_View)
ACTIONS = ("view", "edit", "delete", "add", "import", "staff_only")


def can(user, obj, permission):
    return oss_authorization.user_has_permission(user, obj, permission)


# Endpoint rows (the legacy endpoint keys) can be created only with Locations off.
@override_settings(V3_FEATURE_LOCATIONS=False)
class AgreementTest(RbacShadowMixin, RbacWorld, DojoTestCase):

    @classmethod
    def setUpTestData(cls):
        cls.build_world("rba")
        tool_type = Tool_Type.objects.create(name="rba tool")
        tool_configuration = Tool_Configuration.objects.create(name="rba config", tool_type=tool_type)
        cls.objects = {name: [] for name in (
            "test_import", "risk_acceptance", "finding_group", "app_analysis", "dojo_meta", "language", "preset",
            "api_scan", "jira_project", "jira_issue", "tool_product", "location", "location_finding",
            "location_product", "endpoint", "endpoint_status", "vulnerability", "vulnerability_reference")}
        for i, product in enumerate(cls.products):
            engagement, test, finding = (cls.engagements[product.pk], cls.tests[product.pk],
                                         cls.findings[product.pk])
            o = cls.objects
            o["test_import"].append(Test_Import.objects.create(test=test, type="import"))
            risk_acceptance = Risk_Acceptance.objects.create(name=f"rba RA {i}", owner=cls.admin)
            engagement.risk_acceptance.add(risk_acceptance)
            o["risk_acceptance"].append(risk_acceptance)
            group = Finding_Group.objects.create(name=f"rba FG {i}", test=test, creator=cls.admin)
            o["finding_group"].append(group)
            o["app_analysis"].append(App_Analysis.objects.create(product=product, name=f"rba tech {i}",
                                                                 user=cls.admin))
            language_type, _ = Language_Type.objects.get_or_create(language="rba-lang")
            o["language"].append(Languages.objects.create(language=language_type, product=product))
            o["preset"].append(Engagement_Presets.objects.create(title=f"rba preset {i}", product=product,
                                                                 scope=""))
            o["api_scan"].append(Product_API_Scan_Configuration.objects.create(
                product=product, tool_configuration=tool_configuration))
            o["tool_product"].append(Tool_Product_Settings.objects.create(
                name=f"rba tps {i}", product=product, tool_configuration=tool_configuration))
            o["jira_project"].append(JIRA_Project.objects.create(product=product, project_key=f"RBA{i}"))
            o["jira_project"].append(JIRA_Project.objects.create(engagement=engagement, project_key=f"RBE{i}"))
            o["jira_issue"].append(JIRA_Issue.objects.create(finding_id=finding.id, jira_id=f"91{i}",
                                                             jira_key=f"RBA-{i}"))
            o["jira_issue"].append(JIRA_Issue.objects.create(engagement_id=engagement.id, jira_id=f"92{i}",
                                                             jira_key=f"RBE-{i}"))
            o["jira_issue"].append(JIRA_Issue.objects.create(finding_group_id=group.id, jira_id=f"93{i}",
                                                             jira_key=f"RBG-{i}"))
            endpoint = Endpoint.objects.create(product=product, host=f"rba{i}.example.com")
            o["endpoint"].append(endpoint)
            o["endpoint_status"].append(Endpoint_Status.objects.create(endpoint=endpoint, finding=finding))
            o["dojo_meta"].append(DojoMeta.objects.create(product=product, name="k", value="v"))
            o["dojo_meta"].append(DojoMeta.objects.create(finding=finding, name="k", value="v"))
            o["dojo_meta"].append(DojoMeta.objects.create(endpoint=endpoint, name="k", value="v"))
            location = Location.objects.create(location_type="url", location_value=f"https://rba{i}.example.com")
            o["location"].append(location)
            o["location_product"].append(LocationProductReference.objects.create(location=location, product=product,
                                                                                 status="Active"))
            o["location_finding"].append(LocationFindingReference.objects.create(location=location, finding=finding,
                                                                                 status="Active"))
            vulnerability = Vulnerability.objects.create(vulnerability_id=f"CVE-2099-9{i:04d}")
            o["vulnerability"].append(vulnerability)
            o["vulnerability_reference"].append(FindingVulnerabilityReference.objects.create(
                finding=finding, vulnerability=vulnerability, order=0))
        # Objects that belong to no product: a global role reaches them (the lists return every row to its holder),
        # membership roles do not. Added to the keys' object lists so the agreement test covers them.
        cls.productless = {
            "risk_acceptance": Risk_Acceptance.objects.create(name="rba RA orphan", owner=cls.admin),
            "location": Location.objects.create(location_type="url", location_value="https://rba-orphan.example.com"),
            "endpoint": Endpoint.objects.create(product=None, host="rba-orphan.example.com"),
        }
        for name, obj in cls.productless.items():
            cls.objects[name].append(obj)

    # key -> (objects, carrier: object -> what user_has_permission checks for it, permissions tried, call)
    def table(self):
        o = self.objects
        engagements, tests = list(self.engagements.values()), list(self.tests.values())
        findings = list(self.findings.values())

        def jira_carrier(issue):
            return issue.finding or issue.engagement or issue.finding_group

        def meta_carrier(meta):
            return meta.product or meta.finding or meta.endpoint

        same = lambda obj: obj  # noqa: E731
        key = "{}.get_authorized_{}".format
        return {
            key("product", "products"): (list(self.products), same, (*PRODUCT_PERMS, *ACTIONS),
                                         lambda p, u: get("product.get_authorized_products")(p, user=u)),
            key("product_type", "product_types"): (
                [self.pt1, self.pt2, self.pt3], same,
                (P.Product_Type_View, P.Product_Type_Edit, P.Product_Type_Delete, P.Product_Type_Add_Product,
                 P.Product_View, *ACTIONS),
                lambda p, u: get("product_type.get_authorized_product_types")(p, user=u)),
            key("engagement", "engagements"): (engagements, same,
                                               (P.Engagement_View, P.Engagement_Edit, P.Engagement_Delete, P.Test_Add,
                                                *ACTIONS),
                                               lambda p, _u: get("engagement.get_authorized_engagements")(p)),
            key("test", "tests"): (tests, same, (P.Test_View, P.Test_Edit, P.Test_Delete, P.Finding_Add, *ACTIONS),
                                   lambda p, _u: get("test.get_authorized_tests")(p)),
            key("test", "test_imports"): (o["test_import"], lambda ti: ti.test,
                                          (P.Test_View, P.Test_Edit, P.Import_Scan_Result),
                                          lambda p, _u: get("test.get_authorized_test_imports")(p)),
            key("risk_acceptance", "risk_acceptances"): (
                o["risk_acceptance"], same, (P.Engagement_View, P.Engagement_Edit, P.Risk_Acceptance, *ACTIONS),
                lambda p, _u: get("risk_acceptance.get_authorized_risk_acceptances")(p)),
            key("finding_group", "finding_groups"): (
                o["finding_group"], same, (P.Finding_Group_View, P.Finding_Group_Edit, P.Finding_Group_Delete,
                                           *ACTIONS),
                lambda p, u: get("finding_group.get_authorized_finding_groups")(p, user=u)),
            key("finding_group", "finding_groups_for_queryset"): (
                o["finding_group"], same, (P.Finding_Group_View, P.Finding_Group_Edit, *ACTIONS),
                lambda p, u: get("finding_group.get_authorized_finding_groups_for_queryset")(
                    p, Finding_Group.objects.all(), user=u)),
            key("product", "app_analysis"): (o["app_analysis"], same,
                                             (P.Technology_View, P.Technology_Edit, P.Technology_Delete, *ACTIONS),
                                             lambda p, _u: get("product.get_authorized_app_analysis")(p)),
            key("product", "dojo_meta"): (o["dojo_meta"], meta_carrier, PRODUCT_PERMS,
                                          lambda p, _u: get("product.get_authorized_dojo_meta")(p)),
            key("product", "languages"): (o["language"], same,
                                          (P.Language_View, P.Language_Edit, P.Language_Delete, *ACTIONS),
                                          lambda p, _u: get("product.get_authorized_languages")(p)),
            key("product", "engagement_presets"): (o["preset"], lambda preset: preset.product, PRODUCT_PERMS,
                                                   lambda p, _u: get("product.get_authorized_engagement_presets")(p)),
            key("product", "product_api_scan_configurations"): (
                o["api_scan"], same, (P.Product_API_Scan_Configuration_View, P.Product_API_Scan_Configuration_Edit,
                                      *ACTIONS),
                lambda p, _u: get("product.get_authorized_product_api_scan_configurations")(p)),
            key("jira_link", "jira_projects"): (o["jira_project"], lambda jp: jp.product or jp.engagement,
                                                PRODUCT_PERMS,
                                                lambda p, u: get("jira_link.get_authorized_jira_projects")(p, user=u)),
            key("jira_link", "jira_issues"): (o["jira_issue"], jira_carrier, FINDING_PERMS,
                                              lambda p, _u: get("jira_link.get_authorized_jira_issues")(p)),
            key("tool_product", "tool_product_settings"): (
                o["tool_product"], lambda tps: tps.product, PRODUCT_PERMS,
                lambda p, _u: get("tool_product.get_authorized_tool_product_settings")(p)),
            key("location", "locations"): (o["location"], same,
                                           (P.Location_View, P.Location_Edit, P.Location_Delete, *ACTIONS),
                                           lambda p, u: get("location.get_authorized_locations")(p, user=u)),
            key("location", "location_finding_reference"): (
                o["location_finding"], lambda ref: ref.finding, FINDING_PERMS,
                lambda p, u: get("location.get_authorized_location_finding_reference")(p, user=u)),
            key("location", "location_product_reference"): (
                o["location_product"], lambda ref: ref.product, PRODUCT_PERMS,
                lambda p, u: get("location.get_authorized_location_product_reference")(p, user=u)),
            key("endpoint", "endpoints"): (o["endpoint"], same, (P.Location_View, P.Location_Edit, *ACTIONS),
                                           lambda p, u: get("endpoint.get_authorized_endpoints")(p, user=u)),
            key("endpoint", "endpoints_for_queryset"): (
                o["endpoint"], same, (P.Location_View, P.Location_Delete, *ACTIONS),
                lambda p, u: get("endpoint.get_authorized_endpoints_for_queryset")(p, Endpoint.objects.all(),
                                                                                    user=u)),
            key("endpoint", "endpoint_status"): (
                o["endpoint_status"], lambda status: status.endpoint, (P.Location_View, P.Location_Edit, *ACTIONS),
                lambda p, u: get("endpoint.get_authorized_endpoint_status")(p, user=u)),
            key("endpoint", "endpoint_status_for_queryset"): (
                o["endpoint_status"], lambda status: status.endpoint, (P.Location_View, P.Location_Edit),
                lambda p, u: get("endpoint.get_authorized_endpoint_status_for_queryset")(
                    p, Endpoint_Status.objects.all(), user=u)),
            key("finding", "findings"): (findings, same, (*FINDING_PERMS, *ACTIONS),
                                         lambda p, u: get("finding.get_authorized_findings")(p, user=u)),
            key("finding", "findings_for_queryset"): (
                findings, same, (*FINDING_PERMS, *ACTIONS),
                lambda p, u: get("finding.get_authorized_findings_for_queryset")(p, Finding.objects.all(), user=u)),
            key("vulnerability_id", "entities"): (
                o["vulnerability"], lambda v: v.finding_references.get().finding, FINDING_PERMS,
                lambda p, u: get("vulnerability_id.get_authorized_entities")(p, user=u)),
            key("vulnerability_id", "references"): (
                o["vulnerability_reference"], lambda ref: ref.finding, FINDING_PERMS,
                lambda p, u: get("vulnerability_id.get_authorized_references")(p, user=u)),
        }

    def test_productless_objects_follow_global_grants_in_lists_and_checks(self):
        lists = {
            "risk_acceptance": lambda _u: get("risk_acceptance.get_authorized_risk_acceptances")(P.Engagement_View),
            "location": lambda u: get("location.get_authorized_locations")(P.Location_View, user=u),
            "endpoint": lambda u: get("endpoint.get_authorized_endpoints")(P.Location_View, user=u),
        }
        permission = {"risk_acceptance": P.Engagement_View, "location": P.Location_View,
                      "endpoint": P.Location_View}
        expected = {self.admin: True, self.global_reader: True, self.global_group_maintainer: True,
                    self.direct["Owner"]: False, self.pt_writer: False, self.group_pt: False, self.staff: False,
                    self.outsider: False}
        for name, obj in self.productless.items():
            for user, reaches in expected.items():
                with self.subTest(object=name, user=user.username), impersonate(user):
                    self.assertEqual(can(user, obj, permission[name]), reaches)
                    self.assertEqual(lists[name](user).filter(pk=obj.pk).exists(), reaches)
                    self.assertEqual(can(user, obj, "view"), reaches)

    def test_every_registered_key_is_covered(self):
        covered = set(self.table()) | {"user.get_authorized_users", "user.get_authorized_users_for_product_type",
                                       "user.get_authorized_users_for_product_and_product_type"}
        self.assertEqual(covered, set(query_filters._AUTH_FILTER_REGISTRY))
        self.assertEqual(len(covered), 30)

    def test_lists_agree_with_object_checks(self):
        users = self.world_users()
        for key, (objects, carrier, permissions, call) in self.table().items():
            self.assertTrue(objects, key)
            ids = {obj.pk for obj in objects}
            model = type(objects[0])
            for user in users:
                for permission in permissions:
                    with self.subTest(key=key, user=user.username, permission=permission):
                        with impersonate(user):
                            listed = set(call(permission, user).filter(pk__in=ids).values_list("pk", flat=True))
                        allowed = {obj.pk for obj in objects if can(user, carrier(obj), permission)}
                        self.assertEqual(listed, allowed)
            # The world must tell users apart: no key may be all-or-nothing for every user.
            view = P.Product_Type_View if model is Product_Type else P.Product_View
            visible_counts = set()
            for user in users:
                with impersonate(user):
                    visible_counts.add(call(view, user).filter(pk__in=ids).count())
            self.assertGreater(len(visible_counts), 2, key)

    def test_candidate_user_lists_agree_with_object_checks(self):
        candidates = Dojo_User.objects.filter(pk__in=[u.pk for u in self.world_users()])
        for_type = get("user.get_authorized_users_for_product_type")
        for_product = get("user.get_authorized_users_for_product_and_product_type")
        for product_type in (self.pt1, self.pt2, self.pt3):
            for permission in (P.Product_Type_View, P.Product_Type_Edit, P.Product_Type_Manage_Members, "view"):
                with self.subTest(product_type=product_type.name, permission=permission):
                    listed = set(for_type(candidates, product_type, permission))
                    self.assertEqual(listed, {u for u in candidates if can(u, product_type, permission)})
        for product in self.products:
            for permission in (P.Product_View, P.Product_Edit, P.Engagement_Add, P.Product_Delete, "edit"):
                with self.subTest(product=product.name, permission=permission):
                    listed = set(for_product(candidates, product, permission))
                    self.assertEqual(listed, {u for u in candidates if can(u, product, permission)})

    def test_authorized_users_are_co_members_of_reachable_products(self):
        everyone = set(Dojo_User.objects.filter(pk__in=[u.pk for u in self.world_users()]))
        call = get("user.get_authorized_users")

        def members_of(product):
            groups_on_product = Product_Group.objects.filter(product=product).values("group_id")
            groups_on_type = Product_Type_Group.objects.filter(product_type=product.prod_type).values("group_id")
            return set(Dojo_User.objects.filter(
                pk__in=[*Product_Member.objects.filter(product=product).values_list("user_id", flat=True),
                        *Product_Type_Member.objects.filter(product_type=product.prod_type).values_list(
                            "user_id", flat=True),
                        *Dojo_Group_Member.objects.filter(group_id__in=groups_on_product).values_list(
                            "user_id", flat=True),
                        *Dojo_Group_Member.objects.filter(group_id__in=groups_on_type).values_list(
                            "user_id", flat=True)]))

        for caller in self.world_users():
            for permission in (P.Product_View, P.Product_Edit):
                with self.subTest(caller=caller.username, permission=permission):
                    listed = set(call(permission, user=caller)) & everyone
                    if caller.is_superuser or caller.is_staff or oss_authorization.user_has_global_permission(
                            caller, permission):
                        expected = everyone
                    else:
                        expected = {u for u in everyone if u.is_superuser}
                        for product in self.products:
                            if can(caller, product, permission):
                                expected |= members_of(product) & everyone
                    self.assertEqual(listed, expected)


def get(key):
    return query_filters.get_auth_filter(key)
