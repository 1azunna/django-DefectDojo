"""
RBAC implementations of the 30 ``get_authorized_*`` registry keys (``dojo/authorization/query_registrations.py``).

Each keeps the OSS signature, ordering and distinct() of the implementation it replaces, and filters on the same
in-memory product and product-type id sets the object checks use (``Access.product_scope``), so a list and
``user_has_permission`` agree for every object (``unittests.pro.test_rbac_agreement``). They are registered only by
``shadow.install()``; with RBAC off the OSS implementations stay in the registry.

The permission is resolved against the key's model (``permissions.resolve``), so an action string means that model's
id; a ``Permissions`` id is used as-is.
"""
from crum import get_current_user
from django.db.models import Q

from dojo.location.models import Location, LocationFindingReference, LocationProductReference
from dojo.models import (
    App_Analysis,
    Dojo_User,
    DojoMeta,
    Endpoint,
    Endpoint_Status,
    Engagement,
    Engagement_Presets,
    Finding,
    Finding_Group,
    JIRA_Issue,
    JIRA_Project,
    Languages,
    Product,
    Product_API_Scan_Configuration,
    Product_Type,
    Risk_Acceptance,
    Test,
    Test_Import,
    Tool_Product_Settings,
)
from dojo.pro.rbac import permissions as rbac_permissions
from dojo.pro.rbac.authorization import user_has_configuration_permission
from dojo.pro.rbac.models import (
    Dojo_Group_Member,
    Global_Role,
    Product_Group,
    Product_Member,
    Product_Type_Group,
    Product_Type_Member,
)
from dojo.pro.rbac.resolver import effective_access, rbac_role_map
from dojo.vulnerability.models import FindingVulnerabilityReference, Vulnerability

_ALL = object()


def _resolve_user(user):
    return user if user is not None else get_current_user()


def _scope(user, model, permission):
    """
    ``_ALL`` when the user sees every row, None when they see none, else (product ids, product-type ids) where a
    membership grants the permission.
    """
    if user is None or getattr(user, "is_anonymous", False):
        return None
    if user.is_superuser:
        return _ALL
    perm = rbac_permissions.resolve(model, permission)
    if perm is None:
        return None
    access = effective_access(user)
    if access.global_grants(perm):
        return _ALL
    return access.product_scope(perm)


def _products_q(path, scope):
    """Rows whose ``path`` product is in scope: a membership on the product or on its product type."""
    product_ids, pt_ids = scope
    return Q(**{f"{path}__in": product_ids}) | Q(**{f"{path}__prod_type__in": pt_ids})


def _filter(queryset, path, model, permission, user=None):
    scope = _scope(_resolve_user(user), model, permission)
    if scope is None:
        return queryset.none()
    if scope is _ALL:
        return queryset
    return queryset.filter(_products_q(path, scope))


# --- Product / Product_Type ---


def get_authorized_products(permission, user=None):
    scope = _scope(_resolve_user(user), Product, permission)
    if scope is None:
        return Product.objects.none()
    if scope is _ALL:
        return Product.objects.all().order_by("name")
    product_ids, pt_ids = scope
    return Product.objects.filter(Q(id__in=product_ids) | Q(prod_type__in=pt_ids)).order_by("name")


def get_authorized_product_types(permission, user=None):
    user = _resolve_user(user)
    scope = _scope(user, Product_Type, permission)
    if scope is None:
        return Product_Type.objects.none()
    if scope is _ALL:
        return Product_Type.objects.all().order_by("name")
    _product_ids, pt_ids = scope
    condition = Q(id__in=pt_ids)
    if rbac_permissions.resolve(Product_Type, permission) == rbac_permissions.P.Product_Type_View:
        through_products, through_type_roles = effective_access(user).product_types_viewable_through_products()
        condition |= Q(id__in=through_products) | Q(
            id__in=Product.objects.filter(prod_type__in=through_type_roles).values("prod_type_id"))
    return Product_Type.objects.filter(condition).order_by("name")


# --- Children of Product ---


def get_authorized_engagements(permission):
    return _filter(Engagement.objects.all(), "product", Engagement, permission)


def get_authorized_tests(permission, product=None):
    qs = Test.objects.all()
    if product is not None:
        qs = qs.filter(engagement__product=product)
    return _filter(qs, "engagement__product", Test, permission)


def get_authorized_test_imports(permission):
    return _filter(Test_Import.objects.all(), "test__engagement__product", Test, permission)


def get_authorized_risk_acceptances(permission):
    return _filter(Risk_Acceptance.objects.all(), "engagement__product", Risk_Acceptance, permission)


def get_authorized_finding_groups(permission, user=None):
    return _filter(Finding_Group.objects.all(), "test__engagement__product", Finding_Group, permission, user=user)


def get_authorized_finding_groups_for_queryset(permission, queryset, user=None):
    return _filter(queryset, "test__engagement__product", Finding_Group, permission, user=user)


def get_authorized_app_analysis(permission):
    return _filter(App_Analysis.objects.all(), "product", App_Analysis, permission)


def get_authorized_dojo_meta(permission):
    scope = _scope(get_current_user(), Product, permission)
    if scope is None:
        return DojoMeta.objects.none()
    if scope is _ALL:
        return DojoMeta.objects.all()
    return DojoMeta.objects.filter(
        _products_q("product", scope)
        | _products_q("finding__test__engagement__product", scope)
        | _products_q("endpoint__product", scope),
    )


def get_authorized_languages(permission):
    return _filter(Languages.objects.all(), "product", Languages, permission)


def get_authorized_engagement_presets(permission):
    return _filter(Engagement_Presets.objects.all(), "product", Product, permission)


def get_authorized_product_api_scan_configurations(permission):
    return _filter(Product_API_Scan_Configuration.objects.all(), "product", Product_API_Scan_Configuration,
                   permission)


def get_authorized_jira_projects(permission, user=None):
    scope = _scope(_resolve_user(user), Product, permission)
    if scope is None:
        return JIRA_Project.objects.none()
    if scope is _ALL:
        return JIRA_Project.objects.all().order_by("id")
    return JIRA_Project.objects.filter(
        _products_q("product", scope) | _products_q("engagement__product", scope),
    ).distinct().order_by("id")


def get_authorized_jira_issues(permission):
    scope = _scope(get_current_user(), Finding, permission)
    if scope is None:
        return JIRA_Issue.objects.none()
    if scope is _ALL:
        return JIRA_Issue.objects.all().order_by("id")
    return JIRA_Issue.objects.filter(
        _products_q("engagement__product", scope)
        | _products_q("finding__test__engagement__product", scope)
        | _products_q("finding_group__test__engagement__product", scope),
    ).order_by("id")


def get_authorized_tool_product_settings(permission):
    return _filter(Tool_Product_Settings.objects.all(), "product", Product, permission)


# --- Locations ---


def get_authorized_locations(permission, queryset=None, user=None):
    qs = queryset if queryset is not None else Location.objects.all()
    scope = _scope(_resolve_user(user), Location, permission)
    if scope is None:
        return qs.none()
    if scope is _ALL:
        return qs
    return qs.filter(_products_q("products__product", scope)).distinct()


def get_authorized_location_finding_reference(permission, queryset=None, user=None):
    qs = queryset if queryset is not None else LocationFindingReference.objects.all()
    return _filter(qs, "finding__test__engagement__product", Finding, permission, user=user)


def get_authorized_location_product_reference(permission, queryset=None, user=None):
    qs = queryset if queryset is not None else LocationProductReference.objects.all()
    return _filter(qs, "product", Location, permission, user=user)


# --- Endpoints ---


def get_authorized_endpoints(permission, user=None):
    return _filter(Endpoint.objects.all(), "product", Endpoint, permission, user=user)


def get_authorized_endpoints_for_queryset(permission, queryset, user=None):
    return _filter(queryset, "product", Endpoint, permission, user=user)


def get_authorized_endpoint_status(permission, user=None):
    return _filter(Endpoint_Status.objects.all(), "endpoint__product", Endpoint, permission, user=user)


def get_authorized_endpoint_status_for_queryset(permission, queryset, user=None):
    return _filter(queryset, "endpoint__product", Endpoint, permission, user=user)


# --- Findings / Vulnerability_Ids ---


def get_authorized_findings(permission, queryset=None, user=None):
    qs = queryset if queryset is not None else Finding.objects.all()
    return _filter(qs, "test__engagement__product", Finding, permission, user=user)


def get_authorized_vulnerability_id_entities(permission, queryset=None, user=None):
    qs = queryset if queryset is not None else Vulnerability.objects.all()
    scope = _scope(_resolve_user(user), Finding, permission)
    if scope is None:
        return qs.none()
    if scope is _ALL:
        return qs
    # An entity links to findings across many products; distinct() collapses the join fan-out.
    return qs.filter(_products_q("finding_references__finding__test__engagement__product", scope)).distinct()


def get_authorized_finding_vulnerability_references(permission, queryset=None, user=None):
    qs = queryset if queryset is not None else FindingVulnerabilityReference.objects.all()
    return _filter(qs, "finding__test__engagement__product", Finding, permission, user=user)


# --- Users ---


def get_authorized_users(permission, user=None):
    """
    Everyone for a superuser, a holder of ``auth.view_user`` (staff keep it through the configuration bypass) or a
    global role granting the permission; otherwise the users holding a membership (direct or through a group) on a
    product the caller may reach with the permission, or on its product type, plus superusers.
    """
    user = _resolve_user(user)
    if user is None or getattr(user, "is_anonymous", False):
        return Dojo_User.objects.none()
    if user.is_superuser or user_has_configuration_permission(user, "auth.view_user"):
        return Dojo_User.objects.all().order_by("first_name", "last_name")
    scope = _scope(user, Product, permission)
    if scope is None:
        return Dojo_User.objects.filter(is_superuser=True).order_by("first_name", "last_name")
    if scope is _ALL:
        return Dojo_User.objects.all().order_by("first_name", "last_name")
    products = Product.objects.filter(Q(id__in=scope[0]) | Q(prod_type__in=scope[1]))
    product_types = products.values("prod_type_id")
    groups = (Product_Group.objects.filter(product__in=products).values("group_id").union(
        Product_Type_Group.objects.filter(product_type_id__in=product_types).values("group_id")))
    members = (
        Q(id__in=Product_Member.objects.filter(product__in=products).values("user_id"))
        | Q(id__in=Product_Type_Member.objects.filter(product_type_id__in=product_types).values("user_id"))
        | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=groups).values("user_id"))
    )
    return Dojo_User.objects.filter(members | Q(is_superuser=True)).order_by("first_name", "last_name")


def _users_holding(role_ids, *, product=None, product_type_id=None):
    """Users with a global role, or a membership on ``product`` / ``product_type_id``, whose role is in role_ids."""
    groups_with_global = Global_Role.objects.filter(group__isnull=False, role__in=role_ids["global"]).values(
        "group_id")
    condition = (
        Q(id__in=Global_Role.objects.filter(user__isnull=False, role__in=role_ids["global"]).values("user_id"))
        | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=groups_with_global).values("user_id"))
    )
    if product_type_id is not None:
        pt_groups = Product_Type_Group.objects.filter(product_type_id=product_type_id,
                                                      role__in=role_ids["object"]).values("group_id")
        condition |= (
            Q(id__in=Product_Type_Member.objects.filter(product_type_id=product_type_id,
                                                        role__in=role_ids["object"]).values("user_id"))
            | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=pt_groups).values("user_id"))
        )
    if product is not None:
        product_groups = Product_Group.objects.filter(product=product, role__in=role_ids["object"]).values("group_id")
        condition |= (
            Q(id__in=Product_Member.objects.filter(product=product, role__in=role_ids["object"]).values("user_id"))
            | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=product_groups).values("user_id"))
        )
    return condition | Q(is_superuser=True)


def _role_ids(model, permission):
    perm = rbac_permissions.resolve(model, permission)
    if perm is None:
        return None
    role_map = rbac_role_map()
    return {"object": role_map.roles_with(perm), "global": role_map.roles_with(perm, as_global=True)}


def get_authorized_users_for_product_type(users, product_type, permission):
    """
    Narrow ``users`` to the ones authorized on ``product_type``: the same answer ``user_has_permission(candidate,
    product_type, permission)`` gives each candidate, including the view-through-a-product rule for
    Product_Type_View. It describes the candidates, not the caller.
    """
    if users is None:
        users = Dojo_User.objects.all()
    if product_type is None:
        return users.none()
    role_ids = _role_ids(Product_Type, permission)
    if role_ids is None:
        return users.filter(is_superuser=True)
    condition = _users_holding(role_ids, product_type_id=product_type.pk)
    if rbac_permissions.resolve(Product_Type, permission) == rbac_permissions.P.Product_Type_View:
        # The view-through-a-product rule (resolver): users who may view one of its products may view it.
        # Memberships only, as in the resolver: a global role counts through its own Product_Type_View alone.
        view_roles = rbac_role_map().roles_with(rbac_permissions.P.Product_View)
        product_groups = Product_Group.objects.filter(product__prod_type=product_type, role__in=view_roles)
        condition |= (
            Q(id__in=Product_Member.objects.filter(product__prod_type=product_type, role__in=view_roles).values(
                "user_id"))
            | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=product_groups.values("group_id")).values(
                "user_id"))
        )
        if Product.objects.filter(prod_type=product_type).exists():
            pt_groups = Product_Type_Group.objects.filter(product_type=product_type, role__in=view_roles)
            condition |= (
                Q(id__in=Product_Type_Member.objects.filter(product_type=product_type, role__in=view_roles).values(
                    "user_id"))
                | Q(id__in=Dojo_Group_Member.objects.filter(group_id__in=pt_groups.values("group_id")).values(
                    "user_id"))
            )
    return users.filter(condition)


def get_authorized_users_for_product_and_product_type(users, product, permission):
    """Narrow ``users`` to the ones authorized on ``product`` (directly or through its product type)."""
    if users is None:
        users = Dojo_User.objects.all()
    if product is None:
        return users.none()
    role_ids = _role_ids(Product, permission)
    if role_ids is None:
        return users.filter(is_superuser=True)
    return users.filter(_users_holding(role_ids, product=product, product_type_id=product.prod_type_id))


# Registry key -> RBAC implementation, one per key in dojo/authorization/query_registrations.py.
REGISTRY = {
    "product.get_authorized_products": get_authorized_products,
    "product_type.get_authorized_product_types": get_authorized_product_types,
    "engagement.get_authorized_engagements": get_authorized_engagements,
    "test.get_authorized_tests": get_authorized_tests,
    "test.get_authorized_test_imports": get_authorized_test_imports,
    "risk_acceptance.get_authorized_risk_acceptances": get_authorized_risk_acceptances,
    "finding_group.get_authorized_finding_groups": get_authorized_finding_groups,
    "finding_group.get_authorized_finding_groups_for_queryset": get_authorized_finding_groups_for_queryset,
    "product.get_authorized_app_analysis": get_authorized_app_analysis,
    "product.get_authorized_dojo_meta": get_authorized_dojo_meta,
    "product.get_authorized_languages": get_authorized_languages,
    "product.get_authorized_engagement_presets": get_authorized_engagement_presets,
    "product.get_authorized_product_api_scan_configurations": get_authorized_product_api_scan_configurations,
    "jira_link.get_authorized_jira_projects": get_authorized_jira_projects,
    "jira_link.get_authorized_jira_issues": get_authorized_jira_issues,
    "tool_product.get_authorized_tool_product_settings": get_authorized_tool_product_settings,
    "location.get_authorized_locations": get_authorized_locations,
    "location.get_authorized_location_finding_reference": get_authorized_location_finding_reference,
    "location.get_authorized_location_product_reference": get_authorized_location_product_reference,
    "endpoint.get_authorized_endpoints": get_authorized_endpoints,
    "endpoint.get_authorized_endpoints_for_queryset": get_authorized_endpoints_for_queryset,
    "endpoint.get_authorized_endpoint_status": get_authorized_endpoint_status,
    "endpoint.get_authorized_endpoint_status_for_queryset": get_authorized_endpoint_status_for_queryset,
    "finding.get_authorized_findings": get_authorized_findings,
    "finding.get_authorized_findings_for_queryset": get_authorized_findings,
    "vulnerability_id.get_authorized_entities": get_authorized_vulnerability_id_entities,
    "vulnerability_id.get_authorized_references": get_authorized_finding_vulnerability_references,
    "user.get_authorized_users": get_authorized_users,
    "user.get_authorized_users_for_product_type": get_authorized_users_for_product_type,
    "user.get_authorized_users_for_product_and_product_type": get_authorized_users_for_product_and_product_type,
}
