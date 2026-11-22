"""
Scan Cadence reads. Every function that answers a person starts from what ``user`` may see:

* assets come from ``get_authorized_products(Product_View, user)`` and organizations from
  ``get_authorized_product_types(Product_Type_View, user)``;
* status rows are read only for those assets, because the evaluator writes rows for every in-scope asset;
* a policy scoped to one asset or one organization is listed only to people who can see that asset, or that
  organization (directly or through one of its assets they can see), so a policy never names a hidden asset.

The evaluator's reads (``products_in_scope``, ``last_scans``) see every asset: they are not shown to anyone. Each read
here is a fixed number of queries, whatever the number of assets or policies. Nothing here writes.
"""
from crum import impersonate
from django.contrib.auth.models import AnonymousUser
from django.db.models import Case, F, IntegerField, Max, Q, Value, When

from dojo.authorization.authorization import user_has_global_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product, Product_Type, Regulation, Test
from dojo.pro.archived import live
from dojo.pro.compliance.constants import (
    CRITICAL_FUNCTION_FALLBACK,
    MAX_FILTER_OPTIONS,
    STATUS_ORDER,
    CadenceStatus,
    Scope,
)
from dojo.pro.compliance.models import ComplianceSettings, ScanCadencePolicy, ScanCadenceStatus
from dojo.pro.hierarchy.queries import ReadTimeoutError, statement_timeout  # noqa: F401 -- the shared read bound
from dojo.product.queries import get_authorized_products
from dojo.product_type.queries import get_authorized_product_types


def _signed_in(user):
    return user is not None and not isinstance(user, AnonymousUser) and getattr(user, "is_authenticated", False)


def can_manage(user) -> bool:
    """Pro: a global Maintainer or Owner (here: superusers and holders of the global Product_Edit permission)."""
    return _signed_in(user) and (user.is_superuser or user_has_global_permission(user, Permissions.Product_Edit))


def profiles_enabled() -> bool:
    """Whether a superuser has turned regulatory profiles on (Pro's ``regulatory_profile`` flag)."""
    return ComplianceSettings.load().regulatory_profiles_enabled


def pci_enabled() -> bool:
    """Whether a superuser has turned PCI DSS on (Pro's PCI DSS flag)."""
    return ComplianceSettings.load().pci_dss_enabled


def viewable_products(user):
    if not _signed_in(user):
        return Product.objects.none()
    return live(get_authorized_products(Permissions.Product_View, user))


def viewable_product_types(user):
    if not _signed_in(user):
        return Product_Type.objects.none()
    with impersonate(user):
        return live(get_authorized_product_types(Permissions.Product_Type_View))


def visible_policies(user):
    """The policies ``user`` may see: all of them for a maintainer, otherwise none that name a hidden asset."""
    if not _signed_in(user):
        return ScanCadencePolicy.objects.none()
    policies = ScanCadencePolicy.objects.all()
    if can_manage(user):
        return policies
    products = viewable_products(user).order_by().values("id")
    organizations = (Q(product_type__in=viewable_product_types(user).order_by().values("id"))
                     | Q(product_type__in=viewable_products(user).order_by().values("prod_type_id")))
    return policies.filter(
        Q(scope_type__in=(Scope.ALL, Scope.REGULATION, Scope.CRITICALITY))
        | (Q(scope_type=Scope.ORGANIZATION) & organizations)
        | Q(scope_type=Scope.ASSET, product__in=products),
    )


def products_in_scope(policy):
    """
    Every asset the policy covers (the evaluator's view, not scoped to a user). "Only Critical or Important Functions"
    reads the regulatory profile while profiles are enabled, and High or Very High business criticality otherwise.
    """
    products = live(Product.objects.all())
    if policy.scope_type == Scope.ORGANIZATION:
        products = products.filter(prod_type_id=policy.product_type_id)
    elif policy.scope_type == Scope.REGULATION:
        products = products.filter(regulations=policy.regulation_id)
    elif policy.scope_type == Scope.CRITICALITY:
        products = products.filter(business_criticality=policy.business_criticality)
    elif policy.scope_type == Scope.ASSET:
        products = products.filter(id=policy.product_id)
    if policy.critical_functions_only:
        if profiles_enabled():
            products = products.filter(pro_regulatory_profile__supports_critical_or_important_function=True)
        else:
            products = products.filter(business_criticality__in=CRITICAL_FUNCTION_FALLBACK)
    return products.order_by()


def qualifying_tests(policy, product_ids, now):
    """Tests that count for the policy: on those assets, of a selected type (any type when none is), not in the future."""
    tests = live(Test.objects.filter(engagement__product__in=product_ids, target_start__lte=now))
    type_ids = [test_type.id for test_type in policy.required_test_types.all()]
    if type_ids:
        tests = tests.filter(test_type_id__in=type_ids)
    return tests


def last_scans(policy, product_ids, now) -> dict[int, tuple]:
    """{product id: (last qualifying target start, its test type id)} in one query (DISTINCT ON the asset)."""
    rows = (qualifying_tests(policy, product_ids, now)
            .order_by("engagement__product_id", "-target_start", "-id")
            .distinct("engagement__product_id")
            .values_list("engagement__product_id", "target_start", "test_type_id"))
    return {pid: (last, type_id) for pid, last, type_id in rows}


def last_scans_by_type(product_ids, now, scan_types=()) -> dict[tuple[int, str], object]:
    """
    {(product id, scan type name): last scan time} in one aggregate query, with Scan Cadence's notion of a scan: a
    live Test whose ``target_start`` is not in the future. ``scan_types`` (names, any case) narrows the types read.
    Used by the Triage Engine's "On a Missing Scan" trigger; ``product_ids`` is a list or an id subquery.
    """
    tests = live(Test.objects.filter(engagement__product__in=product_ids, target_start__lte=now))
    if scan_types:
        names = Q()
        for name in scan_types:
            names |= Q(test_type__name__iexact=name)
        tests = tests.filter(names)
    rows = (tests.order_by().values("engagement__product_id", "test_type__name")
            .annotate(last=Max("target_start")).values_list("engagement__product_id", "test_type__name", "last"))
    return {(product_id, name): last for product_id, name, last in rows}


def visible_statuses(user):
    """Status rows of the assets and policies ``user`` may see."""
    return ScanCadenceStatus.objects.filter(
        product__in=viewable_products(user).order_by().values("id"),
        policy__in=visible_policies(user).order_by().values("id"),
    )


def status_rank():
    """Worst first: overdue, never scanned, due, compliant."""
    return Case(*(When(status=status, then=Value(rank)) for rank, status in enumerate(STATUS_ORDER)),
                default=Value(len(STATUS_ORDER)), output_field=IntegerField())


STATUS_SORTS = {
    "asset": ("product__name", "id"),
    "policy": ("policy__name", "product__name", "id"),
    "status": ("rank", "product__name", "id"),
    "last_scan": ("last_test_at", "product__name", "id"),
    "evaluated": ("computed_at", "product__name", "id"),
}
DEFAULT_STATUS_ORDER = "status"


def filter_statuses(statuses, *, status="", policy=None, asset=None, organization=None, regulation=None):
    if status in CadenceStatus.values:
        statuses = statuses.filter(status=status)
    if policy is not None:
        statuses = statuses.filter(policy_id=policy)
    if asset is not None:
        statuses = statuses.filter(product_id=asset)
    if organization is not None:
        statuses = statuses.filter(product__prod_type_id=organization)
    if regulation is not None:
        statuses = statuses.filter(product__regulations=regulation)
    return statuses


def order_statuses(statuses, order):
    """Apply the ``o`` sort (``-`` for descending); unknown keys fall back to the default. Returns (rows, order)."""
    key = (order or "").lstrip("-")
    if key not in STATUS_SORTS:
        order, key = DEFAULT_STATUS_ORDER, DEFAULT_STATUS_ORDER
    fields = STATUS_SORTS[key]
    descending = order.startswith("-")
    first = fields[0]
    if first == "rank":
        statuses = statuses.annotate(rank=status_rank())
    lead = F(first).desc(nulls_last=True) if descending else F(first).asc(nulls_first=True if first == "last_test_at" else None)
    statuses = statuses.order_by(lead, *fields[1:])
    return statuses, order


def status_filter_options(user, statuses):
    """Policy, asset, organization and regulation choices: only what the viewer's own status rows reference."""
    policy_ids = statuses.order_by().values("policy_id")
    product_ids = statuses.order_by().values("product_id")
    policies = list(visible_policies(user).filter(id__in=policy_ids).order_by("name", "id")
                    .values_list("id", "name")[:MAX_FILTER_OPTIONS])
    assets = list(viewable_products(user).filter(id__in=product_ids).order_by("name")
                  .values_list("id", "name")[:MAX_FILTER_OPTIONS])
    organizations = list(Product_Type.objects.filter(prod_type__in=viewable_products(user).filter(id__in=product_ids)
                                                     .order_by().values("id"))
                         .distinct().order_by("name").values_list("id", "name")[:MAX_FILTER_OPTIONS])
    regulations = list(Regulation.objects.filter(product__in=viewable_products(user).filter(id__in=product_ids)
                                                 .order_by().values("id"))
                       .distinct().order_by("name").values_list("id", "name")[:MAX_FILTER_OPTIONS])
    return {"policies": policies, "assets": assets, "organizations": organizations, "regulations": regulations}
