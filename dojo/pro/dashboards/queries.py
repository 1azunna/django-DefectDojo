"""Authorized starting points for every widget query: nothing is counted that the viewer may not see."""
from functools import cached_property

from django.utils.translation import gettext as _

from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Engagement, Test
from dojo.pro.archived import live, live_risk_acceptances
from dojo.pro.dashboards.filtering import WidgetConfigError, build_q
from dojo.product.queries import get_authorized_products
from dojo.risk_acceptance.queries import get_authorized_risk_acceptances
from dojo.utils import get_system_setting


class QueryContext:

    """The viewer plus the per-request lookups a widget may need (computed once, on first use)."""

    def __init__(self, user):
        self.user = user

    @cached_property
    def products(self):
        return live(get_authorized_products(Permissions.Product_View, user=self.user))

    @cached_property
    def product_ids(self):
        # A subquery, so authorization runs inside each widget's single SQL statement.
        return self.products.values("id")

    def base(self, model):
        """The authorized queryset for a widget model (findings, assets, engagements, tests)."""
        if model == "finding":
            return live(get_authorized_findings(Permissions.Finding_View, user=self.user))
        if model == "product":
            return self.products.model.objects.filter(id__in=self.product_ids)
        if model == "engagement":
            return live(Engagement.objects.filter(product_id__in=self.product_ids))
        if model == "test":
            return live(Test.objects.filter(engagement__product_id__in=self.product_ids))
        raise WidgetConfigError(_("Unsupported model"))

    def filtered(self, model, filters):
        return self.base(model).filter(build_q(model, filters, self))

    def risk_acceptances(self):
        from crum import impersonate  # noqa: PLC0415 -- the OSS helper reads the current user

        with impersonate(self.user):
            return live_risk_acceptances(get_authorized_risk_acceptances(Permissions.Risk_Acceptance))

    def grade_settings(self):
        """System settings when product grading is on, else None (grades are then unavailable)."""
        if not get_system_setting("enable_product_grade"):
            return None
        from dojo.models import System_Settings  # noqa: PLC0415 -- model import kept out of module load

        return System_Settings.objects.get()


class ScopedQueryContext(QueryContext):

    """QueryContext narrowed by extra per-model filters (used by reporting to scope widgets to the report)."""

    def __init__(self, user, extra_q=None):
        super().__init__(user)
        self.extra_q = extra_q or {}

    def base(self, model):
        qs = super().base(model)
        if model in self.extra_q:
            qs = qs.filter(self.extra_q[model])
        return qs


def grade_letter(score, settings):
    """The OSS letter for a numeric grade (same thresholds as the product_grade template filter)."""
    if not score or settings is None:
        return None
    if score >= settings.product_grade_a:
        return "A"
    if score >= settings.product_grade_b:
        return "B"
    if score >= settings.product_grade_c:
        return "C"
    if score >= settings.product_grade_d:
        return "D"
    if score <= settings.product_grade_f:
        return "F"
    return None
