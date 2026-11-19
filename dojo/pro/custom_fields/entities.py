"""
The six record types a custom field can belong to, and who may read or write their values.

A value is read where its record can be viewed and written where it can be edited (Pro's rule), using the OSS
``get_authorized_*`` querysets and ``user_has_permission``. Archived records (``dojo.pro.archived``) are left out: Pro
pages and the Pro API do not show them or their values.
"""
from __future__ import annotations

from dataclasses import dataclass

from dojo.authorization.roles_permissions import Permissions
from dojo.pro.custom_fields.constants import ENTITY_ALIASES, EntityType


@dataclass(frozen=True)
class Entity:
    key: str
    model: str  # app_label.ModelName
    view: Permissions
    edit: Permissions
    url_name: str  # the OSS page of one record (args: its id); empty when that page needs more than the id

    @property
    def label(self):
        return EntityType(self.key).label

    def model_class(self):
        from django.apps import apps  # noqa: PLC0415 -- app registry

        return apps.get_model(self.model)

    def authorized(self, permission, user):
        """The live records of this type the user holds ``permission`` on (``get_authorized_*``)."""
        from dojo.pro.archived import live, live_risk_acceptances  # noqa: PLC0415 -- imports models

        if self.key == EntityType.FINDING:
            from dojo.finding.queries import get_authorized_findings  # noqa: PLC0415 -- lazy import, avoids circular dependency
            return live(get_authorized_findings(permission, user=user))
        if self.key == EntityType.PRODUCT:
            from dojo.product.queries import get_authorized_products  # noqa: PLC0415 -- lazy import, avoids circular dependency
            return live(get_authorized_products(permission, user=user))
        # The remaining get_authorized_* functions read the request's user (crum), which is ``user`` on every caller.
        if self.key == EntityType.PRODUCT_TYPE:
            from dojo.product_type.queries import get_authorized_product_types  # noqa: PLC0415 -- lazy import, avoids circular dependency
            return live(get_authorized_product_types(permission))
        if self.key == EntityType.ENGAGEMENT:
            from dojo.engagement.queries import get_authorized_engagements  # noqa: PLC0415 -- lazy import, avoids circular dependency
            return live(get_authorized_engagements(permission))
        if self.key == EntityType.TEST:
            from dojo.test.queries import get_authorized_tests  # noqa: PLC0415 -- lazy import, avoids circular dependency
            return live(get_authorized_tests(permission))
        from dojo.risk_acceptance.queries import get_authorized_risk_acceptances  # noqa: PLC0415 -- lazy import, avoids circular dependency
        return live_risk_acceptances(get_authorized_risk_acceptances(permission))

    def viewable(self, user):
        return self.authorized(self.view, user)

    def get_viewable(self, user, object_id):
        """The record if the user may view it (and no archive hides it), else None."""
        return self.viewable(user).filter(pk=object_id).first()

    def can_edit(self, user, obj):
        from dojo.authorization.authorization import user_has_permission  # noqa: PLC0415 -- lazy import, avoids circular dependency

        return bool(user) and user_has_permission(user, obj, self.edit)


ENTITIES = {e.key: e for e in (
    Entity(EntityType.FINDING, "dojo.Finding", Permissions.Finding_View, Permissions.Finding_Edit, "view_finding"),
    Entity(EntityType.PRODUCT, "dojo.Product", Permissions.Product_View, Permissions.Product_Edit, "view_product"),
    Entity(EntityType.PRODUCT_TYPE, "dojo.Product_Type", Permissions.Product_Type_View, Permissions.Product_Type_Edit,
           "view_product_type"),
    Entity(EntityType.ENGAGEMENT, "dojo.Engagement", Permissions.Engagement_View, Permissions.Engagement_Edit,
           "view_engagement"),
    Entity(EntityType.TEST, "dojo.Test", Permissions.Test_View, Permissions.Test_Edit, "view_test"),
    # A risk acceptance is seen through its engagement and changed with the Risk_Acceptance permission, as in OSS.
    Entity(EntityType.RISK_ACCEPTANCE, "dojo.Risk_Acceptance", Permissions.Engagement_View, Permissions.Risk_Acceptance,
           ""),
)}


def resolve(key):
    """The Entity for a Pro entity_type value or alias (asset, organization), or None."""
    key = ENTITY_ALIASES.get(key, key)
    return ENTITIES.get(key)


def entity_of(obj):
    """The Entity of a record object (Finding, Product, ...), or None for None or anything that is not a model."""
    meta = getattr(obj, "_meta", None)
    label = getattr(meta, "label", None)
    if label is None:
        return None
    return next((e for e in ENTITIES.values() if e.model == label), None)
