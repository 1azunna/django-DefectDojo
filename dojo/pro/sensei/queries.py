"""Authorization-scoped querysets for the Sensei pages."""
from dojo.authorization.authorization import user_has_global_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.pro.sensei.models import SenseiRepository
from dojo.product.queries import get_authorized_products


def authorized_repositories(user):
    return (SenseiRepository.objects
            .filter(product__in=get_authorized_products(Permissions.Product_View, user))
            .select_related("product__prod_type", "product__pro_sensei_settings")
            .order_by("full_name", "id"))


def editable_products(user):
    return get_authorized_products(Permissions.Product_Edit, user)


def repository_rows(repositories, user, ai_settings) -> list[dict]:
    """One dict per repository with the per-row flags the Targets tab needs, without a query per row."""
    from dojo.pro.sensei.services import asset_opted_in  # noqa: PLC0415 -- services imports this module

    repositories = list(repositories)
    editable = set()
    if user_has_global_permission(user, Permissions.Product_Edit):
        editable = set(editable_products(user).filter(id__in={r.product_id for r in repositories})
                       .values_list("id", flat=True))
    return [{"repo": repo, "opted_in": asset_opted_in(repo.product, ai_settings),
             "can_edit": repo.product_id in editable} for repo in repositories]
