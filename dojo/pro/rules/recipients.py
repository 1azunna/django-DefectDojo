"""
Restrict Triage Engine emails to DefectDojo users (Pro's ``restrict_outbound_email``), on unless a superuser turns
it off under Triage Engine Settings.

An address belongs to a DefectDojo user when it equals, ignoring case, the email of an active user. The rule is
enforced twice:

* when a rule is saved (``unknown_addresses``): every Send an Email recipient must be the address of an active user
  the author can see. The users list is the only page that shows addresses, so an author who may not open it (OSS
  ``auth.view_user``) can name only their own address. Every refusal reads the same, so a save never tells such an
  author whether an address belongs to someone;
* when the email is sent (``refused_addresses``): every recipient must be an active user who can see each finding
  and each asset (On a Missing Scan items) the delivery lists. One refused recipient stops the whole email, so nothing goes out to anyone and the delivery
  log records why. A user and an outside address are refused with the same words.
"""
from django.db.models.functions import Lower

from dojo.authorization.authorization import user_has_configuration_permission
from dojo.authorization.roles_permissions import Permissions
from dojo.finding.queries import get_authorized_findings
from dojo.models import Dojo_User, Finding, Product
from dojo.pro.archived import live
from dojo.pro.rules.models import Rule, TriageEngineSettings
from dojo.product.queries import get_authorized_products


def restricted():
    """Whether Triage Engine emails may go only to DefectDojo users (the instance setting, on by default)."""
    return TriageEngineSettings.load().restrict_email_to_users


def _key(address):
    return str(address).strip().lower()


def _active_users(addresses, users=None):
    """Active users whose email is one of ``addresses`` (ignoring case), as {lowercased email: [users]}."""
    keys = {_key(a) for a in addresses if "@" in str(a)}
    found = {}
    if not keys:
        return found
    users = Dojo_User.objects.filter(is_active=True) if users is None else users
    for user in users.annotate(email_key=Lower("email")).filter(email_key__in=keys).order_by("id"):
        found.setdefault(user.email_key, []).append(user)
    return found


def unknown_addresses(addresses, author):
    """The ``addresses`` that are not the email of an active user ``author`` can see, in their given order."""
    users = Dojo_User.objects.filter(is_active=True)
    if not user_has_configuration_permission(author, "auth.view_user"):
        users = users.filter(id=getattr(author, "id", None))
    known = _active_users(addresses, users)
    return [a for a in addresses if _key(a) not in known]


def refused_addresses(addresses, finding_ids, product_ids=()):
    """The ``addresses`` with no active user who can see every listed finding and asset that still exists."""
    existing = set(Finding.objects.filter(id__in=finding_ids).values_list("id", flat=True))
    assets = set(Product.objects.filter(id__in=product_ids).values_list("id", flat=True)) if product_ids else set()
    allowed = set()
    for key, users in _active_users(addresses).items():
        for user in users:
            visible = live(get_authorized_findings(Permissions.Finding_View, user=user)).filter(id__in=existing)
            visible_assets = live(get_authorized_products(Permissions.Product_View, user)).filter(id__in=assets)
            if (not existing or visible.count() == len(existing)) and (
                    not assets or visible_assets.count() == len(assets)):
                allowed.add(key)
                break
    return [a for a in addresses if _key(a) not in allowed]


def rules_with_outside_addresses():
    """[(rule, addresses)] for every rule whose Send an Email nodes name an address no active user has (superusers' view)."""
    named = []
    for rule in Rule.objects.order_by("name").only("id", "name", "enabled", "graph"):
        addresses = [str(a) for node in (rule.graph or {}).get("nodes") or [] if node.get("type") == "notify.email"
                     for a in (node.get("config") or {}).get("recipients") or []]
        if addresses:
            named.append((rule, addresses))
    known = _active_users([a for _rule, addresses in named for a in addresses])
    return [(rule, outside) for rule, addresses in named
            if (outside := list(dict.fromkeys(a for a in addresses if _key(a) not in known)))]
