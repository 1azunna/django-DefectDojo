"""Leave RBAC (dojo/pro/guide/rbac.md §3.3-3.4): re-derive authorized_users from the memberships and clear RbacState."""
from django.core.management.base import BaseCommand

from dojo.pro.rbac import mode
from dojo.pro.rbac.switch_over import switch_back


class Command(BaseCommand):
    help = (
        "Prepare to unset DD_PRO_RBAC_ENABLED: make authorized_users match the memberships (direct and group) and "
        "clear the switch-over state. Global roles are not mirrored to the user flags unless --apply-global-roles "
        "(upstream 0268's mapping: an Owner global role makes a superuser; Writer, Maintainer or API_Importer makes "
        "staff; flags are only ever raised). Under OSS every listed user may edit, so Reader and API_Importer members "
        "gain write access: their count is printed."
    )
    requires_system_checks = []

    def add_arguments(self, parser):
        parser.add_argument("--apply-global-roles", action="store_true",
                            help="Also raise is_superuser / is_staff from global roles, as upstream 0268 did.")

    def handle(self, *args, **options):
        counts = switch_back(apply_global_roles=options["apply_global_roles"])
        self.stdout.write("Switched back:")
        for key, value in counts.items():
            self.stdout.write(f"  {key}: {value}")
        if mode.enabled():
            self.stdout.write("DD_PRO_RBAC_ENABLED is still set: until it is unset everywhere, only superusers have "
                              "object access. Run pro_rbac_switch_over to switch over again.")
