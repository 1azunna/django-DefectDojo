"""Switch authorization over to roles (dojo/pro/guide/rbac.md §3.2): authorized_users entries become Reader memberships."""
from django.core.management.base import BaseCommand, CommandError

from dojo.pro.rbac import mode
from dojo.pro.rbac.switch_over import switch_over


class Command(BaseCommand):
    help = (
        "Switch authorization over to RBAC roles: snapshot the legacy role tables, prune memberships authorized_users "
        "does not back and cap the rest at Reader, drop group and global grants, make every authorized_users entry a "
        "Reader membership and every non-superuser staff user a global Maintainer. One transaction; a second run "
        "changes nothing. Refuses unless DD_PRO_RBAC_ENABLED is set."
    )
    # pro_rbac.E002 reports exactly the state this command clears, so it must run whatever the checks say.
    requires_system_checks = []

    def add_arguments(self, parser):
        parser.add_argument("--dry-run", action="store_true", help="Print what would change and write nothing.")
        parser.add_argument("--if-enabled", action="store_true",
                            help="Do nothing (and succeed) when DD_PRO_RBAC_ENABLED is unset; for the initializer.")

    def handle(self, *args, **options):
        if not mode.enabled():
            if options["if_enabled"]:
                self.stdout.write("RBAC mode is off (DD_PRO_RBAC_ENABLED unset): nothing to do.")
                return
            msg = "DD_PRO_RBAC_ENABLED is not set: refusing to switch over. Set it in every container first."
            raise CommandError(msg)
        result = switch_over(by="manage.py pro_rbac_switch_over", dry_run=options["dry_run"])
        if result["already"] is not None:
            state = result["already"]
            self.stdout.write(f"Already switched over at {state.switched_over_at.isoformat()}: nothing to do.")
            return
        prefix = "Dry run, nothing written. Would change:" if options["dry_run"] else "Switched over:"
        self.stdout.write(prefix)
        for key, value in result["counts"].items():
            self.stdout.write(f"  {key}: {value}")
