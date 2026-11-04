from django.core.management.base import BaseCommand, CommandError

from dojo.models import Dojo_User
from dojo.pro.identity import mfa


class Command(BaseCommand):
    help = "Remove a user's multi-factor authentication (authenticator and recovery codes). The user is notified."

    def add_arguments(self, parser):
        who = parser.add_mutually_exclusive_group(required=True)
        who.add_argument("--username")
        who.add_argument("--user-id", type=int)
        who.add_argument("--email", help="Case-insensitive.")
        parser.add_argument("--no-input", action="store_false", dest="interactive", help="Do not ask to confirm.")

    def handle(self, *args, username=None, user_id=None, email=None, interactive=True, **options):
        if username is not None:
            users = Dojo_User.objects.filter(username=username)
        elif user_id is not None:
            users = Dojo_User.objects.filter(pk=user_id)
        else:
            users = Dojo_User.objects.filter(email__iexact=email)
        matches = list(users[:2])
        if not matches:
            msg = "No such user."
            raise CommandError(msg)
        if len(matches) > 1:
            msg = "More than one user has that email address; use --username or --user-id."
            raise CommandError(msg)
        target = matches[0]
        if interactive:
            answer = input(f"Remove multi-factor authentication for {target.username}? [y/N] ")
            if answer.strip().lower() not in {"y", "yes"}:
                self.stdout.write("Cancelled. Nothing was changed.")
                return
        if mfa.reset(target, acting_user=None):
            self.stdout.write(self.style.SUCCESS(f"Removed multi-factor authentication for {target.username}."))
        else:
            self.stdout.write(f"{target.username} has no multi-factor authentication set up. Nothing was changed.")
