"""Rebuild the posture ledger for past days from finding history (rows are flagged as reconstructed)."""
from django.core.management.base import BaseCommand, CommandError

from dojo.pro.command_center import ledger


class Command(BaseCommand):
    help = (
        "Reconstruct the Command Center posture ledger for the past N days from finding dates. Live rows written "
        "by the daily snapshot are never overwritten. With --snapshot, today's live row is written as well."
    )

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=365, help="How many past days to rebuild (default 365).")
        parser.add_argument("--product", type=int, action="append", dest="products",
                            help="Limit to one asset id (repeatable).")
        parser.add_argument("--snapshot", action="store_true", help="Also write today's live snapshot.")

    def handle(self, *args, **options):
        days = options["days"]
        if not 1 <= days <= 3650:
            msg = "--days must be between 1 and 3650"
            raise CommandError(msg)
        result = ledger.reconstruct(days, product_ids=options["products"])
        self.stdout.write(
            f"Reconstructed {result['written']} rows from {result['first']} to {result['last']} "
            f"({result['kept_live']} live rows kept).",
        )
        if options["snapshot"]:
            written = ledger.snapshot(product_ids=options["products"])
            self.stdout.write(f"Snapshot: {written} live rows for today.")
