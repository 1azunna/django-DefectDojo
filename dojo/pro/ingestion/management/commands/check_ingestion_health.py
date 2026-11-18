from collections import Counter

from django.core.management.base import BaseCommand

from dojo.pro.diagnostics.constants import Trigger
from dojo.pro.ingestion.services import summarize
from dojo.pro.ingestion.tasks import run_check


class Command(BaseCommand):
    help = "Run the Ingestion Health check now (synchronously) and print the counts."

    def handle(self, *args, **options):
        counts = run_check(trigger=Trigger.CLI)
        if counts.get("disabled"):
            self.stdout.write("Ingestion health is switched off: nothing was checked.")
            return
        self.stdout.write(summarize(Counter(counts)))
