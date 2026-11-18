from collections import Counter

from django.core.management.base import BaseCommand

from dojo.pro.compliance.services import evaluate_all, summarize
from dojo.pro.compliance.tasks import run_evaluation
from dojo.pro.diagnostics.constants import Trigger


class Command(BaseCommand):
    help = "Evaluate every enabled Scan Cadence policy now (synchronously) and print the counts."

    def handle(self, *args, **options):
        counts = run_evaluation(evaluate_all, trigger=Trigger.CLI, detail={"scope": "all"})
        self.stdout.write(summarize(Counter(counts)))
