"""Backfill / recalculate finding priorities: ``manage.py pro_recalculate_priority [--engine ID | --product ID] [--async]``."""
from django.core.management.base import BaseCommand, CommandError

from dojo.pro.diagnostics.constants import Trigger
from dojo.pro.prioritization import services, tasks
from dojo.pro.prioritization.models import PrioritizationEngine


class Command(BaseCommand):
    help = "Score every active finding (or one engine's / one asset's) with its prioritization engine."

    def add_arguments(self, parser):
        parser.add_argument("--engine", type=int, help="Only findings of assets that use this engine id.")
        parser.add_argument("--product", type=int, help="Only findings of this asset id.")
        parser.add_argument("--async", action="store_true", dest="run_async",
                            help="Queue a Celery task instead of running here.")

    def handle(self, *args, **options):
        engine_id, product_id = options.get("engine"), options.get("product")
        if engine_id and product_id:
            msg = "Use --engine or --product, not both."
            raise CommandError(msg)
        if engine_id and not PrioritizationEngine.objects.filter(id=engine_id).exists():
            msg = f"No prioritization engine with id {engine_id}."
            raise CommandError(msg)
        if options["run_async"]:
            if engine_id:
                tasks.recalculate_engine.delay(engine_id, trigger=str(Trigger.CLI))
            elif product_id:
                tasks.recalculate_product_task.delay(product_id)
            else:
                tasks.recalculate_all.delay(trigger=str(Trigger.CLI))
            self.stdout.write("Recalculation queued.")
            return
        if engine_id:
            stats = tasks.recalculate_engine(engine_id, trigger=str(Trigger.CLI))
        elif product_id:
            stats = services.recalculate_product(product_id)
        else:
            stats = tasks.recalculate_all(trigger=str(Trigger.CLI))
        self.stdout.write(self.style.SUCCESS(
            f"Scored {stats['scored']} active findings: {stats['changed']} changed, "
            f"{stats['overridden']} overridden (kept), {stats['unscored_no_engine']} without an engine."))
