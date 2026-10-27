"""Run the Remediation Center grouping engine: ``manage.py regroup_remediation_actions [--product ID] [--async]``."""
from django.core.management.base import BaseCommand, CommandError

from dojo.models import Product
from dojo.pro.diagnostics.constants import Trigger
from dojo.pro.remediation import services, tasks


class Command(BaseCommand):
    help = "Group open findings into remediation actions and campaigns (every asset, or one)."

    def add_arguments(self, parser):
        parser.add_argument("--product", type=int, help="Only this asset id.")
        parser.add_argument("--async", action="store_true", dest="run_async",
                            help="Queue a Celery task instead of running here.")

    def handle(self, *args, **options):
        product_id = options.get("product")
        if product_id and not Product.objects.filter(id=product_id).exists():
            msg = f"No asset with id {product_id}."
            raise CommandError(msg)
        if options["run_async"]:
            if product_id:
                tasks.regroup_product_task.delay(product_id)
            else:
                tasks.regroup_all.delay(trigger=str(Trigger.CLI))
            self.stdout.write("Regroup queued.")
            return
        stats = services.regroup([product_id]) if product_id else tasks.regroup_all(trigger=str(Trigger.CLI))
        self.stdout.write(self.style.SUCCESS(
            f"Regrouped {stats.get('findings', 0)} open findings on {stats.get('assets', 0)} assets: "
            f"{stats.get('created', 0)} actions created, {stats.get('updated', 0)} updated, "
            f"{stats.get('completed', 0)} completed, {stats.get('reopened', 0)} reopened, "
            f"{stats.get('deleted', 0)} deleted."))
