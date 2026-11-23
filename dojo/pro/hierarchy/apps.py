from django.apps import AppConfig


class HierarchyConfig(AppConfig):
    name = "dojo.pro.hierarchy"
    label = "pro_hierarchy"
    verbose_name = "Pro: Asset Hierarchy"

    def ready(self):
        from dojo.pro import hooks  # noqa: PLC0415 -- apps are ready
        from dojo.pro.hierarchy import admin, identity, signals  # noqa: F401, PLC0415 -- registers the admin and the receivers

        signals.connect()
        hooks.register_import_name_resolver(identity.follow_renames_and_moves)
