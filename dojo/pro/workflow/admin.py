from django.contrib import admin

from dojo.pro.workflow.models import (
    DedupePool,
    DedupePoolMembership,
    FindingMitigationPolicy,
    MatchingOverride,
    MitigationPolicy,
    RehashRun,
)


@admin.register(MitigationPolicy)
class MitigationPolicyAdmin(admin.ModelAdmin):
    list_display = ("id", "title", "is_default", "updated")
    search_fields = ("title",)


@admin.register(FindingMitigationPolicy)
class FindingMitigationPolicyAdmin(admin.ModelAdmin):
    list_display = ("finding", "policy", "set_by", "updated")
    raw_id_fields = ("finding", "set_by")


@admin.register(DedupePool)
class DedupePoolAdmin(admin.ModelAdmin):
    list_display = ("id", "name", "originals_policy", "designated_product", "updated")
    search_fields = ("name",)
    raw_id_fields = ("designated_product",)


@admin.register(DedupePoolMembership)
class DedupePoolMembershipAdmin(admin.ModelAdmin):
    list_display = ("pool", "product", "kind", "origin", "created_by", "created")
    list_filter = ("kind", "origin")
    raw_id_fields = ("product", "created_by")


# Matching Configuration is changed on its page (review, acknowledgement, rehash); the admin only lists it.
@admin.register(MatchingOverride)
class MatchingOverrideAdmin(admin.ModelAdmin):
    list_display = ("scan_type", "hash_fields", "updated_by", "updated")
    search_fields = ("scan_type",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(RehashRun)
class RehashRunAdmin(admin.ModelAdmin):
    list_display = ("scan_type", "kind", "status", "phase", "batches_done", "batches_total", "created", "finished")
    list_filter = ("status",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
