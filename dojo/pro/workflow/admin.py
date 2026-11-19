from django.contrib import admin

from dojo.pro.workflow.models import DedupePool, DedupePoolMembership, FindingMitigationPolicy, MitigationPolicy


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
