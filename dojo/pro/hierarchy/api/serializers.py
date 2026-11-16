"""
Request and response bodies of Pro's v2 hierarchy endpoints, with Pro's names: the class names give the OpenAPI
component names (``LoadTreeRequestSerializer`` used as a request body is Pro's ``LoadTreeRequestRequest``), and the
response serializers render every body, so a response carries exactly Pro's fields.
"""
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from dojo.pro.hierarchy.models import PlanSource, PlanStatus

MAX_ROOT_NODE_IDS = 100
MAX_BULK_ASSETS = 500


def relationship_types():
    return serializers.ListField(child=serializers.CharField(min_length=1), required=False, default=list)


# --------------------------------------------------------------------------------------------------
# Requests
# --------------------------------------------------------------------------------------------------

class LoadTreeRequestSerializer(serializers.Serializer):
    root_node_ids = serializers.ListField(child=serializers.IntegerField(), min_length=1,
                                         max_length=MAX_ROOT_NODE_IDS)
    initial_depth = serializers.IntegerField(min_value=1, max_value=10, default=3)
    nodes_per_level = serializers.IntegerField(min_value=1, max_value=100, default=10)
    relationship_types = relationship_types()


class LoadForestRequestSerializer(serializers.Serializer):
    initial_depth = serializers.IntegerField(min_value=1, max_value=10, default=3)
    nodes_per_level = serializers.IntegerField(min_value=1, max_value=100, default=5)
    max_roots = serializers.IntegerField(min_value=1, max_value=100, default=25)
    relationship_types = relationship_types()


class ExpandNodeRequestSerializer(serializers.Serializer):
    node_id = serializers.IntegerField()
    depth = serializers.IntegerField(min_value=1, max_value=5, default=1)
    limit = serializers.IntegerField(min_value=1, max_value=100, default=10)
    offset = serializers.IntegerField(min_value=0, default=0)
    relationship_types = relationship_types()


class LoadTreeFromNodeRequestSerializer(serializers.Serializer):
    target_node_id = serializers.IntegerField()
    depth_up = serializers.IntegerField(min_value=0, max_value=10, default=2)
    depth_down = serializers.IntegerField(min_value=1, max_value=20, default=8)
    nodes_per_level = serializers.IntegerField(min_value=1, max_value=100, default=10)
    relationship_types = relationship_types()


class NodeStatsRequestSerializer(serializers.Serializer):
    node_id = serializers.IntegerField()


class StructureSummaryRequestSerializer(serializers.Serializer):
    limit = serializers.IntegerField(min_value=1, max_value=100, default=25)


class RemoveParentSerializer(serializers.Serializer):

    """
    ``orphan_child_children`` is required with no default, as in Pro: ``false`` moves the asset's children under its
    former parent, ``true`` makes each child a top-level asset.
    """

    orphan_child_children = serializers.BooleanField()


class BulkUpdateAssetSerializer(serializers.Serializer):

    """
    The hierarchy fields of Pro's bulk update. ``prod_type`` is applied when not null; ``parent`` when present, and
    ``null`` detaches; ``dry_run`` returns the change plan diff instead. Pro's other bulk fields are refused.
    """

    products = serializers.ListField(child=serializers.IntegerField(), max_length=MAX_BULK_ASSETS)
    prod_type = serializers.IntegerField(allow_null=True, required=False)
    parent = serializers.IntegerField(allow_null=True, required=False)
    move_children = serializers.BooleanField(default=True)
    dry_run = serializers.BooleanField(default=False, help_text=(
        "Write nothing and return the change plan diff this request would apply: every field change, the "
        "descendants that move along, the parent links a move removes, the organizations whose priority is "
        "recalculated, and every refused asset."))

    def validate(self, attrs):
        if attrs.get("prod_type") is None and "parent" not in attrs:
            msg = "Set at least one field to update."
            raise serializers.ValidationError(msg)
        return attrs


# --------------------------------------------------------------------------------------------------
# Responses
# --------------------------------------------------------------------------------------------------

class ProErrorResponseSerializer(serializers.Serializer):
    detail = serializers.CharField()
    code = serializers.CharField()
    feature = serializers.CharField(required=False)


class NodeSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    url = serializers.CharField(read_only=True)
    parent_id = serializers.IntegerField(allow_null=True, required=False)
    relationship = serializers.CharField(allow_null=True, required=False)
    level = serializers.IntegerField(allow_null=True, required=False)
    has_more_children = serializers.BooleanField()
    total_children = serializers.IntegerField()
    findings_count = serializers.IntegerField(read_only=True)
    direct_findings_count = serializers.IntegerField(required=False)
    indirect_findings_count = serializers.IntegerField(required=False)
    asset_type = serializers.CharField(allow_null=True, read_only=True)
    asset_type_label = serializers.CharField(allow_null=True, read_only=True)
    asset_type_icon = serializers.CharField(allow_null=True, read_only=True)
    permissions = serializers.DictField(read_only=True)


class EdgeSerializer(serializers.Serializer):
    source_id = serializers.IntegerField()
    target_id = serializers.IntegerField()
    relationship_code = serializers.CharField()
    relationship_label = serializers.CharField()


class TreeSerializer(serializers.Serializer):
    root = NodeSerializer()
    nodes = NodeSerializer(many=True)
    edges = EdgeSerializer(many=True)


class RelationshipSerializer(serializers.Serializer):
    code = serializers.CharField()
    forward = serializers.CharField()
    reverse = serializers.CharField()
    forward_collective = serializers.CharField(required=False)
    reverse_collective = serializers.CharField(required=False)
    description = serializers.CharField(required=False)


class LoadTreeResponseSerializer(serializers.Serializer):
    trees = TreeSerializer(many=True)
    relationships = RelationshipSerializer(many=True)


class LoadForestResponseSerializer(serializers.Serializer):
    trees = TreeSerializer(many=True)
    relationships = RelationshipSerializer(many=True)
    total_roots = serializers.IntegerField()
    has_more_roots = serializers.BooleanField()
    unconnected_count = serializers.IntegerField()


class ExpandNodeResponseSerializer(serializers.Serializer):
    nodes = NodeSerializer(many=True)
    edges = EdgeSerializer(many=True)
    has_more = serializers.BooleanField()
    total = serializers.IntegerField()


class LoadTreeFromNodeResponseSerializer(serializers.Serializer):
    tree = TreeSerializer()
    highlight_node_id = serializers.IntegerField()
    target_level = serializers.IntegerField()


class NodeStatsResponseSerializer(serializers.Serializer):
    node_id = serializers.IntegerField()
    direct_findings = serializers.IntegerField(min_value=0)
    indirect_findings = serializers.IntegerField(min_value=0)
    descendant_count = serializers.IntegerField(min_value=0)
    direct_by_severity = serializers.DictField(child=serializers.IntegerField(min_value=0))
    indirect_by_severity = serializers.DictField(child=serializers.IntegerField(min_value=0))


class AssetReferenceSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    url = serializers.CharField(read_only=True)


class OrganizationReferenceSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    url = serializers.CharField(read_only=True)


class DuplicateNameSerializer(serializers.Serializer):
    name = serializers.CharField()
    asset_ids = serializers.ListField(child=serializers.IntegerField(), min_length=2)


class StructureSummaryTotalsSerializer(serializers.Serializer):
    organizations = serializers.IntegerField(min_value=0)
    assets = serializers.IntegerField(min_value=0)
    roots = serializers.IntegerField(min_value=0)
    max_depth = serializers.IntegerField(min_value=0)


class StructureSummaryOrphansSerializer(serializers.Serializer):
    count = serializers.IntegerField(min_value=0)
    examples = AssetReferenceSerializer(many=True)


class StructureSummaryDuplicateNamesSerializer(serializers.Serializer):
    count = serializers.IntegerField(min_value=0)
    examples = DuplicateNameSerializer(many=True)


class StructureSummaryEmptyOrganizationsSerializer(serializers.Serializer):
    count = serializers.IntegerField(min_value=0)
    examples = OrganizationReferenceSerializer(many=True)


class StructureSummaryResponseSerializer(serializers.Serializer):
    totals = StructureSummaryTotalsSerializer()
    orphans = StructureSummaryOrphansSerializer()
    duplicate_names = StructureSummaryDuplicateNamesSerializer()
    organizations_without_assets = StructureSummaryEmptyOrganizationsSerializer()


class BulkUpdateResultSerializer(serializers.Serializer):
    updated = serializers.IntegerField(help_text="Assets named in the request that changed.")
    unchanged = serializers.IntegerField(help_text="Assets named in the request that already matched.")
    descendants_moved = serializers.IntegerField(
        help_text="Descendants that moved to the new organization along with an asset in the request.")
    parent_links_removed = serializers.IntegerField(
        help_text="Parent edges removed because a move left them crossing organizations.")


class BulkUpdateErrorSerializer(serializers.Serializer):
    product = serializers.IntegerField(allow_null=True)
    name = serializers.CharField(required=False)
    field = serializers.CharField()
    message = serializers.CharField()


class BulkUpdateRejectedSerializer(serializers.Serializer):
    detail = serializers.CharField()
    errors = BulkUpdateErrorSerializer(many=True)


class BulkDryRunSerializer(serializers.Serializer):

    """The 200 body of a bulk update dry run: the change plan diff (see /api/v2/hierarchy/plans/)."""

    summary = serializers.DictField(child=serializers.IntegerField())
    organizations_created = serializers.ListField(child=serializers.DictField())
    changes = serializers.ListField(child=serializers.DictField())
    parent_links_removed = serializers.ListField(child=serializers.DictField())
    memberships = serializers.ListField(child=serializers.DictField())
    recalculation = serializers.DictField()
    errors = serializers.ListField(child=serializers.DictField())
    ops = serializers.ListField(child=serializers.DictField())


# --------------------------------------------------------------------------------------------------
# Change Plans (/api/v2/hierarchy/plans/): Pro's PlanList, PlanDetail, PlanCreateRequest, PlanUploadRequest,
# PlanApplyRequest, PlanRebuildRequest, PlanRefused, PlanStale, PlanLocked
# --------------------------------------------------------------------------------------------------

MAX_PLAN_OPS = 10_000
OPS_HELP = (
    "The operations, applied in a fixed order whatever their order here: organizations are created, assets are "
    "created, assets move to their organization (taking their subtree along unless move_children is false), parents "
    'are set (checked against the new organization), then fields are set. Each is an object with an "op" key: '
    "create_organization {name}; create_asset {name, organization, description, parent}; set_organization {asset, "
    "organization, move_children}; set_parent {asset, parent (null detaches)}; set_fields {asset, fields} where "
    "fields holds any of business_criticality, user_records, revenue, external_audience, internet_accessible, "
    "prioritization_engine, sla_configuration, lifecycle (the option's value, such as retirement, or its id), "
    "technical_contact, team_manager, product_manager, tags_add, tags_remove. Pro's other operations (memberships, "
    "renames, organization updates, finding moves, hosts, deduplication pools, merges) and set_fields asset_type are "
    'reported with code unsupported. A reference is an id (12 or {"id": 12}) or, when the id is not known, '
    '{"match": {"name": "..."}} (users match on "username"). An organization or asset the plan creates '
    "is referenced by its name. At most 10000 operations.")


class _UserSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    username = serializers.CharField()


class PlanListSerializer(serializers.Serializer):

    """A plan without its operations and diff, for the list."""

    id = serializers.IntegerField(read_only=True)
    name = serializers.CharField(read_only=True)
    status = serializers.ChoiceField(choices=PlanStatus.choices, read_only=True)
    source = serializers.ChoiceField(choices=PlanSource.choices, read_only=True)
    summary = serializers.DictField(child=serializers.IntegerField(), read_only=True)
    inverse_of = serializers.IntegerField(source="inverse_of_id", read_only=True, allow_null=True, label="Undoes")
    suggestion = serializers.SerializerMethodField()
    created_by = _UserSerializer(read_only=True, allow_null=True)
    created_at = serializers.DateTimeField(read_only=True, label="Created")
    applied_by = _UserSerializer(read_only=True, allow_null=True)
    apply_started_at = serializers.DateTimeField(read_only=True, allow_null=True, label="Apply started")
    applied_at = serializers.DateTimeField(read_only=True, allow_null=True, label="Apply finished")
    updated_at = serializers.DateTimeField(read_only=True, label="Updated")

    @extend_schema_field(serializers.IntegerField(allow_null=True, read_only=True))
    def get_suggestion(self, plan):
        return plan.suggestion_id

    def to_representation(self, plan):
        data = super().to_representation(plan)
        request = self.context.get("request")
        if request is not None and type(self) is PlanListSerializer:
            from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- plans imports the services this module serves

            # Counted from what the viewer may see (a page's summaries come with the context, in one lookup).
            summaries = self.context.get("summaries") or {}
            data["summary"] = summaries[plan.id] if plan.id in summaries else plans.summary_for(plan, request.user)
        return data


class PlanDetailSerializer(PlanListSerializer):

    """A plan with its operations, its diff and the record of an apply."""

    ops = serializers.SerializerMethodField(label="Operations")
    diff = serializers.SerializerMethodField()
    result = serializers.SerializerMethodField()

    @extend_schema_field(serializers.JSONField(read_only=True, label="Operations"))
    def get_ops(self, plan):
        from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- plans imports the services this module serves

        return plans.redact_ops(plan, self.context["request"].user)

    @extend_schema_field(serializers.JSONField(read_only=True))
    def get_diff(self, plan):
        return self.redacted(plan)[0]

    @extend_schema_field(serializers.JSONField(read_only=True))
    def get_result(self, plan):
        return self.redacted(plan)[1]

    def redacted(self, plan):
        if not hasattr(self, "_redacted"):
            from dojo.pro.hierarchy import plans  # noqa: PLC0415 -- plans imports the services this module serves

            self._redacted = plans.redact(plan, self.context["request"].user)
        return self._redacted

    def to_representation(self, plan):
        data = super().to_representation(plan)
        data["summary"] = data["diff"].get("summary", data["summary"]) if data["diff"] else data["summary"]
        return data


class PlanCreateSerializer(serializers.Serializer):
    name = serializers.CharField(min_length=1, max_length=255, help_text="A name to recognize the plan by in the list.")
    ops = serializers.ListField(child=serializers.JSONField(), max_length=MAX_PLAN_OPS, help_text=OPS_HELP)


class PlanUploadSerializer(serializers.Serializer):
    name = serializers.CharField(min_length=1, max_length=255)
    file = serializers.FileField(help_text=(
        "Instead of JSON, upload an asset CSV as multipart form data (a file field named file, plus name). One row "
        "per asset, columns: asset_id, asset_name, organization, parent_id, parent_name, asset_type, "
        "business_criticality, user_records, revenue, external_audience, internet_accessible, prioritization_engine, "
        "sla_configuration, technical_contact, team_manager, product_manager, tags_add, tags_remove. asset_id wins "
        "over asset_name and parent_id over parent_name; an empty cell or a missing row changes nothing; null clears "
        "a value (parent_id null detaches); tags_add and tags_remove take comma-separated tags. At most 10000 rows; "
        "operations that change nothing are left out of the stored plan. At most 10 MiB (10485760 bytes) and 4000 "
        "characters per cell; a file over either is refused with 400 under file."))


class PlanApplySerializer(serializers.Serializer):
    acknowledge_merge = serializers.BooleanField(default=False, help_text=(
        "Accepted for Pro's contract; this server has no merge_assets, so no plan needs it."))
    acknowledge_access = serializers.BooleanField(default=False, help_text=(
        "Accepted for Pro's contract; this server has no merge_assets, so no plan needs it."))


class PlanRebuildSerializer(serializers.Serializer):
    exclude_ops = serializers.ListField(child=serializers.IntegerField(min_value=0), max_length=MAX_PLAN_OPS,
                                        required=False, default=list,
                                        help_text="Operation indexes (the plan's ops order) to leave out of the new "
                                                  "draft.")


class PlanRefusedSerializer(serializers.Serializer):
    detail = serializers.CharField()
    errors = serializers.ListField(child=serializers.DictField(), required=False)
    code = serializers.CharField(required=False, help_text=(
        "advisor_plan: the plan belongs to a hierarchy suggestion; act on it from there."))
    acknowledgments = serializers.ListField(child=serializers.CharField(), required=False)
    suggestion = serializers.IntegerField(allow_null=True, required=False)


class PlanStaleSerializer(serializers.Serializer):
    detail = serializers.CharField()
    drift = serializers.ListField(child=serializers.DictField(), help_text=(
        "The recorded entries the current state no longer matches, and effects the plan would now have that were not "
        "reviewed."))


class PlanLockedSerializer(serializers.Serializer):
    detail = serializers.CharField()
    locked = serializers.ListField(child=serializers.DictField(), help_text=(
        "The operations refused because their asset is held by a running SLA recalculation."))
