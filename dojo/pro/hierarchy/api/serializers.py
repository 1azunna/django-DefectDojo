"""
Request and response bodies of Pro's v2 hierarchy endpoints, with Pro's names: the class names give the OpenAPI
component names (``LoadTreeRequestSerializer`` used as a request body is Pro's ``LoadTreeRequestRequest``), and the
response serializers render every body, so a response carries exactly Pro's fields.
"""
from rest_framework import serializers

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
    ``null`` detaches. Pro's other bulk fields, and ``dry_run: true``, are refused.
    """

    products = serializers.ListField(child=serializers.IntegerField(), max_length=MAX_BULK_ASSETS)
    prod_type = serializers.IntegerField(allow_null=True, required=False)
    parent = serializers.IntegerField(allow_null=True, required=False)
    move_children = serializers.BooleanField(default=True)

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
