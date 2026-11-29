"""Pro's v2 hierarchy suggestion and health components (HierarchySuggestionList, ...Detail, ...Draft, requests)."""
from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from dojo.pro.hierarchy.models import Confidence, DismissReason, LabelVerdict, ScopeType, SuggestionStatus


class HierarchySuggestionPlanRefSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    status = serializers.CharField()
    source = serializers.CharField()
    applied_at = serializers.DateTimeField(allow_null=True)
    summary = serializers.DictField(required=False)


class HierarchySuggestionListSerializer(serializers.Serializer):

    """
    A suggestion as the list shows it: what renders the title and the row, no members. Organization references in
    ``params`` and ``facts`` name only Organizations the reader can edit (an Organization's suggestions are theirs).
    """

    id = serializers.IntegerField(read_only=True)
    check = serializers.CharField(source="check_key", read_only=True)
    check_version = serializers.IntegerField(read_only=True)
    kind = serializers.CharField(read_only=True)
    status = serializers.ChoiceField(choices=SuggestionStatus.choices, read_only=True)
    step = serializers.IntegerField(read_only=True)
    informational = serializers.BooleanField(read_only=True)
    previewable = serializers.BooleanField(read_only=True)
    scope_type = serializers.ChoiceField(choices=ScopeType.choices, read_only=True)
    scope_id = serializers.IntegerField(read_only=True, allow_null=True)
    target_key = serializers.CharField(read_only=True)
    params = serializers.JSONField(read_only=True)
    facts = serializers.JSONField(read_only=True)
    assets_affected = serializers.IntegerField(read_only=True)
    confidence = serializers.ChoiceField(choices=Confidence.choices, read_only=True)
    fallback_title = serializers.CharField(read_only=True)
    fallback_rationale = serializers.CharField(read_only=True)
    dismiss_reason = serializers.ChoiceField(choices=DismissReason.choices, read_only=True, allow_blank=True)
    remind_at = serializers.DateTimeField(read_only=True, allow_null=True)
    reappeared_from = serializers.IntegerField(source="reappeared_from_id", read_only=True, allow_null=True)
    status_changed_at = serializers.DateTimeField(read_only=True, allow_null=True)
    created_at = serializers.DateTimeField(read_only=True)
    updated_at = serializers.DateTimeField(read_only=True)
    last_seen_at = serializers.DateTimeField(read_only=True, allow_null=True)
    applied = serializers.JSONField(read_only=True, allow_null=True)

    # Computed for the viewer at read time (suggestions.View): the stored values count every asset.
    PRESENTED = ("params", "facts", "assets_affected", "confidence", "informational", "previewable", "fallback_title",
                 "fallback_rationale")

    def presented(self, suggestion):
        return self.context["view"].present(suggestion)

    def to_representation(self, suggestion):
        data = super().to_representation(suggestion)
        presented = self.presented(suggestion) or {}
        for name in self.PRESENTED:
            data[name] = presented.get(name)
        if isinstance(data.get("applied"), dict):
            data["applied"] = {key: value for key, value in data["applied"].items() if key != "summary"}
        return data


class HierarchySuggestionDraftSerializer(serializers.Serializer):

    """A draft as the viewer may see it now (``suggestions.present_draft``)."""

    id = serializers.IntegerField()
    revision = serializers.IntegerField(help_text="Bumped by every preview; apply names the one it reviewed.")
    edits = serializers.JSONField()
    review = serializers.JSONField()
    plan = HierarchySuggestionPlanRefSerializer(allow_null=True, read_only=True)
    expires_at = serializers.DateTimeField()


class HierarchySuggestionDetailSerializer(HierarchySuggestionListSerializer):

    """
    A suggestion with what its review page needs besides the groups: its plans and the viewer's current draft.
    This build has no connector placement options, Keep It Tidy rules or source changes, so those are empty.
    """

    source_changes = serializers.SerializerMethodField()
    review_state = serializers.SerializerMethodField()
    keep_tidy_rule = serializers.SerializerMethodField()
    created_rule = serializers.SerializerMethodField()
    dismiss_note = serializers.CharField(read_only=True)
    options = serializers.SerializerMethodField()
    dimensions = serializers.SerializerMethodField()
    prevention = serializers.SerializerMethodField()
    plans = serializers.SerializerMethodField()
    draft = serializers.SerializerMethodField()
    phone_apply_max_assets = serializers.SerializerMethodField()

    def _draft(self, suggestion):
        return self.context.get("draft")

    @extend_schema_field(serializers.ListField(child=serializers.DictField(), read_only=True))
    def get_source_changes(self, suggestion):
        return []

    @extend_schema_field(serializers.JSONField(read_only=True, allow_null=True))
    def get_review_state(self, suggestion):
        draft = self._draft(suggestion)
        return draft["review"] if draft is not None else None

    @extend_schema_field(serializers.DictField(read_only=True, allow_null=True))
    def get_keep_tidy_rule(self, suggestion):
        return None

    @extend_schema_field(serializers.DictField(read_only=True, allow_null=True))
    def get_created_rule(self, suggestion):
        return None

    @extend_schema_field(serializers.ListField(child=serializers.DictField(), read_only=True))
    def get_options(self, suggestion):
        return []

    @extend_schema_field(serializers.ListField(child=serializers.DictField(), read_only=True))
    def get_dimensions(self, suggestion):
        found = {}
        for group in (self.presented(suggestion) or {}).get("groups", []):
            for dimension in group.get("dimensions", []):
                found[dimension] = found.get(dimension, 0) + 1
        return [{"key": key, "groups": count} for key, count in sorted(found.items())]

    @extend_schema_field(serializers.ListField(child=serializers.DictField(), read_only=True))
    def get_prevention(self, suggestion):
        return []

    @extend_schema_field(HierarchySuggestionPlanRefSerializer(many=True, read_only=True))
    def get_plans(self, suggestion):
        return self.context.get("plans", [])

    @extend_schema_field(HierarchySuggestionDraftSerializer(read_only=True, allow_null=True))
    def get_draft(self, suggestion):
        draft = self._draft(suggestion)
        return HierarchySuggestionDraftSerializer(draft).data if draft is not None else None

    @extend_schema_field(serializers.IntegerField(read_only=True))
    def get_phone_apply_max_assets(self, suggestion):
        return self.context["view"].config.phone_apply_max_assets


class HierarchySuggestionAssetRefSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()


class HierarchySuggestionGroupSerializer(serializers.Serializer):

    """A group of the fix as the viewer sees it: only assets they can see are counted or named."""

    gid = serializers.CharField()
    name = serializers.CharField()
    lands_in = serializers.ChoiceField(choices=["new", "existing"])
    existing_id = serializers.IntegerField(allow_null=True)
    excluded = serializers.BooleanField()
    members = serializers.IntegerField(help_text="Members you can see, included or not.")
    members_included = serializers.IntegerField()
    examples = HierarchySuggestionAssetRefSerializer(many=True)
    dimensions = serializers.ListField(child=serializers.CharField())


class HierarchySuggestionGroupsSerializer(serializers.Serializer):
    count = serializers.IntegerField()
    members_total = serializers.IntegerField(help_text="Every group's members you can see, added up.")
    results = HierarchySuggestionGroupSerializer(many=True)


class HierarchySuggestionMemberSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    state = serializers.ChoiceField(choices=["included", "excluded", "moved"])
    reason = serializers.CharField()


class HierarchySuggestionMembersSerializer(serializers.Serializer):
    count = serializers.IntegerField(help_text="Members of the group you can see.")
    results = HierarchySuggestionMemberSerializer(many=True)


class HierarchySuggestionRowsSerializer(serializers.Serializer):
    count = serializers.IntegerField(help_text="Rows you can see.")
    filters = serializers.DictField(child=serializers.IntegerField(), help_text="Your rows behind each filter.")
    results = serializers.ListField(child=serializers.DictField())


class PaginatedHierarchySuggestionListListSerializer(serializers.Serializer):
    count = serializers.IntegerField()
    next = serializers.URLField(allow_null=True, required=False)
    previous = serializers.URLField(allow_null=True, required=False)
    results = HierarchySuggestionListSerializer(many=True)


class HierarchyTouchingSerializer(serializers.Serializer):
    count = serializers.IntegerField(help_text="Every one that touches it, the hidden ones left out.")
    results = HierarchySuggestionListSerializer(many=True, help_text="The first few, most assets affected first.")


class SuggestionListQuerySerializer(serializers.Serializer):
    tab = serializers.ChoiceField(choices=["applied", "dismissed", "open"], required=False, default="open")
    check = serializers.CharField(required=False, allow_blank=True)
    connector_config = serializers.IntegerField(required=False)
    actionable = serializers.BooleanField(required=False, default=False)


class PagedQuerySerializer(serializers.Serializer):
    limit = serializers.IntegerField(min_value=1, max_value=200, required=False, default=50)
    offset = serializers.IntegerField(min_value=0, required=False, default=0)
    search = serializers.CharField(required=False, allow_blank=True, default="", max_length=255)


class GroupsQuerySerializer(PagedQuerySerializer):
    ordering = serializers.ChoiceField(choices=["", "-members"], required=False, default="")


class RowsQuerySerializer(PagedQuerySerializer):
    filter = serializers.CharField(required=False, allow_blank=True, default="", max_length=64)


class TouchingQuerySerializer(serializers.Serializer):
    actionable = serializers.BooleanField(required=False, default=False)
    assets = serializers.CharField(required=False, allow_blank=True, default="")
    checks = serializers.CharField(required=False, allow_blank=True, default="")
    connector_config = serializers.IntegerField(required=False)
    limit = serializers.IntegerField(min_value=1, max_value=5, required=False, default=3)
    organizations = serializers.CharField(required=False, allow_blank=True, default="")

    def _ids(self, value, name):
        try:
            return sorted({int(part) for part in value.split(",") if part.strip()})[:200]
        except ValueError:
            message = f"{name} takes ids, comma separated."
            raise serializers.ValidationError(message) from None

    def validate_assets(self, value):
        return self._ids(value, "assets")

    def validate_organizations(self, value):
        return self._ids(value, "organizations")

    def validate_checks(self, value):
        return [part.strip() for part in value.split(",") if part.strip()][:20]


class HierarchySuggestionDismissSerializer(serializers.Serializer):
    reason = serializers.ChoiceField(choices=DismissReason.choices)
    note = serializers.CharField(required=False, allow_blank=True, default="", max_length=2000)
    remind = serializers.BooleanField(required=False, default=False, help_text="For intentional: ask again in 90 days.")


class HierarchySuggestionSnoozeSerializer(serializers.Serializer):
    days = serializers.IntegerField(min_value=1, max_value=365, required=False, default=30)


class HierarchySuggestionEditsSerializer(serializers.Serializer):
    edits = serializers.JSONField(required=False, default=dict, help_text=(
        'The reviewer\'s edits: {"group_renames": {"<gid>": "name"}, "groups_excluded": ["<gid>"], '
        '"members_excluded": [<asset id>], "member_moves": {"<asset id>": "<gid>"}}. A gid is a group\'s id from the '
        "groups list."))


class HierarchySuggestionApplySerializer(serializers.Serializer):
    draft_id = serializers.IntegerField(help_text="The id of the draft the preview returned.")
    revision = serializers.IntegerField(min_value=0, help_text="The draft's revision the preview returned: the review "
                                                               "this apply runs.")
    acknowledge_access_loss = serializers.BooleanField(required=False, default=False, help_text=(
        "Accepted for Pro's contract; the fixes here only set parents, which never change who sees an asset."))
    acknowledge_merge = serializers.BooleanField(required=False, default=False, help_text=(
        "Accepted for Pro's contract; this server has no merge_assets."))


class HierarchySuggestionUndoSerializer(serializers.Serializer):
    restore_connector_setting = serializers.BooleanField(required=False, default=False, help_text=(
        "Accepted for Pro's contract; no suggestion here changes a connector setting."))
    turn_off_rule = serializers.BooleanField(required=False, default=True, help_text=(
        "Accepted for Pro's contract; no suggestion here creates a Keep It Tidy rule."))


class HierarchyCheckSerializer(serializers.Serializer):
    scope_type = serializers.ChoiceField(choices=["", "instance", "connector_config", "organization"], required=False,
                                         default="")
    scope_id = serializers.IntegerField(required=False, allow_null=True, default=None)


class HierarchyCheckInfoSerializer(serializers.Serializer):
    key = serializers.CharField()
    version = serializers.IntegerField()
    scope_type = serializers.CharField()
    precedence = serializers.IntegerField()
    structural = serializers.BooleanField(help_text="Turned off by the flat-structure switch.")
    enabled = serializers.BooleanField(help_text="Not in disabled_checks: the check's own switch.")
    active = serializers.BooleanField(help_text="Runs on the instance: enabled, available in this build, and not a "
                                                "structural check while flat_structure_instance is on.")
    available = serializers.BooleanField(help_text="Built in this server; reason says why not.")
    reason = serializers.CharField(allow_blank=True)


class HierarchyOrganizationRefSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()


class HierarchyHealthSettingsSerializer(serializers.Serializer):

    """The thresholds the checks use, which checks are off, and where the structure is kept flat on purpose."""

    flat_org_min_assets = serializers.IntegerField(min_value=0, max_value=2147483647, required=False)
    flat_org_max_parented_percent = serializers.IntegerField(min_value=0, max_value=100, required=False)
    dimension_min_coverage_percent = serializers.IntegerField(min_value=0, max_value=100, required=False)
    dimension_min_values = serializers.IntegerField(min_value=0, max_value=32767, required=False)
    dimension_max_values = serializers.IntegerField(min_value=0, max_value=32767, required=False)
    placement_high_coverage_percent = serializers.IntegerField(min_value=0, max_value=100, required=False)
    stale_days = serializers.IntegerField(min_value=0, max_value=2147483647, required=False)
    stale_min_age_days = serializers.IntegerField(min_value=0, max_value=2147483647, required=False)
    sprawl_min_engagements = serializers.IntegerField(min_value=0, max_value=2147483647, required=False)
    duplicate_min_jaccard_percent = serializers.IntegerField(min_value=0, max_value=100, required=False)
    duplicate_min_shared_hashes = serializers.IntegerField(min_value=0, max_value=2147483647, required=False)
    phone_apply_max_assets = serializers.IntegerField(min_value=0, max_value=2147483647, required=False)
    left_out_blocking_percent = serializers.IntegerField(min_value=0, max_value=100, required=False)
    debounce_minutes = serializers.IntegerField(min_value=1, max_value=32767, required=False)
    disabled_checks = serializers.ListField(child=serializers.CharField(max_length=16), max_length=50, required=False,
                                            help_text="Keys of the checks to turn off, such as h1.")
    flat_structure_instance = serializers.BooleanField(required=False)
    notify = serializers.BooleanField(required=False)
    sensei_names = serializers.BooleanField(required=False, allow_null=True)
    sensei_names_shared = serializers.BooleanField(read_only=True)
    flat_structure_organizations = HierarchyOrganizationRefSerializer(many=True, read_only=True)
    checks = HierarchyCheckInfoSerializer(many=True, read_only=True)
    last_check_at = serializers.DateTimeField(read_only=True, allow_null=True)
    last_sweep_at = serializers.DateTimeField(read_only=True, allow_null=True)
    last_incremental_sweep_at = serializers.DateTimeField(read_only=True, allow_null=True)


class HierarchyFlatStructureSerializer(serializers.Serializer):
    organization = serializers.IntegerField(required=False, allow_null=True, default=None,
                                            help_text="The organization to keep flat, or null for the whole instance.")
    flat = serializers.BooleanField(help_text="True: kept flat on purpose, so the structural checks stay off there.")


class OrganizationsQuerySerializer(serializers.Serializer):
    limit = serializers.IntegerField(min_value=1, max_value=200, required=False, default=50)
    offset = serializers.IntegerField(min_value=0, required=False, default=0)
    search = serializers.CharField(required=False, allow_blank=True, default="", max_length=255)


class EdgeSuggestionQuerySerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=["suggested", "dismissed"], required=False, default="suggested")
    product = serializers.IntegerField(required=False)
    limit = serializers.IntegerField(min_value=1, max_value=200, required=False, default=50)
    offset = serializers.IntegerField(min_value=0, required=False, default=0)


class EdgeSuggestionDismissSerializer(serializers.Serializer):
    reason = serializers.CharField(required=False, allow_blank=True, default="", max_length=255)


# ---- Deeper cleanup (P8 8.4) ----------------------------------------------------------------------------------------

class NameQuerySerializer(serializers.Serializer):
    name = serializers.CharField(max_length=255, help_text="The name to check.")


class HierarchyGroupNameSerializer(serializers.Serializer):
    lands_in = serializers.ChoiceField(choices=["new", "existing_hidden", "taken", "group"],
                                       help_text="new (the plan creates it), existing_hidden (an asset you may not see "
                                                 "holds the name), taken (an asset you see holds it, so the create "
                                                 "would be refused) or group (another group of this review has it).")
    group = serializers.DictField(required=False, help_text="{gid, name}: the group of this review with that name.")


class HierarchyRowNameSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=["free", "same", "taken"],
                                     help_text="free, same (the row's name now) or taken (another asset holds it, never "
                                               "named).")


class HierarchyPairSideSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    organization = HierarchyOrganizationRefSerializer()
    created = serializers.DateTimeField(allow_null=True)
    engagements = serializers.IntegerField(help_text="Engagements you can see.")
    active_findings = serializers.IntegerField(help_text="Active findings you can see.")


class HierarchyPairSerializer(serializers.Serializer):
    pair = serializers.CharField(help_text="Two asset ids, the lower first: 12-40.")
    status = serializers.ChoiceField(choices=["open", "not_copies"])
    position = serializers.IntegerField(allow_null=True, help_text="Among the open pairs you can see; null when marked.")
    count = serializers.IntegerField(help_text="Open pairs you can see.")
    previous = serializers.CharField(allow_null=True)
    next = serializers.CharField(allow_null=True)
    sides = HierarchyPairSideSerializer(many=True)
    shared = serializers.DictField(help_text="{findings, jaccard_percent, same_name}: hash codes of active findings "
                                             "you can see that both hold, their share of the two together, and "
                                             "whether the names match once folded.")
    fixes = serializers.ListField(child=serializers.DictField(), help_text="Empty: merging assets and deduplication "
                                                                           "pools are not built.")
    marked = serializers.DictField(allow_null=True, help_text="{by, at} when marked not copies.")


class HierarchyUserRefSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    username = serializers.CharField()


class HierarchySuggestionLabelSerializer(serializers.Serializer):
    verdict = serializers.ChoiceField(choices=LabelVerdict.choices, read_only=True)
    note = serializers.CharField(read_only=True)
    check_version = serializers.IntegerField(read_only=True)
    kind = serializers.CharField(read_only=True)
    labeled_by = HierarchyUserRefSerializer(read_only=True, allow_null=True)
    labeled_at = serializers.DateTimeField(read_only=True)
    counts = serializers.BooleanField(read_only=True, help_text="Whether the label counts toward its check's precision.")
    not_counted_reason = serializers.ChoiceField(choices=["earlier_version", "kind_changed"], read_only=True,
                                                 allow_null=True)


class HierarchySuggestionLabelResponseSerializer(serializers.Serializer):
    label = HierarchySuggestionLabelSerializer(allow_null=True, help_text="Null until someone labels it.")


class HierarchySuggestionLabelRequestSerializer(serializers.Serializer):
    verdict = serializers.ChoiceField(choices=LabelVerdict.choices)
    note = serializers.CharField(max_length=2000, required=False, allow_blank=True, default="")


class HierarchyPrecisionRowSerializer(serializers.Serializer):
    check = serializers.CharField()
    version = serializers.IntegerField(allow_null=True, help_text="The check's current version; null if not built.")
    registered = serializers.BooleanField()
    gate_percent = serializers.IntegerField(allow_null=True, help_text="The share of right labels GA needs.")
    gate_kinds = serializers.ListField(child=serializers.CharField(), allow_null=True,
                                       help_text="Null: every kind counts.")
    labeled = serializers.IntegerField()
    right = serializers.IntegerField()
    wrong = serializers.IntegerField()
    unclear = serializers.IntegerField()
    right_percent = serializers.FloatField(allow_null=True)
    needed = serializers.IntegerField(allow_null=True)
    not_counted = serializers.IntegerField()
    status = serializers.ChoiceField(choices=["meets", "below", "collecting", "no_gate"])


class HierarchyPrecisionSerializer(serializers.Serializer):
    sample_size = serializers.IntegerField(help_text="Labeled suggestions a check needs.")
    checks = HierarchyPrecisionRowSerializer(many=True)


class HierarchyShadowModeSerializer(serializers.Serializer):
    shadow_mode = serializers.BooleanField(help_text="True: the checks run and store suggestions, and only superusers "
                                                     "see them; nothing is applied.")
    shadow_mode_changed_at = serializers.DateTimeField(read_only=True, allow_null=True)
