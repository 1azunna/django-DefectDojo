"""
Pro's v2 hierarchy suggestion and health endpoints (``/api/v2/hierarchy/suggestions/...``, ``/health/...``) and the
UI's edge suggestion endpoints (``/api/vue/edge_suggestions...``), mounted with the other hierarchy routes in
``ui/urls.py``. Thin views over ``suggestions`` and ``edges``:

* only superusers and people who can edit an Organization use them (403 otherwise, Pro's ``{detail, code}``);
* a suggestion the caller may not see is a 404; reads run under the hierarchy statement timeout (503) and page with
  bounded limits;
* a refused action is Pro's ``{detail, code}`` (400 / 409), a malformed request the v2 field map (400);
* Pro endpoints this build has no data for (connector placement and discovery, Keep It Tidy, Organize with Sensei,
  telemetry) answer 404 with the reason (P8 8.4 built the name checks, h9 pairs, labels, precision and shadow mode);
* edge suggestions answer Pro's 403 ``feature_disabled`` (``container_images``) while no container image is recorded.
"""
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.utils.translation import gettext as _
from django.utils.translation import gettext_lazy
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, extend_schema
from rest_framework import exceptions, serializers, status
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.response import Response

from dojo.pro.hierarchy import edges, plans, queries, services, suggestions
from dojo.pro.hierarchy.api import serializers as api
from dojo.pro.hierarchy.api import suggestion_serializers as sapi
from dojo.pro.hierarchy.api.plan_views import refused
from dojo.pro.hierarchy.api.views import PRO_ERRORS, READ_ERRORS, HierarchyAPIView, timed, timeout_response
from dojo.pro.hierarchy.models import EdgeSuggestion, EdgeSuggestionStatus

TAG = "hierarchy"
NOT_FOUND = {404: OpenApiResponse(description="Not found, or not yours to see.")}


class SuggestionPagination(LimitOffsetPagination):
    default_limit = 25
    max_limit = 100  # each row's numbers are computed for the viewer (suggestions.View)


def suggestion_error(error):
    """A suggestions.SuggestionError as Pro's body; one naming a request field as the v2 field map."""
    if error.extra.get("field"):
        raise serializers.ValidationError({error.extra["field"]: [str(error.detail)]})
    body = {"detail": str(error.detail), "code": error.code,
            **{key: value for key, value in error.extra.items() if key != "field"}}
    return Response(body, status=error.status)


class SuggestionAPIView(HierarchyAPIView):

    """Superusers and Organization editors only (Q6); everyone else gets 403 permission_denied."""

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not suggestions.can_use(request.user):
            raise exceptions.PermissionDenied(_("You need permission to edit an organization to use hierarchy "
                                                "suggestions."))
        self.view = suggestions.View(request.user)

    def context(self, **extra):
        return {"view": self.view, **extra}

    def query(self, serializer_class):
        serializer = serializer_class(data=self.request.query_params)
        serializer.is_valid(raise_exception=True)
        return serializer.validated_data

    def suggestion(self, suggestion_id):
        suggestion = suggestions.get_visible(self.request.user, suggestion_id, self.view)
        if suggestion is None:
            raise exceptions.NotFound
        return suggestion

    def detail(self, suggestion, code=status.HTTP_200_OK):
        user = self.request.user
        context = self.context(
            draft=suggestions.present_draft(suggestions.draft_of(suggestion, user), suggestion, self.view),
            plans=[suggestions.plan_ref(plan, user) for plan in plans.visible_plans(user).filter(suggestion=suggestion)
                   .defer("result").order_by("-created_at", "-id")[:20]])
        return Response(sapi.HierarchySuggestionDetailSerializer(suggestion, context=context).data, status=code)

    def edits(self, suggestion):
        draft = suggestions.present_draft(suggestions.draft_of(suggestion, self.request.user), suggestion, self.view)
        return draft["edits"] if draft is not None else {}


class SuggestionsView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_list",
        parameters=[OpenApiParameter("actionable", bool, description="Leave out informational suggestions (nothing "
                                                                     "to apply)."),
                    OpenApiParameter("check", str), OpenApiParameter("connector_config", int),
                    OpenApiParameter("limit", int, description="Number of results to return per page."),
                    OpenApiParameter("offset", int, description="The initial index from which to return the "
                                                                "results."),
                    OpenApiParameter("tab", str, enum=["applied", "dismissed", "open"])],
        responses={200: sapi.PaginatedHierarchySuggestionListListSerializer, **READ_ERRORS},
        description="The suggestions you can act on, most assets affected first. Titles render from kind, params and "
                    "facts; fallback_title is English for API readers.")
    @timed
    def get(self, request):
        query = self.query(sapi.SuggestionListQuerySerializer)
        rows = suggestions.listed(request.user, tab=query["tab"], check=query.get("check") or None,
                                  connector_config=query.get("connector_config"), actionable=query["actionable"],
                                  view=self.view)
        paginator = SuggestionPagination()
        page = paginator.paginate_queryset(rows, request, view=self)
        return paginator.get_paginated_response(
            sapi.HierarchySuggestionListSerializer(page, many=True, context=self.context()).data)


class SuggestionDetailView(SuggestionAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_suggestions_retrieve",
                   responses={200: sapi.HierarchySuggestionDetailSerializer, **NOT_FOUND, **READ_ERRORS},
                   description="One suggestion with its plans and your draft.")
    @timed
    def get(self, request, id):  # noqa: A002 -- Pro's path parameter name
        return self.detail(self.suggestion(id))


class SuggestionGroupsView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_groups_retrieve",
        parameters=[OpenApiParameter("limit", int, description="Rows per page (at most 200, default 50)."),
                    OpenApiParameter("offset", int),
                    OpenApiParameter("ordering", str, description="'-members' for the largest groups first; by name "
                                                                  "otherwise."),
                    OpenApiParameter("search", str, description="Only rows whose name contains this text.")],
        responses={200: sapi.HierarchySuggestionGroupsSerializer, **NOT_FOUND, **READ_ERRORS},
        description="The groups of the fix under your current draft's edits, server-paged: one per destination you "
                    "can see, with its name, whether it exists already (existing_id) or the plan creates it, its "
                    "members you can see (included or not) and a few examples. members_total adds up those members. "
                    "A group that holds only through assets you cannot see is not listed; nothing counts them.")
    @timed
    def get(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        query = self.query(sapi.GroupsQuerySerializer)
        return Response(suggestions.groups_view(suggestion, self.view, self.edits(suggestion), **query))


class SuggestionGroupMembersView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_groups_members_retrieve",
        parameters=[OpenApiParameter("limit", int, description="Rows per page (at most 200, default 50)."),
                    OpenApiParameter("offset", int),
                    OpenApiParameter("search", str, description="Only rows whose name contains this text.")],
        responses={200: sapi.HierarchySuggestionMembersSerializer, **NOT_FOUND, **READ_ERRORS},
        description="The members of one group under your current draft's edits, server-paged: the assets you can "
                    "see, whether each is included, excluded or moved, and why it is in the group. Nothing counts "
                    "the others.")
    @timed
    def get(self, request, id, gid):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        query = self.query(sapi.PagedQuerySerializer)
        body = suggestions.members_view(suggestion, self.view, gid, self.edits(suggestion), **query)
        if body is None:
            raise exceptions.NotFound
        return Response(body)


class SuggestionRowsView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_rows_retrieve",
        parameters=[OpenApiParameter("filter", str, description="One of the filter keys the response counts."),
                    OpenApiParameter("limit", int, description="Rows per page (at most 200, default 50)."),
                    OpenApiParameter("offset", int),
                    OpenApiParameter("search", str, description="Only rows whose name contains this text.")],
        responses={200: sapi.HierarchySuggestionRowsSerializer, **NOT_FOUND, **READ_ERRORS},
        description="The suggestion's own list, server-paged and read as it is now: the organization that holds "
                    "nothing, the stale assets, the priority data table, the assets with CI engagement sprawl, or a "
                    "connector's unmapped records. Only rows you can see are listed or counted; filters counts your "
                    "rows behind each filter. 400 for a suggestion whose fix has groups instead.")
    @timed
    def get(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        query = self.query(sapi.RowsQuerySerializer)
        body = suggestions.rows_view(suggestion, self.view, row_filter=query["filter"], search=query["search"],
                                     limit=query["limit"], offset=query["offset"])
        if body is None:
            return Response({"detail": _("This suggestion has no list of its own: see its groups."),
                             "code": "no_rows"}, status=status.HTTP_400_BAD_REQUEST)
        return Response(body)


class SuggestionPreviewView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_preview_create",
        request=sapi.HierarchySuggestionEditsSerializer,
        responses={200: sapi.HierarchySuggestionDraftSerializer, 400: OpenApiResponse(description="{detail, code}"),
                   **NOT_FOUND, **READ_ERRORS},
        description="Build your draft from your edits: the change plan the fix applies (dry-run, nothing written to "
                    "assets) and the review sections: what is created and moves, what is left out and why, warnings, "
                    "and the recalculation. Rebuilds your draft and its plan in place and returns its new revision; "
                    "apply names that revision. A refused preview (400) also moves the revision on and discards the "
                    "plan, so nothing reviewed earlier can be applied instead. 400 with code not_previewable when the "
                    "suggestion has nothing to apply.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        data = self.body(sapi.HierarchySuggestionEditsSerializer)
        try:
            draft = suggestions.preview(suggestion, request.user, data["edits"])
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        except queries.ReadTimeoutError:
            return timeout_response()
        return Response(sapi.HierarchySuggestionDraftSerializer(
            suggestions.present_draft(draft, suggestion, suggestions.View(request.user))).data)


class SuggestionApplyView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_apply_create",
        request=sapi.HierarchySuggestionApplySerializer,
        responses={202: api.PlanDetailSerializer, 400: api.PlanRefusedSerializer,
                   409: OpenApiResponse(description="Stale (drift), locked (locked), or code not_open."),
                   **NOT_FOUND, **PRO_ERRORS},
        description="Apply your reviewed draft at the revision you reviewed: its change plan is checked again and "
                    "written in the background. 400 with code draft_expired when the draft has a newer revision (or "
                    "none to apply), nothing_to_apply when the review leaves everything out; 409 with drift when "
                    "something changed since the review (refresh the preview); 409 with locked when some assets are "
                    "still recalculating; 409 with code not_open when the suggestion is no longer open.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        data = self.body(sapi.HierarchySuggestionApplySerializer)
        try:
            plan = suggestions.apply(suggestion, request.user, draft_id=data["draft_id"], revision=data["revision"])
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        except plans.PlanError as error:
            return refused(error)
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        except queries.ReadTimeoutError:
            return timeout_response()
        return Response(api.PlanDetailSerializer(plan, context={"request": request}).data,
                        status=status.HTTP_202_ACCEPTED)


class _LifecycleView(SuggestionAPIView):
    def act(self, request, suggestion_id, request_serializer, action):
        suggestion = self.suggestion(suggestion_id)
        data = self.body(request_serializer) if request_serializer else {}
        try:
            suggestion = action(suggestion, request.user, **data)
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        return self.detail(suggestion)


def lifecycle_schema(name, request_serializer, description):
    return extend_schema(tags=[TAG], operation_id=f"hierarchy_suggestions_{name}_create", request=request_serializer,
                         responses={200: sapi.HierarchySuggestionDetailSerializer,
                                    409: OpenApiResponse(description="{detail, code: not_open}"), **NOT_FOUND,
                                    **PRO_ERRORS},
                         description=description)


class SuggestionDismissView(_LifecycleView):
    @lifecycle_schema("dismiss", sapi.HierarchySuggestionDismissSerializer,
                      "Dismiss with a reason: the structure is intentional (remind: ask again in 90 days), the "
                      "grouping is wrong, or it will be fixed at the source. A dismissed suggestion stays dismissed "
                      "while the problem remains, until someone restores it.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        return self.act(request, id, sapi.HierarchySuggestionDismissSerializer, suggestions.dismiss)


class SuggestionSnoozeView(_LifecycleView):
    @lifecycle_schema("snooze", sapi.HierarchySuggestionSnoozeSerializer,
                      "Hide an open suggestion for days (30 by default); the first check after that opens it again if "
                      "the problem remains.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        return self.act(request, id, sapi.HierarchySuggestionSnoozeSerializer, suggestions.snooze)


class SuggestionRestoreView(_LifecycleView):
    @lifecycle_schema("restore", None, "Open a dismissed or snoozed suggestion again.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        return self.act(request, id, None, suggestions.restore)


class SuggestionUndoView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_undo_create",
        request=sapi.HierarchySuggestionUndoSerializer,
        responses={201: api.PlanDetailSerializer, 400: OpenApiResponse(description="{detail, code}"),
                   409: OpenApiResponse(description="{detail, code: not_open}"), **NOT_FOUND, **PRO_ERRORS},
        description="Build the inverse of what the suggestion applied as a new draft change plan, reviewed and "
                    "applied on the change plan page. The suggestion is marked undone when that plan is applied.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        self.body(sapi.HierarchySuggestionUndoSerializer)
        try:
            plan = suggestions.undo(suggestion, request.user)
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        except queries.ReadTimeoutError:
            return timeout_response()
        return Response(api.PlanDetailSerializer(plan, context={"request": request}).data,
                        status=status.HTTP_201_CREATED)


class SuggestionTouchingView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_touching_retrieve",
        parameters=[OpenApiParameter("actionable", bool, description="Leave out informational suggestions."),
                    OpenApiParameter("assets", str, description="Asset ids, comma separated (their organizations)."),
                    OpenApiParameter("checks", str, description="Check keys, comma separated (h1,h6)."),
                    OpenApiParameter("connector_config", int, description="A connection's id."),
                    OpenApiParameter("limit", int, description="Suggestions returned (1 to 5, default 3)."),
                    OpenApiParameter("organizations", str, description="Organization ids, comma separated.")],
        responses={200: sapi.HierarchyTouchingSerializer, 400: OpenApiResponse(description="Malformed query."),
                   **READ_ERRORS},
        description="The open suggestions you can see that touch what a page shows: a connection, organizations, or "
                    "the organizations of some assets; with none of these, every open suggestion you can see. Most "
                    "assets affected first.")
    @timed
    def get(self, request):
        query = self.query(sapi.TouchingQuerySerializer)
        count, rows = suggestions.touching(
            request.user, assets=query["assets"], organizations=query["organizations"],
            connector_config=query.get("connector_config"), check_keys=query["checks"],
            actionable=query["actionable"], limit=query["limit"], view=self.view)
        return Response({"count": count, "results": sapi.HierarchySuggestionListSerializer(
            rows, many=True, context=self.context()).data})


# --------------------------------------------------------------------------------------------------
# Health
# --------------------------------------------------------------------------------------------------

def run_body(run, user):
    summary = suggestions.run_summary(run, user)
    return {**summary, "status_label": run.get_status_display()} if summary else None


class HealthView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_health_retrieve", responses={200: OpenApiResponse(description=(
            "{measures: {total_assets, placed, priority_complete}, open, tabs: {open, applied, dismissed}, top, "
            "last_check_at, last_run, check_available_at, arrival}")), **READ_ERRORS},
        description="The two measures (assets outside connector holding organizations; assets with all five priority "
                    "fields), counts of open suggestions and of each list tab, the top three, when the checks last "
                    "ran and the last run you can see, when your last Check Now's scope may be checked again "
                    "(check_available_at, null when it may run now; superusers are exempt), and the summary of a big "
                    "arrival (at least 100 new assets in the last 7 days, else null). Over the assets you can see.")
    @timed
    def get(self, request):
        body = suggestions.health(request.user, self.view)
        body["top"] = sapi.HierarchySuggestionListSerializer(body["top"], many=True, context=self.context()).data
        last = suggestions.visible_runs(request.user).order_by("-created_at").first()
        body["last_run"] = run_body(last, request.user)
        return Response(body)


class HealthCheckView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_health_check_create", request=sapi.HierarchyCheckSerializer,
        responses={200: OpenApiResponse(description="The run: {id, status, scope_type, scope_id, ...}"),
                   400: OpenApiResponse(description="scope_id missing, or the connector does not exist."),
                   429: OpenApiResponse(description="{detail, code: throttled, check_available_at}"), **PRO_ERRORS},
        description="Run the checks now, in the background, for one organization (scope_type organization with its "
                    "scope_id; you need permission to edit it), one connection (connector_config; superusers), or "
                    "the whole instance (no scope_type, or instance; superusers). At most once every five minutes "
                    "per scope; superusers are exempt. A run of the scope still queued or running is returned rather "
                    "than started again.")
    def post(self, request):
        data = self.body(sapi.HierarchyCheckSerializer)
        try:
            run = suggestions.check_now(request.user, data["scope_type"], data["scope_id"])
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        return Response(run_body(run, request.user))


class HealthOrganizationsView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_health_organizations_retrieve",
        parameters=[OpenApiParameter("limit", int, description="At most 200; 50 by default."),
                    OpenApiParameter("offset", int),
                    OpenApiParameter("search", str, description="Part of the organization name.")],
        responses={200: OpenApiResponse(description="{count, results: [{id, name}]}"), **READ_ERRORS},
        description="The organizations you can edit, by name: the ones Check Now runs for one at a time (scope_type "
                    "organization).")
    @timed
    def get(self, request):
        query = self.query(sapi.OrganizationsQuerySerializer)
        rows = suggestions.editable_organizations(request.user).order_by("name", "id")
        if query["search"]:
            rows = rows.filter(name__icontains=query["search"])
        page = rows.values("id", "name")[query["offset"]:query["offset"] + query["limit"]]
        return Response({"count": rows.count(), "results": list(page)})


class SettingsAPIView(SuggestionAPIView):

    """The suggestion settings: superusers only (Q6); everyone else gets 403 permission_denied."""

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not suggestions.can_read_settings(request.user):
            raise exceptions.PermissionDenied(_("Only a superuser can see or change the hierarchy suggestion "
                                                "settings."))


class HealthSettingsView(SettingsAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_health_settings_retrieve",
                   responses={200: sapi.HierarchyHealthSettingsSerializer, **READ_ERRORS},
                   description="Superusers: the thresholds the checks use, every check (whether it is on, and whether "
                               "it is available in this build, with the reason), and where the structure is kept flat "
                               "on purpose.")
    @timed
    def get(self, request):
        return Response(suggestions.settings_view(request.user))

    @extend_schema(tags=[TAG], operation_id="hierarchy_health_settings_partial_update",
                   request=sapi.HierarchyHealthSettingsSerializer,
                   responses={200: sapi.HierarchyHealthSettingsSerializer,
                              400: OpenApiResponse(description="The v2 field map."), **PRO_ERRORS},
                   description="Change the settings (superusers). A turned-off check stops running and its open, "
                               "snoozed and dismissed suggestions are hidden until it is on again.")
    def patch(self, request):
        serializer = sapi.HierarchyHealthSettingsSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        try:
            config = suggestions.update_settings(request.user, serializer.validated_data)
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        return Response(suggestions.settings_view(request.user, config))


class FlatStructureView(SettingsAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_health_settings_flat_structure_create",
                   request=sapi.HierarchyFlatStructureSerializer,
                   responses={200: sapi.HierarchyFlatStructureSerializer, **NOT_FOUND, **PRO_ERRORS},
                   description="Superusers: we keep a flat structure on purpose: turn the structural checks (large "
                               "flat organization, name families) off or on again for one organization (404 when it "
                               "does not exist) or, with no organization, for the whole instance. Their suggestions "
                               "there are hidden while it is on.")
    def post(self, request):
        data = self.body(sapi.HierarchyFlatStructureSerializer)
        try:
            body = suggestions.set_flat_structure(request.user, data["organization"], data["flat"])
        except DjangoPermissionDenied as error:
            raise exceptions.PermissionDenied(str(error)) from None
        if body is None:
            raise exceptions.NotFound
        return Response(body)


# --------------------------------------------------------------------------------------------------
# Deeper cleanup (P8 8.4): name checks, h9 pairs, labels and precision, shadow mode
# --------------------------------------------------------------------------------------------------

class SuggestionGroupNameView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_groups_name_retrieve",
        parameters=[OpenApiParameter("name", str, required=True)],
        responses={200: sapi.HierarchyGroupNameSerializer, 400: OpenApiResponse(description="{detail, code} or the "
                                                                                            "v2 field map."),
                   **NOT_FOUND, **READ_ERRORS},
        description="Where a group would land under a new name, before the rename is previewed, read under your "
                    "current draft's edits: lands_in is new (the plan creates it), taken (an asset you can see holds "
                    "the name, so the create would be refused), existing_hidden (an asset you may not see holds it) or "
                    "group (another group of this review has that name). A renamed group is always created, so a "
                    "name an asset holds is never reused. 400 for a group that exists already.")
    @timed
    def get(self, request, id, gid):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        query = self.query(sapi.NameQuerySerializer)
        try:
            body = suggestions.group_name_check(suggestion, self.view, gid, query["name"], self.edits(suggestion))
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        if body is None:
            raise exceptions.NotFound
        return Response(body)


class SuggestionRowNameView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_rows_name_retrieve",
        parameters=[OpenApiParameter("name", str, required=True)],
        responses={200: sapi.HierarchyRowNameSerializer, 400: OpenApiResponse(description="{detail, code} or the v2 "
                                                                                          "field map."),
                   **NOT_FOUND, **READ_ERRORS},
        description="Whether a name is free for one row (an asset) of the suggestion's own list: status is free, same "
                    "(the row's name now) or taken (another asset holds it, never named). 404 for a row you cannot "
                    "see; 400 no_rows for a suggestion whose fix has groups instead.")
    @timed
    def get(self, request, id, row):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        query = self.query(sapi.NameQuerySerializer)
        try:
            body = suggestions.row_name_check(suggestion, self.view, row, query["name"])
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        if body is None:
            raise exceptions.NotFound
        return Response(body)


class SuggestionPairView(SuggestionAPIView):
    @extend_schema(
        tags=[TAG], operation_id="hierarchy_suggestions_pairs_retrieve",
        parameters=[OpenApiParameter("pair", str, OpenApiParameter.PATH,
                                     description="Two asset ids, the lower first: 12-40.")],
        responses={200: sapi.HierarchyPairSerializer, **NOT_FOUND, **READ_ERRORS},
        description="Possible duplicates: one pair side by side. Both assets (names, organizations, when created, the "
                    "engagements and active findings you can see), what they share (hash codes of active findings, "
                    "their share, whether the names match once folded), and the pair's place among the open pairs you "
                    "can see (position, count, previous, next). No fix is offered: merging assets and deduplication "
                    "pools are not built. 404 for a pair you cannot see whole.")
    @timed
    def get(self, request, id, pair):  # noqa: A002 -- Pro's path parameter name
        body = suggestions.pair_view(self.suggestion(id), self.view, pair)
        if body is None:
            raise exceptions.NotFound
        return Response(body)


class _PairActionView(SuggestionAPIView):
    action = None

    def post(self, request, id, pair):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        try:
            suggestion = self.action(suggestion, request.user, pair, self.view)
        except suggestions.SuggestionError as error:
            return suggestion_error(error)
        if suggestion is None:
            raise exceptions.NotFound
        self.view = suggestions.View(request.user)  # the counts after the change
        return self.detail(suggestion)


class SuggestionPairNotCopiesView(_PairActionView):
    action = staticmethod(suggestions.mark_not_copies)

    @lifecycle_schema("pairs_not_copies", None,
                      "These are not copies: the pair is not suggested again. The suggestion's counts drop it at once; "
                      "with no pair left open it is resolved. On an open suggestion; a pair already marked changes "
                      "nothing. 404 for a pair you cannot see whole.")
    def post(self, request, id, pair):  # noqa: A002 -- Pro's path parameter name
        return super().post(request, id, pair)


class SuggestionPairRestoreView(_PairActionView):
    action = staticmethod(suggestions.restore_pair)

    @lifecycle_schema("pairs_restore", None,
                      'Take back "these are not copies" for a pair: it is open again, and a suggestion it was the '
                      "last open pair of opens again. A pair not marked changes nothing.")
    def post(self, request, id, pair):  # noqa: A002 -- Pro's path parameter name
        return super().post(request, id, pair)


class SuperuserSuggestionAPIView(SuggestionAPIView):

    """Labels, precision and shadow mode: superusers only (403 permission_denied otherwise)."""

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if not request.user.is_superuser:
            raise exceptions.PermissionDenied(_("Only a superuser can label hierarchy suggestions or see their "
                                                "precision and shadow mode."))


class SuggestionLabelView(SuperuserSuggestionAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_suggestions_label_retrieve",
                   responses={200: sapi.HierarchySuggestionLabelResponseSerializer, **NOT_FOUND, **READ_ERRORS},
                   description="Superusers: the label on this suggestion (right, wrong or unclear, with a note), or "
                               "null, and whether it counts toward the check's precision.")
    @timed
    def get(self, request, id):  # noqa: A002 -- Pro's path parameter name
        return Response({"label": suggestions.label_body(self.suggestion(id))})

    @extend_schema(tags=[TAG], operation_id="hierarchy_suggestions_label_create",
                   request=sapi.HierarchySuggestionLabelRequestSerializer,
                   responses={200: sapi.HierarchySuggestionLabelResponseSerializer, **NOT_FOUND, **PRO_ERRORS},
                   description="Superusers: say whether the check got this suggestion right, for its precision. "
                               "Replaces any earlier label, and records the check's version and the suggestion's kind "
                               "as they are now.")
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.suggestion(id)
        data = self.body(sapi.HierarchySuggestionLabelRequestSerializer)
        suggestions.set_label(suggestion, request.user, verdict=data["verdict"], note=data["note"])
        return Response({"label": suggestions.label_body(suggestion)})


class HealthPrecisionView(SuperuserSuggestionAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_health_precision_retrieve",
                   responses={200: sapi.HierarchyPrecisionSerializer, **READ_ERRORS},
                   description="Superusers: per check, how many suggestions are labeled right, wrong and unclear, and "
                               "whether the share of right ones meets the check's GA gate (at least 90% for H1 to H4, "
                               "95% for H9, each on at least sample_size labels). Only labels for the check's current "
                               "version and the suggestion's current kind count; unclear counts as not right.")
    @timed
    def get(self, request):
        return Response(suggestions.precision(request.user))


class HealthShadowView(SuperuserSuggestionAPIView):
    @extend_schema(tags=[TAG], operation_id="hierarchy_health_shadow_retrieve",
                   responses={200: sapi.HierarchyShadowModeSerializer, **READ_ERRORS},
                   description="Superusers: whether the instance is in shadow mode.")
    @timed
    def get(self, request):
        return Response(suggestions.shadow_body())

    @extend_schema(tags=[TAG], operation_id="hierarchy_health_shadow_create",
                   request=sapi.HierarchyShadowModeSerializer,
                   responses={200: sapi.HierarchyShadowModeSerializer, **PRO_ERRORS},
                   description="Superusers: turn shadow mode on or off. While it is on, the checks run and store "
                               "suggestions, only superusers see them, everyone else is answered as if the feature "
                               "were off, and nothing is applied or undone (400 shadow_mode).")
    def post(self, request):
        data = self.body(sapi.HierarchyShadowModeSerializer)
        return Response(suggestions.shadow_body(suggestions.set_shadow_mode(request.user, data["shadow_mode"])))


# Pro hierarchy endpoints this build has no data for: (what, why). The 404 body and the Advisor page name both.
NOT_BUILT = {
    "placement": (gettext_lazy("Connector placement (Connector Placement, h1)"),
                  gettext_lazy("this build's connectors have no placement options and no discovery that records "
                               "where each asset belongs")),
    "discovery": (gettext_lazy("Connector discovery for placement (Connector Placement, h1)"),
                  gettext_lazy("this build's connectors have no placement options and no discovery that records "
                               "where each asset belongs")),
    "prevention": (gettext_lazy("Keep It Tidy rules"),
                   gettext_lazy("this build's Rules Engine acts on findings only, with no asset trigger and no action "
                                "that places an asset under a parent")),
    "organize": (gettext_lazy("Organize with Sensei (h16)"),
                 gettext_lazy("it is an Advisor (AI) run, and AI Model Settings are not built")),
    "telemetry": (gettext_lazy("Suggestion telemetry"),
                  gettext_lazy("it needs a log of what people did with each suggestion, which this build does not "
                               "record")),
}


class NotBuiltView(HierarchyAPIView):

    """A Pro hierarchy endpoint this build has no data for: 404 with the reason, for every method."""

    feature = None

    @extend_schema(exclude=True)
    def get(self, request, *args, **kwargs):
        feature, reason = NOT_BUILT[self.feature]
        return Response({"detail": _("%(feature)s is not available in this build: %(reason)s.") % {
            "feature": feature, "reason": reason}, "code": "not_available"}, status=status.HTTP_404_NOT_FOUND)

    post = patch = put = delete = get


# --------------------------------------------------------------------------------------------------
# Edge suggestions (Pro's UI endpoints under /api/vue/)
# --------------------------------------------------------------------------------------------------

class EdgeSuggestionAPIView(HierarchyAPIView):

    """Pro's 403 feature_disabled (container_images) while container images are not recorded (Locations off)."""

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        available, _reason = edges.availability()
        if not available:
            raise EdgeSuggestionsDisabledError

    def handle_exception(self, exc):
        if isinstance(exc, EdgeSuggestionsDisabledError):
            return Response(edges.disabled_body(), status=status.HTTP_403_FORBIDDEN)
        return super().handle_exception(exc)

    def edge(self, edge_id):
        suggestion = edges.visible(self.request.user).filter(id=edge_id).select_related(
            "source__prod_type", "target__prod_type").first()
        if suggestion is None:
            raise exceptions.NotFound
        return suggestion


class EdgeSuggestionsDisabledError(Exception):
    pass


class EdgeSuggestionsView(EdgeSuggestionAPIView):
    @extend_schema(exclude=True)
    @timed
    def get(self, request):
        query = sapi.EdgeSuggestionQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        data = query.validated_data
        rows = edges.visible(request.user, [data["product"]] if data.get("product") else ()).filter(
            status=data["status"]).select_related("source__prod_type", "target__prod_type").order_by("-id")
        page = list(rows[data["offset"]:data["offset"] + data["limit"]])
        editable = edges.editable_pairs(request.user, page)
        return Response({"count": rows.count(), "results": [edges.as_row(s, request.user, editable) for s in page]})


class EdgeSuggestionsSummaryView(EdgeSuggestionAPIView):
    @extend_schema(exclude=True)
    @timed
    def get(self, request):
        product = request.query_params.get("product")
        ids = [int(product)] if product and product.isdigit() else ()
        return Response({"suggested": edges.visible(request.user, ids).filter(
            status=EdgeSuggestionStatus.SUGGESTED).count()})


class EdgeSuggestionActionView(EdgeSuggestionAPIView):
    action = None

    @extend_schema(exclude=True)
    def post(self, request, id):  # noqa: A002 -- Pro's path parameter name
        suggestion = self.edge(id)
        try:
            if self.action == "dismiss":
                serializer = sapi.EdgeSuggestionDismissSerializer(data=request.data)
                serializer.is_valid(raise_exception=True)
                edges.dismiss(suggestion, request.user, serializer.validated_data["reason"])
            else:
                getattr(edges, self.action)(suggestion, request.user)
        except edges.EdgeSuggestionError as error:
            return Response({"detail": str(error.detail)}, status=status.HTTP_400_BAD_REQUEST)
        except services.HierarchyError as error:
            return Response({"detail": str(error.detail), "code": error.code}, status=error.status)
        suggestion = EdgeSuggestion.objects.select_related("source__prod_type", "target__prod_type").get(
            pk=suggestion.pk)
        return Response(edges.as_row(suggestion, request.user))
