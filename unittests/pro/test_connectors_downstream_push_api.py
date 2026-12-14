"""
Pro REST endpoints served outside the OSS v2 router (whose endpoint test requires list GET and full CRUD for every
route) at the same addresses, with the same authentication, permissions and schema entries: Push to Connector
(/api/v2/pro_downstream_push/), the Universal Parser API and the Service Users API.
"""
from unittest.mock import patch

from django.urls import reverse
from rest_framework.test import APIClient

from dojo.pro.connectors import tasks
from dojo.urls import v2_api
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.rbac_world import RbacShadowMixin, RbacWorld
from unittests.pro.test_connectors_downstream_github import GitHubTicketingWorld
from unittests.test_rest_framework import get_open_api3_json_schema

URL = "/api/v2/pro_downstream_push/"


# Pro endpoints served under api/v2/ off the OSS v2 router (dojo/pro/api_routes.py): each one's route names, paths and
# schema operations, unchanged from when they were router entries.
OFF_ROUTER = {
    "pro_downstream_push": {
        "names": {"pro_downstream_push": ((), URL)},
        "operations": {URL: ["post"]},
    },
    "pro_universal_parsers": {
        "names": {
            "pro_universal_parsers_api-list": ((), "/api/v2/pro_universal_parsers/"),
            "pro_universal_parsers_api-detail": ((7,), "/api/v2/pro_universal_parsers/7/"),
            "pro_universal_parsers_api-supported-fields": ((), "/api/v2/pro_universal_parsers/supported_fields/"),
            "pro_universal_parsers_api-preview": ((), "/api/v2/pro_universal_parsers/preview/"),
            "pro_universal_parsers_api-mappings": ((7,), "/api/v2/pro_universal_parsers/7/mappings/"),
            "pro_universal_parsers_api-import-scan": ((7,), "/api/v2/pro_universal_parsers/7/import/"),
        },
        "operations": {
            "/api/v2/pro_universal_parsers/": ["get", "post"],
            "/api/v2/pro_universal_parsers/{id}/": ["get"],
            "/api/v2/pro_universal_parsers/supported_fields/": ["get"],
            "/api/v2/pro_universal_parsers/preview/": ["post"],
            "/api/v2/pro_universal_parsers/{id}/mappings/": ["post"],
            "/api/v2/pro_universal_parsers/{id}/import/": ["post"],
        },
    },
    "service_users": {
        "names": {
            "service_users-list": ((), "/api/v2/service_users/"),
            "service_users-detail": ((7,), "/api/v2/service_users/7/"),
            "service_users-regenerate-token": ((7,), "/api/v2/service_users/7/regenerate_token/"),
            "service_users-revoke-token": ((7,), "/api/v2/service_users/7/revoke_token/"),
        },
        "operations": {
            "/api/v2/service_users/": ["get", "post"],
            "/api/v2/service_users/{id}/": ["get", "patch", "delete"],
            "/api/v2/service_users/{id}/regenerate_token/": ["post"],
            "/api/v2/service_users/{id}/revoke_token/": ["post"],
        },
    },
}
METHODS = ("get", "post", "put", "patch", "delete")


class OffRouterRoutesTest(DojoTestCase):
    def test_endpoints_keep_their_paths_names_and_schema_off_the_v2_router(self):
        paths = get_open_api3_json_schema()["paths"]
        for prefix, expected in OFF_ROUTER.items():
            with self.subTest(prefix=prefix):
                for name, (args, path) in expected["names"].items():
                    self.assertEqual(path, reverse(name, args=args))
                actual = {path: [m for m in METHODS if m in operations] for path, operations in paths.items()
                          if path.startswith(f"/api/v2/{prefix}/")}
                self.assertEqual(expected["operations"], actual)
        push = paths[URL]["post"]
        self.assertEqual("#/components/schemas/DownstreamPushRequestRequest",
                         push["requestBody"]["content"]["application/json"]["schema"]["$ref"])
        self.assertEqual("#/components/schemas/DownstreamPushResult",
                         push["responses"]["200"]["content"]["application/json"]["schema"]["$ref"])
        # Off the router, so the OSS endpoint test, which needs full CRUD of every router entry, does not apply.
        registered = [prefix for prefix, _, _ in v2_api.registry]
        for prefix in OFF_ROUTER:
            self.assertNotIn(prefix, registered)


class DownstreamPushApiTest(GitHubTicketingWorld):
    def test_token_client_push_needs_finding_edit(self):
        finding = self.finding("Critical")
        api = APIClient()
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            self.assertIn(api.post(URL, {"finding_ids": [finding.id]}, format="json").status_code, (401, 403))
            api.force_authenticate(self.outsider)
            self.assertEqual(403, api.post(URL, {"finding_ids": [finding.id]}, format="json").status_code)
            self.assertEqual(405, api.get(URL).status_code)
            dispatch.assert_not_called()
            api.force_authenticate(self.reader)
            response = api.post(URL, {"finding_ids": [finding.id]}, format="json")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual("sent", response.json()["reason"])
        dispatch.assert_called_once_with(tasks.push_downstream, finding.id, mapping_id=self.mapping.id, manual=True,
                                         force_async=True)


class DownstreamPushApiRbacOnTest(RbacShadowMixin, RbacWorld, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world("pushrbac")

    def test_only_users_who_may_edit_the_finding_push(self):
        finding = self.findings[self.a1.pk]
        api = APIClient()
        with patch("dojo.celery_dispatch.dojo_dispatch_task") as dispatch, self.captureOnCommitCallbacks(execute=True):
            for user in (self.outsider, self.direct["Reader"], self.staff):
                with self.subTest(user=user.username):
                    api.force_authenticate(user)
                    self.assertEqual(403, api.post(URL, {"finding_ids": [finding.id]}, format="json").status_code)
            api.force_authenticate(self.direct["Writer"])
            response = api.post(URL, {"finding_ids": [finding.id]}, format="json")
        self.assertEqual(200, response.status_code, response.content)
        self.assertEqual("no_assignment", response.json()["reason"])
        dispatch.assert_not_called()
