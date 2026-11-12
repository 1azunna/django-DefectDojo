"""
A fake GitHub for the downstream GitHub integrator tests: an expected-request table installed at
``requests.Session.request`` (the transport every client call goes through), plus the canned REST and GraphQL bodies.

Each entry: {"method", "url", "params" (subset), "json" (exact dict, or a callable returning a problem string or
None), "auth" (the Authorization header, default the PAT's; or a callable returning a problem string or None),
"status", "body", "headers", "raise" (an exception to raise instead of answering)}. Entries are consumed in
order for a given method + URL, so the table also asserts the call sequence. A request outside the table is
recorded in ``unexpected`` and answered 599.
"""
from __future__ import annotations

import json as json_module
from contextlib import contextmanager
from unittest.mock import patch

import requests

TOKEN = "ghp_downstreamtokenthatmustneverleak0001"
AUTH = f"Bearer {TOKEN}"
API = "https://api.github.com"
GQL = "https://api.github.com/graphql"
OWNER, REPO, PROJECT_NUMBER = "acme", "app", 7
ISSUES = f"{API}/repos/{OWNER}/{REPO}/issues"

PRIORITY_OPTIONS = {"P0": "OPT_P0", "P1": "OPT_P1", "P2": "OPT_P2", "P3": "OPT_P3", "P4": "OPT_P4"}
STATUS_OPTIONS = {"In Progress": "OPT_IP", "Done": "OPT_DONE"}


def project_fields(priority=None, status=None, *, priority_name="Priority"):
    priority = PRIORITY_OPTIONS if priority is None else priority
    status = STATUS_OPTIONS if status is None else status
    return [
        {},  # a field that is not single-select (the inline fragment yields an empty object)
        {"id": "F_PRIORITY", "name": priority_name, "options": [{"id": i, "name": n} for n, i in priority.items()]},
        {"id": "F_STATUS", "name": "Status", "options": [{"id": i, "name": n} for n, i in status.items()]},
    ]


def resolve_body(*, fields=None, project=True, has_issues=True):
    return {"data": {
        "repositoryOwner": {"projectV2": {"id": "PVT_1", "fields": {"nodes": fields if fields is not None
                                                                     else project_fields()}}} if project else {},
        "repository": {"id": "R_1", "hasIssuesEnabled": has_issues},
    }}


def resolve(*, graphql=GQL, login=OWNER, body=None, **kwargs):
    def check(payload):
        if "repositoryOwner(login: $login)" not in payload.get("query", "") or "... on ProjectV2Owner" not in \
                payload["query"]:
            return "resolve: not the repositoryOwner / ProjectV2Owner query"
        if payload.get("variables") != {"login": login, "number": PROJECT_NUMBER, "repo": REPO}:
            return f"resolve: variables {payload.get('variables')!r}"
        return None
    return {"method": "POST", "url": graphql, "json": check, "body": body or resolve_body(**kwargs)}


def create_issue(*, number=12, title=None, labels=None, marker=None, url=ISSUES, html_host="https://github.com",
                 raise_=None, **extra):
    def check(payload):
        if title is not None and payload.get("title") != title:
            return f"create: title {payload.get('title')!r}"
        if labels is not None and payload.get("labels") != labels:
            return f"create: labels {payload.get('labels')!r}"
        if marker is not None and (marker() if callable(marker) else marker) not in payload.get("body", ""):
            return "create: the body has no marker"
        return None
    entry = {"method": "POST", "url": url, "json": check, "status": 201,
             "body": {"number": number, "node_id": f"I_{number}", "state": "open",
                      "html_url": f"{html_host}/{OWNER}/{REPO}/issues/{number}"}, "raise": raise_}
    entry.update(extra)
    return entry


def add_item(*, content="I_12", item="PVTI_1", graphql=GQL):
    def check(payload):
        if "addProjectV2ItemById" not in payload.get("query", ""):
            return "add_item: not addProjectV2ItemById"
        if payload.get("variables") != {"project": "PVT_1", "content": content}:
            return f"add_item: variables {payload.get('variables')!r}"
        return None
    return {"method": "POST", "url": graphql, "json": check,
            "body": {"data": {"addProjectV2ItemById": {"item": {"id": item}}}}}


def set_option(field, option, *, item="PVTI_1", graphql=GQL, body=None):
    def check(payload):
        if "updateProjectV2ItemFieldValue" not in payload.get("query", ""):
            return "set_option: not updateProjectV2ItemFieldValue"
        expected = {"project": "PVT_1", "item": item, "field": field, "option": option}
        if payload.get("variables") != expected:
            return f"set_option: variables {payload.get('variables')!r} != {expected!r}"
        return None
    return {"method": "POST", "url": graphql, "json": check,
            "body": body or {"data": {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": item}}}}}


def patch_issue(fields, *, number=12, state="open"):
    return {"method": "PATCH", "url": f"{ISSUES}/{number}", "json": fields,
            "body": {"number": number, "node_id": f"I_{number}", "state": state,
                     "html_url": f"https://github.com/{OWNER}/{REPO}/issues/{number}"}}


def patch_content(*, number=12):
    def check(payload):
        if set(payload) != {"title", "body", "labels"}:
            return f"patch: fields {sorted(payload)!r}"
        return None
    return {"method": "PATCH", "url": f"{ISSUES}/{number}", "json": check,
            "body": {"number": number, "node_id": f"I_{number}", "state": "open",
                     "html_url": f"https://github.com/{OWNER}/{REPO}/issues/{number}"}}


class GitHubTransport:
    def __init__(self, expected):
        self.expected = list(expected)
        self.requests = []
        self.unexpected = []
        self.mismatches = []

    def handle(self, session, method, url, params=None, json=None, headers=None, **kwargs):
        headers = dict(headers or {})
        self.requests.append({"method": method, "url": url, "params": params, "json": json, "headers": headers,
                              "kwargs": kwargs})
        for index, entry in enumerate(self.expected):
            if entry["method"] == method and entry["url"] == url:
                self.expected.pop(index)
                self._check(entry, params, json, headers, kwargs)
                if entry.get("raise") is not None:
                    raise entry["raise"]
                return self._respond(entry, method, url)
        self.unexpected.append(f"{method} {url}")
        return self._respond({"status": 599, "body": {}}, method, url)

    def _check(self, entry, params, json, headers, kwargs):
        where = f"{entry['method']} {entry['url']}"
        expected_auth = entry.get("auth", AUTH)
        if callable(expected_auth):
            problem = expected_auth(headers.get("Authorization", ""))
            if problem:
                self.mismatches.append(f"{where}: {problem}")
        elif headers.get("Authorization") != expected_auth:
            self.mismatches.append(f"{where}: Authorization header")
        if kwargs.get("allow_redirects") is not False:
            self.mismatches.append(f"{where}: redirects not disabled")
        if kwargs.get("stream") is not True:
            self.mismatches.append(f"{where}: the body is not streamed")
        if kwargs.get("timeout") != (10, 30):
            self.mismatches.append(f"{where}: timeout {kwargs.get('timeout')!r}")
        for key, value in (entry.get("params") or {}).items():
            if (params or {}).get(key) != value:
                self.mismatches.append(f"{where}: param {key}={(params or {}).get(key)!r} != {value!r}")
        expected = entry.get("json")
        if callable(expected):
            problem = expected(json or {})
            if problem:
                self.mismatches.append(problem)
        elif expected is not None and json != expected:
            self.mismatches.append(f"{where}: body {json!r} != {expected!r}")

    @staticmethod
    def _respond(entry, method, url):
        response = requests.Response()
        response.status_code = entry.get("status", 200)
        body = entry.get("body")
        response._content = body if isinstance(body, bytes) else (b"" if body is None else
                                                                   json_module.dumps(body).encode())
        response.headers.update({"Content-Type": "application/json", **(entry.get("headers") or {})})
        response._content_consumed = True  # iter_content serves the canned body
        response.url = url
        response.request = requests.Request(method, url).prepare()
        return response

    @contextmanager
    def installed(self):
        with patch("requests.Session.request", autospec=True, side_effect=self.handle):
            yield self

    def methods(self):
        return [(r["method"], r["url"]) for r in self.requests]

    def assert_complete(self, test):
        test.assertEqual([], self.unexpected, "requests outside the expected table")
        test.assertEqual([], self.mismatches, "expected requests that did not match")
        test.assertEqual([], self.expected, "expected requests that were never made")
