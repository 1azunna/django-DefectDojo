"""
Network fakes for the Sensei tests. Nothing here reaches a real LLM or repository API.

- ``LlmTransport``: an expected-request table for the anthropic SDK, installed at the httpx2 transport
  (``HTTPTransport.handle_request``), the SDK's last step before the socket. Each expected request asserts its
  method, URL, headers and JSON body; a request that matches no entry is recorded in ``unexpected`` and answered
  with a non-retryable 500 instead of raising (the code under test catches exceptions).
- ``fake_dns``: patches ``socket.getaddrinfo`` with a host -> address table.
- ``ConnectRecorder``: replaces ``socket.create_connection`` and urllib3's, records every address a connection is opened to,
  and refuses it, so a test can prove which address the pinned transport would have reached.
- ``sse``: a Messages API response as the server-sent events a streaming call reads.
- ``ScmTransport``: an expected-request table for repository HTTP, installed at ``requests.Session.request``.
- ``CredentialTransport``: an expected-request table for platform credential lookups, installed at
  ``requests.adapters.HTTPAdapter.send``.
"""
import json
import socket
from contextlib import contextmanager
from unittest.mock import patch
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import httpx2
import requests
import requests.adapters

NO_RETRY = {"x-should-retry": "false"}
json_module = json


def message(*, content=None, stop_reason="end_turn", model="claude-opus-5-5", usage=None, stop_details=None,
            msg_id="msg_test"):
    body = {
        "id": msg_id, "type": "message", "role": "assistant", "model": model,
        "content": content if content is not None else [{"type": "text", "text": "OK"}],
        "stop_reason": stop_reason, "stop_sequence": None,
        "usage": usage or {"input_tokens": 11, "output_tokens": 3, "cache_read_input_tokens": 5,
                           "cache_creation_input_tokens": 7},
    }
    if stop_details is not None:
        body["stop_details"] = stop_details
    return body


def sse(msg: dict) -> bytes:
    """The event stream for one message: message_start, one block at a time, message_delta, message_stop."""
    start = {**msg, "content": [], "stop_reason": None,
             "usage": {"input_tokens": msg["usage"]["input_tokens"], "output_tokens": 0,
                       "cache_read_input_tokens": msg["usage"].get("cache_read_input_tokens", 0),
                       "cache_creation_input_tokens": msg["usage"].get("cache_creation_input_tokens", 0)}}
    events = [("message_start", {"type": "message_start", "message": start})]
    for index, block in enumerate(msg["content"]):
        if block["type"] == "text":
            events.extend((("content_block_start", {"type": "content_block_start", "index": index,
                                                    "content_block": {"type": "text", "text": ""}}),
                           ("content_block_delta", {"type": "content_block_delta", "index": index,
                                                    "delta": {"type": "text_delta", "text": block["text"]}})))
        elif block["type"] == "tool_use":
            events.extend((("content_block_start", {"type": "content_block_start", "index": index,
                                                    "content_block": {**block, "input": {}}}),
                           ("content_block_delta", {"type": "content_block_delta", "index": index,
                                                    "delta": {"type": "input_json_delta",
                                                              "partial_json": json.dumps(block["input"])}})))
        events.append(("content_block_stop", {"type": "content_block_stop", "index": index}))
    delta = {"type": "message_delta", "delta": {"stop_reason": msg["stop_reason"], "stop_sequence": None},
             "usage": {"output_tokens": msg["usage"]["output_tokens"]}}
    if msg.get("stop_details") is not None:
        delta["delta"]["stop_details"] = msg["stop_details"]
    events.extend((("message_delta", delta), ("message_stop", {"type": "message_stop"})))
    return "".join(f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events).encode()


class LlmTransport:

    """
    expected: [{"method", "url", "headers": {name: value}, "json": {key: value} (subset) or a callable(body),
               "status", "body": dict | bytes, "response_headers": {...}}]
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.requests = []
        self.unexpected = []
        self.mismatches = []

    def handle(self, transport, request):
        body = request.read()
        try:
            payload = json.loads(body) if body else None
        except ValueError:
            payload = None
        self.requests.append({"method": request.method, "url": str(request.url), "headers": dict(request.headers),
                              "json": payload})
        for index, entry in enumerate(self.expected):
            if entry["method"] == request.method and entry["url"] == str(request.url):
                self.expected.pop(index)
                self._check(entry, request, payload)
                return self._respond(entry, request)
        self.unexpected.append(f"{request.method} {request.url}")
        return httpx2.Response(500, json={"type": "error", "error": {"type": "api_error", "message": "unexpected"}},
                               headers=NO_RETRY, request=request)

    def _check(self, entry, request, payload):
        for name, value in (entry.get("headers") or {}).items():
            if request.headers.get(name) != value:
                self.mismatches.append(f"header {name}: {request.headers.get(name)!r} != {value!r}")
        expected = entry.get("json")
        if callable(expected):
            problem = expected(payload)
            if problem:
                self.mismatches.append(problem)
        elif expected is not None:
            for key, value in expected.items():
                if (payload or {}).get(key) != value:
                    self.mismatches.append(f"body {key}: {(payload or {}).get(key)!r} != {value!r}")

    @staticmethod
    def _respond(entry, request):
        headers = {**NO_RETRY, **(entry.get("response_headers") or {})}
        body = entry.get("body")
        if isinstance(body, bytes):
            headers.setdefault("content-type", "text/event-stream")
            return httpx2.Response(entry.get("status", 200), content=body, headers=headers, request=request)
        return httpx2.Response(entry.get("status", 200), json=body, headers=headers, request=request)

    @contextmanager
    def installed(self):
        with patch.object(httpx2.HTTPTransport, "handle_request", autospec=True, side_effect=self.handle):
            yield self

    def assert_complete(self, test):
        test.assertEqual([], self.unexpected, "requests outside the expected table")
        test.assertEqual([], self.mismatches, "expected requests that did not match")
        test.assertEqual([], self.expected, "expected requests that were never made")


@contextmanager
def fake_dns(table):
    """socket.getaddrinfo answering from ``table`` (host -> address, or a list of addresses consumed in order)."""
    answers = {host: (list(value) if isinstance(value, list) else value) for host, value in table.items()}

    def getaddrinfo(host, port, *args, **kwargs):
        value = answers.get(host)
        if value is None:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        if isinstance(value, list):
            value = value.pop(0) if len(value) > 1 else value[0]
        family = socket.AF_INET6 if ":" in value else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (value, port or 443))]

    with patch("socket.getaddrinfo", side_effect=getaddrinfo):
        yield


class ConnectRecorder:
    def __init__(self):
        self.addresses = []

    def create_connection(self, address, *args, **kwargs):
        self.addresses.append(address[0])
        raise ConnectionRefusedError(111, "refused by the test")

    @contextmanager
    def installed(self):
        # httpcore2 connects through socket.create_connection, urllib3 (requests) through its own helper
        with patch("socket.create_connection", side_effect=self.create_connection), \
                patch("urllib3.util.connection.create_connection", side_effect=self.create_connection):
            yield self


class ScmTransport:

    """
    An expected-request table for repository HTTP, installed at ``requests.Session.request`` (the method every
    requests call goes through). Each entry: {"method", "url", "params" (subset), "json" (subset or callable),
    "auth" (the expected Authorization header, or a callable returning a problem or None), "status", "body"
    (dict/list -> JSON, bytes -> raw), "headers"}.
    A request outside the table is recorded in ``unexpected`` and answered 599 instead of raising.
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.requests = []
        self.unexpected = []
        self.mismatches = []

    def handle(self, session, method, url, params=None, json=None, headers=None, **kwargs):
        headers = dict(headers or {})
        self.requests.append({"method": method, "url": url, "params": params, "json": json, "headers": headers,
                              "allow_redirects": kwargs.get("allow_redirects"), "timeout": kwargs.get("timeout")})
        for index, entry in enumerate(self.expected):
            if entry["method"] == method and entry["url"] == url:
                self.expected.pop(index)
                self._check(entry, params, json, headers, kwargs)
                return self._respond(entry, method, url)
        self.unexpected.append(f"{method} {url}")
        return self._respond({"status": 599, "body": {}}, method, url)

    def _check(self, entry, params, json, headers, kwargs):
        if callable(entry.get("auth")):
            problem = entry["auth"](headers.get("Authorization"))
            if problem:
                self.mismatches.append(f"{entry['url']}: {problem}")
        elif "auth" in entry and headers.get("Authorization") != entry["auth"]:
            self.mismatches.append(f"{entry['url']}: Authorization {headers.get('Authorization')!r}")
        if kwargs.get("allow_redirects") is not False:
            self.mismatches.append(f"{entry['url']}: redirects not disabled")
        if kwargs.get("timeout") != (10, 30):
            self.mismatches.append(f"{entry['url']}: timeout {kwargs.get('timeout')!r}")
        for key, value in (entry.get("params") or {}).items():
            if (params or {}).get(key) != value:
                self.mismatches.append(f"{entry['url']}: param {key}={(params or {}).get(key)!r} != {value!r}")
        expected = entry.get("json")
        if callable(expected):
            problem = expected(json)
            if problem:
                self.mismatches.append(problem)
        elif expected is not None and json != expected:
            self.mismatches.append(f"{entry['url']}: body {json!r} != {expected!r}")

    @staticmethod
    def _respond(entry, method, url):
        response = requests.Response()
        response.status_code = entry.get("status", 200)
        body = entry.get("body")
        response._content = body if isinstance(body, bytes) else (b"" if body is None else json_module.dumps(body).encode())
        response._content_consumed = True  # iter_content (a streamed read) replays the body
        response.headers.update(entry.get("headers") or {"Content-Type": "application/json"})
        response.url = url
        response.request = requests.Request(method, url).prepare()
        return response

    @contextmanager
    def installed(self):
        with patch("requests.Session.request", autospec=True, side_effect=self.handle):
            yield self

    def assert_complete(self, test):
        test.assertEqual([], self.unexpected, "requests outside the expected table")
        test.assertEqual([], self.mismatches, "expected requests that did not match")
        test.assertEqual([], self.expected, "expected requests that were never made")


class CredentialTransport:

    """
    An expected-request table for credential lookups, installed at ``requests.adapters.HTTPAdapter.send`` (after the
    session's own checks and redirect handling, before any socket). Each entry: {"method", "url" (without the query),
    "query" (subset), "headers" (subset), "status", "body" (dict/list -> JSON, str/bytes -> raw), "response_headers"}.
    Every request records the adapter's egress policy and the proxies it was given. A request outside the table is
    recorded in ``unexpected`` and answered 599 instead of raising.
    """

    def __init__(self, expected):
        self.expected = list(expected)
        self.requests = []
        self.unexpected = []
        self.mismatches = []

    def handle(self, adapter, request, **kwargs):
        parsed = urlsplit(request.url)
        url = urlunsplit(parsed._replace(query=""))
        headers = dict(request.headers)
        self.requests.append({"method": request.method, "url": request.url, "headers": headers,
                              "body": request.body, "policy": getattr(adapter, "_pro_egress_policy", None),
                              "proxies": kwargs.get("proxies")})
        for index, entry in enumerate(self.expected):
            if entry["method"] == request.method and entry["url"] == url:
                self.expected.pop(index)
                query = dict(parse_qsl(parsed.query))
                for key, value in (entry.get("query") or {}).items():
                    if query.get(key) != value:
                        self.mismatches.append(f"{url}: query {key}={query.get(key)!r} != {value!r}")
                for name, value in (entry.get("headers") or {}).items():
                    if headers.get(name) != value:
                        self.mismatches.append(f"{url}: header {name}={headers.get(name)!r} != {value!r}")
                return self._respond(entry, request)
        self.unexpected.append(f"{request.method} {request.url}")
        return self._respond({"status": 599, "body": b""}, request)

    @staticmethod
    def _respond(entry, request):
        response = requests.Response()
        response.status_code = entry.get("status", 200)
        body = entry.get("body")
        if isinstance(body, dict | list):
            response._content = json_module.dumps(body).encode()
            response.headers["Content-Type"] = "application/json"
        else:
            response._content = body.encode() if isinstance(body, str) else (body or b"")
            response.headers["Content-Type"] = "text/plain"
        response.headers.update(entry.get("response_headers") or {})
        response.url = request.url
        response.request = request
        return response

    @contextmanager
    def installed(self):
        with patch.object(requests.adapters.HTTPAdapter, "send", autospec=True, side_effect=self.handle):
            yield self

    def assert_complete(self, test):
        test.assertEqual([], self.unexpected, "requests outside the expected table")
        test.assertEqual([], self.mismatches, "expected requests that did not match")
        test.assertEqual([], self.expected, "expected requests that were never made")
