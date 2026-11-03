"""
Connector egress policy: private hosts and networks the connectors may reach, pinned connections, enforce().

The network is faked at its two edges only: name resolution (socket.getaddrinfo) and the socket connect
(urllib3.util.connection.create_connection, replaced by a recorder). Everything between them, requests' adapter,
redirect handling, urllib3's pools and the egress module, runs for real. A connection the recorder serves goes to a
throwaway HTTP server on 127.0.0.1; every other connection is refused. The server also plays an HTTP proxy: it
records absolute-form requests and CONNECT lines, and behind a CONNECT it terminates TLS with a certificate for
TLS_HOST, recording the SNI.
"""
import datetime
import errno
import ipaddress
import json
import socket
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.test import override_settings
from django.urls import reverse
from requests.adapters import HTTPAdapter

from dojo.pro.connectors import egress, services
from dojo.pro.connectors.constants import OperationStatus, OperationType
from dojo.pro.connectors.models import UpstreamRecord
from dojo.utils_ssrf import SSRFError
from unittests.dojo_test_case import DojoTestCase
from unittests.pro.test_connectors_upstream import ConnectorWorldMixin

PUBLIC_IP = "93.184.216.34"
METADATA = ("169.254.169.254", "fd00:ec2::254", "100.100.100.200", "192.0.0.192")
EVERYTHING = ["0.0.0.0/0", "::/0"]
TLS_HOST = "secure.example"
PROXIES = {"http": "http://proxy.corp.example:3128", "https": "http://proxy.corp.example:3128"}


def _write_certificate(directory: Path) -> tuple[str, str]:
    """A self-signed certificate valid for TLS_HOST only (no IP address), as (cert path, key path)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, TLS_HOST)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(TLS_HOST)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append({"path": self.path, "host": self.headers.get("Host")})
        if self.server.redirect_to:
            self.send_response(302)
            self.send_header("Location", self.server.redirect_to)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps({"paging": {"total": 1},
                           "components": [{"key": "proj-1", "name": "Project One"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        # A CONNECT proxy: answer 200, then be the origin behind the tunnel over TLS
        self.server.requests.append({"connect": self.path, "host": self.headers.get("Host")})
        self.send_response(200, "Connection established")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        with self.server.tls_context.wrap_socket(self.connection, server_side=True) as tls:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = tls.recv(4096)
                if not chunk:
                    return
                head += chunk
            lines = head.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
            fields = dict(line.split(": ", 1) for line in lines[1:])
            self.server.requests.append({"tunnelled": lines[0], "host": fields.get("Host")})
            tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

    def log_message(self, *args):
        pass


class EgressNetworkMixin:

    """A fake resolver, a connect recorder and a local HTTP server standing in for whatever address is served."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = HTTPServer(("127.0.0.1", 0), _Handler)
        cls.server.requests = []
        cls.server.redirect_to = None
        cls.certificate_dir = tempfile.TemporaryDirectory()
        cls.certificate, key = _write_certificate(Path(cls.certificate_dir.name))
        cls.server.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server.tls_context.load_cert_chain(cls.certificate, key)
        cls.server.sni = []
        cls.server.tls_context.sni_callback = lambda _sock, name, _ctx: cls.server.sni.append(name)
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.certificate_dir.cleanup()
        super().tearDownClass()

    def setUp(self):
        super().setUp()
        self.server.requests.clear()
        self.server.sni.clear()
        self.server.redirect_to = None
        self.dns = {}  # host -> list of answers; a list of lists answers one entry per lookup
        self.lookups = []
        self.connects = []
        self.served = set()  # (ip or host, port) the recorder hands to the local server
        resolver = patch("socket.getaddrinfo", side_effect=self._getaddrinfo)
        recorder = patch("urllib3.util.connection.create_connection", side_effect=self._create_connection)
        resolver.start()
        recorder.start()
        self.addCleanup(resolver.stop)
        self.addCleanup(recorder.stop)

    def _getaddrinfo(self, host, port, family=0, type=0, proto=0, flags=0):  # noqa: A002 -- socket's signature
        self.lookups.append(host)
        try:
            ipaddress.ip_address(host)
            answers = [host]
        except ValueError:
            if host not in self.dns:
                raise socket.gaierror(socket.EAI_NONAME, "Name or service not known") from None
            answers = self.dns[host]
            if answers and isinstance(answers[0], list):
                answers = answers.pop(0) if len(answers) > 1 else answers[0]
        result = []
        for ip in answers:
            if ipaddress.ip_address(ip).version == 6:
                result.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)))
            else:
                result.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)))
        return result

    def _create_connection(self, address, timeout=None, source_address=None, socket_options=None):
        self.connects.append(tuple(address))
        if tuple(address) not in self.served:
            raise ConnectionRefusedError(errno.ECONNREFUSED, "refused by the test recorder")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect(self.server.server_address)
        return sock

    def assert_refused(self, call, *args, **kwargs):
        with self.assertRaises(SSRFError) as ctx:
            call(*args, **kwargs)
        self.assertEqual([], self.connects, "a refused address must never reach the socket")
        return str(ctx.exception)

    def assert_connects_to(self, url, expected, policy):
        """The request reaches the socket layer at ``expected`` (the recorder refuses it there)."""
        with self.assertRaises(requests.ConnectionError):
            egress.session(policy).get(url, timeout=5)
        self.assertEqual([expected], self.connects)


def policy(hosts=(), networks=()):
    return egress.EgressPolicy.from_lists(hosts, networks)


class EgressPolicyTest(EgressNetworkMixin, ConnectorWorldMixin, DojoTestCase):
    @classmethod
    def setUpTestData(cls):
        cls.build_world()

    # ------------------------------------------------------------------ the rule

    def test_allowlisted_hostname_is_accepted(self):
        self.dns["sonar.corp.example"] = ["10.20.0.5"]
        self.dns["other.corp.example"] = ["10.20.0.6"]
        allowed = policy(hosts=["Sonar.Corp.Example."])
        self.assert_connects_to("http://sonar.corp.example/api", ("10.20.0.5", 80), allowed)
        self.connects.clear()
        reason = self.assert_refused(egress.session(allowed).get, "http://other.corp.example/", timeout=5)
        self.assertIn("non-public address 10.20.0.6", reason)
        # A listed host never admits the always-refused addresses
        self.dns["sonar.corp.example"] = ["127.0.0.1"]
        self.assert_refused(egress.session(allowed).get, "http://sonar.corp.example/", timeout=5)

    def test_wildcard_matches_whole_labels_only(self):
        wildcard = policy(hosts=["*.corp.example", "build.example"])
        for host in ("a.corp.example", "a.b.corp.example", "A.Corp.Example.", "build.example"):
            self.assertTrue(wildcard.allows(host, "10.0.0.1"), host)
        for host in ("corp.example", "evilcorp.example", "a.corp.example.evil.example", "x.build.example",
                     "build.example.evil", "10.0.0.1"):
            self.assertFalse(wildcard.allows(host, "10.0.0.1"), host)
        # The same through a pinned session
        self.dns["a.b.corp.example"] = ["10.0.0.1"]
        self.dns["evilcorp.example"] = ["10.0.0.1"]
        self.assert_connects_to("http://a.b.corp.example/", ("10.0.0.1", 80), wildcard)
        self.connects.clear()
        self.assert_refused(egress.session(wildcard).get, "http://evilcorp.example/", timeout=5)

    def test_bare_ip_location_inside_listed_network_is_accepted(self):
        cidr = policy(networks=["10.20.0.0/16", "fd12:3456::/32"])
        self.assert_connects_to("http://10.20.1.5:9000/api", ("10.20.1.5", 9000), cidr)
        self.connects.clear()
        self.assert_refused(egress.session(cidr).get, "http://10.30.0.1/", timeout=5)
        self.assertTrue(cidr.allows("", "fd12:3456::1"))
        self.assertFalse(cidr.allows("", "fd99::1"))
        # IPv4-mapped IPv6 addresses are checked as IPv4
        self.assertTrue(cidr.allows("", "::ffff:10.20.0.1"))
        self.assertFalse(policy(networks=["::/0"]).allows("", "::ffff:10.20.0.1"))
        self.assertFalse(policy(networks=EVERYTHING).allows("", "::ffff:127.0.0.1"))

    def test_private_address_refused_by_default(self):
        self.dns["sonar.corp.example"] = ["10.20.0.5"]
        empty = egress.EgressPolicy.from_settings()
        self.assertEqual(egress.EgressPolicy(), empty)
        for ip in ("10.20.0.5", "192.168.1.1", "172.16.0.1", "100.64.0.1", "fd00::1"):
            self.assertFalse(empty.allows("sonar.corp.example", ip), ip)
        self.assertTrue(empty.allows("sonar.example.com", PUBLIC_IP))
        connector = self.make_connector("sonarqube", label="Sonar Private",
                                        location="http://sonar.corp.example/api", issue_types=["VULNERABILITY"])
        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("The location was refused", op.errors[0])
        self.assertIn("10.20.0.5", op.errors[0])
        self.assertEqual([], self.connects)

    @override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS=["10.20.0.0/16"])
    def test_allowlisted_private_address_is_accepted(self):
        # The OSS SonarQube client builds its own requests.Session inside enforce(): it connects to the vetted address
        self.dns["sonar.corp.example"] = ["10.20.0.5"]
        self.served.add(("10.20.0.5", 80))
        connector = self.make_connector("sonarqube", label="Sonar Private",
                                        location="http://sonar.corp.example/api", issue_types=["VULNERABILITY"])
        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.SUCCESS, op.status, op.errors)
        self.assertEqual([("10.20.0.5", 80)], self.connects)
        self.assertEqual("sonar.corp.example", self.server.requests[0]["host"])
        self.assertTrue(self.server.requests[0]["path"].startswith("/api/components/search"))
        self.assertEqual(["proj-1"], list(UpstreamRecord.objects.filter(connector=connector)
                                          .values_list("vendor_id", flat=True)))

    def test_link_local_and_loopback_always_refused(self):
        for networks in (EVERYTHING, ["127.0.0.0/8", "169.254.0.0/16", "fe80::/10", "::1/128"]):
            listed = policy(hosts=["svc.corp.example"], networks=networks)
            for ip in ("127.0.0.1", "127.8.8.8", "::1", "169.254.1.1", "fe80::1", "0.0.0.0", "::",  # noqa: S104
                       "224.0.0.1", "ff02::1", "::ffff:127.0.0.1"):
                self.assertFalse(listed.allows("svc.corp.example", ip), (networks, ip))
        listed = policy(hosts=["svc.corp.example"], networks=EVERYTHING)
        for ip in ("127.0.0.1", "169.254.1.1", "fe80::1"):
            self.dns["svc.corp.example"] = [ip]
            self.assert_refused(egress.session(listed).get, "http://svc.corp.example/", timeout=5)
            self.assert_refused(egress.check_url, "http://svc.corp.example/", listed)
            self.assert_refused(egress.session(listed).get, f"http://{ip if ':' not in ip else f'[{ip}]'}/",
                                timeout=5)

    def test_metadata_addresses_refused_even_when_allowlisted(self):
        listed = policy(hosts=["meta.corp.example"], networks=EVERYTHING)
        for ip in METADATA:
            self.assertFalse(listed.allows("meta.corp.example", ip), ip)
            # The literal address, with 0.0.0.0/0 and ::/0 listed
            literal = f"http://[{ip}]/" if ":" in ip else f"http://{ip}/"
            self.assertIn("cloud metadata", self.assert_refused(egress.check_url, literal, listed))
            self.assert_refused(egress.session(listed).get, literal, timeout=5)
            # Through a listed hostname that resolves to it
            self.dns["meta.corp.example"] = [ip]
            self.assert_refused(egress.check_url, "http://meta.corp.example/", listed)
            self.assert_refused(egress.session(listed).get, "http://meta.corp.example/latest/meta-data/", timeout=5)
        # A listed network that would otherwise contain them still admits its other addresses
        self.assertTrue(policy(networks=["100.64.0.0/10", "fd00::/8"]).allows("", "100.100.100.201"))
        self.assertTrue(policy(networks=["100.64.0.0/10", "fd00::/8"]).allows("", "fd00:ec2::253"))

    def test_forbidden_ipv4_embedded_in_ipv6_is_refused(self):
        def teredo(ipv4):
            server = int(ipaddress.IPv4Address("65.54.227.120"))
            return ipaddress.IPv6Address((0x20010000 << 96) | (server << 64) | (0x8000 << 48) | (0xFFFF << 32)
                                         | (int(ipv4) ^ 0xFFFFFFFF))

        forms = {
            "IPv4-compatible": lambda ipv4: ipaddress.IPv6Address(int(ipv4)),
            "NAT64 64:ff9b::/96": lambda ipv4: ipaddress.IPv6Address(int(ipaddress.IPv6Address("64:ff9b::")) | int(ipv4)),
            "NAT64 64:ff9b:1::/48": lambda ipv4: ipaddress.IPv6Address(int(ipaddress.IPv6Address("64:ff9b:1::"))
                                                                       | int(ipv4)),
            "6to4": lambda ipv4: ipaddress.IPv6Address((0x2002 << 112) | (int(ipv4) << 80) | 1),
            "Teredo": teredo,
        }
        self.assertEqual("64:ff9b::7f00:1", str(forms["NAT64 64:ff9b::/96"](ipaddress.IPv4Address("127.0.0.1"))))
        self.assertEqual("2002:7f00:1::1", str(forms["6to4"](ipaddress.IPv4Address("127.0.0.1"))))
        self.assertEqual(ipaddress.IPv4Address("127.0.0.1"),
                         teredo(ipaddress.IPv4Address("127.0.0.1")).teredo[1])
        empty = policy()
        covering = policy(hosts=["svc.corp.example"], networks=EVERYTHING)
        private_listed = policy(networks=["::/0", "10.0.0.0/8"])
        for form, build in forms.items():
            for ipv4 in ("127.0.0.1", "169.254.1.1", "169.254.169.254", "100.100.100.200", "0.0.0.0"):  # noqa: S104
                ip = str(build(ipaddress.IPv4Address(ipv4)))
                if ip == "::":
                    continue  # IPv4-compatible 0.0.0.0 is the unspecified address itself
                for listed in (empty, covering, private_listed):
                    reason = listed.refusal("svc.corp.example", ip)
                    self.assertIsNotNone(reason, (form, ipv4, listed))
                    self.assertIn(f"carries {ipv4}", reason, (form, ipv4))
            # An embedded private address needs a listed network: a covering IPv6 CIDR or a listed host is not enough
            ip = str(build(ipaddress.IPv4Address("10.1.2.3")))
            ipv6_covering = policy(hosts=["svc.corp.example"], networks=["::/0"])
            for listed in (empty, ipv6_covering, policy(networks=["::/0", "192.168.0.0/16"])):
                self.assertIsNotNone(listed.refusal("svc.corp.example", ip), (form, listed))
            self.assertIn("carries non-public address 10.1.2.3", ipv6_covering.refusal("svc.corp.example", ip), form)
            # An embedded private address is permitted when a listed network contains it
            self.assertIsNone(private_listed.refusal("", ip), form)
        # The always-refused embedded address is refused through a resolver too, before any connect
        self.dns["nat64.example"] = ["64:ff9b::7f00:1"]
        self.assertIn("carries 127.0.0.1", self.assert_refused(egress.check_url, "http://nat64.example/", empty))
        self.assert_refused(egress.session(covering).get, "http://nat64.example/", timeout=5)
        # A public IPv4 address behind NAT64 stays accepted with nothing listed
        self.assertIsNone(empty.refusal("", str(forms["NAT64 64:ff9b::/96"](ipaddress.IPv4Address(PUBLIC_IP)))))

    # ------------------------------------------------------------------ pinning

    def test_dns_change_between_check_and_connect_cannot_redirect(self):
        # A rebinding resolver answers public, then loopback. The pinned connection resolves once and connects to the
        # address it checked; the hostname is kept for the Host header.
        self.dns["rebind.example"] = [[PUBLIC_IP], ["127.0.0.1"]]
        self.served.add((PUBLIC_IP, 80))
        response = egress.session(policy()).get("http://rebind.example/x", timeout=5)
        self.assertEqual(200, response.status_code)
        self.assertEqual([(PUBLIC_IP, 80)], self.connects)
        self.assertEqual(["rebind.example"], self.lookups)
        self.assertEqual("rebind.example", self.server.requests[0]["host"])

    @override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS=["*.corp.example"])
    def test_fetch_context_session_follows_the_policy(self):
        # Native fetchers get services.fetch_context's session: pinned, and allowing the listed private hosts
        self.dns["gitlab.corp.example"] = ["10.4.4.4"]
        self.dns["other.example"] = ["10.5.5.5"]
        connector = self.make_connector("sonarqube", label="Sonar Ctx", location="https://sonar.example.com/api",
                                        issue_types=["VULNERABILITY"])
        session = services.fetch_context(connector, services.spec_for(connector)).session
        with self.assertRaises(requests.ConnectionError):
            session.get("http://gitlab.corp.example/api/v4/projects", timeout=5)
        self.assertEqual([("10.4.4.4", 80)], self.connects)
        self.connects.clear()
        self.assert_refused(session.get, "http://other.example/", timeout=5)

    def test_dns_change_after_the_location_check_fails_the_operation(self):
        # The pre-flight check sees a public address; the OSS client's own connection then resolves to a private one
        self.dns["sonar.example.com"] = [[PUBLIC_IP], ["10.9.9.9"]]
        connector = self.make_connector("sonarqube", label="Sonar Rebind",
                                        location="http://sonar.example.com/api", issue_types=["VULNERABILITY"])
        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("The location was refused", op.errors[0])
        self.assertIn("10.9.9.9", op.errors[0])
        self.assertEqual(["sonar.example.com", "sonar.example.com"], self.lookups)
        self.assertEqual([], self.connects)

    def test_redirect_to_internal_address_fails_the_operation(self):
        self.dns["sonar.example.com"] = [PUBLIC_IP]
        self.dns["internal.example"] = ["10.1.2.3"]
        self.served.add((PUBLIC_IP, 80))
        self.server.redirect_to = "http://internal.example/"
        connector = self.make_connector("sonarqube", label="Sonar Redirect",
                                        location="http://sonar.example.com/api", issue_types=["VULNERABILITY"])
        op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
        op = services.execute_operation(op.id)
        self.assertEqual(OperationStatus.FAILED, op.status)
        self.assertIn("The location was refused", op.errors[0])
        self.assertIn("10.1.2.3", op.errors[0])
        self.assertEqual(1, len(self.server.requests))
        self.assertEqual([(PUBLIC_IP, 80)], self.connects)
        self.assertIn("internal.example", self.lookups)

    def test_proxy_target_is_checked(self):
        # Through a proxy the proxy resolves the target, so egress resolves and checks the target host itself
        self.dns["internal.example"] = ["10.1.2.3"]
        self.dns["public.example"] = [PUBLIC_IP]
        self.dns["proxy.corp.example"] = ["10.0.0.3"]
        self.served.add(("proxy.corp.example", 3128))
        with egress.enforce(policy()):
            client = requests.Session()
            pinned = egress.session(policy())
            for s in (client, pinned):
                self.assert_refused(s.get, "http://internal.example/", proxies=PROXIES, timeout=5)
                self.assert_refused(s.get, "https://internal.example/", proxies=PROXIES, timeout=5)
                self.assert_refused(s.get, "http://169.254.169.254/", proxies=PROXIES, timeout=5)
            response = client.get("http://public.example/p", proxies=PROXIES, timeout=5)
        self.assertEqual(200, response.status_code)
        self.assertEqual([("proxy.corp.example", 3128)], self.connects)
        self.assertEqual(f"http://{PUBLIC_IP}/p", self.server.requests[0]["path"])
        self.assertEqual("public.example", self.server.requests[0]["host"])

    def test_proxy_tunnel_connects_to_the_checked_address(self):
        # A rebinding resolver answers public at the check and loopback afterwards. The CONNECT names the checked
        # address, so the proxy never resolves the name; TLS still verifies the certificate for the hostname.
        self.served.add(("proxy.corp.example", 3128))
        for make in (requests.Session, lambda: egress.session(policy())):
            self.server.requests.clear()
            self.server.sni.clear()
            self.lookups.clear()
            self.connects.clear()
            self.dns[TLS_HOST] = [[PUBLIC_IP], ["127.0.0.1"]]
            with egress.enforce(policy()):
                response = make().get(f"https://{TLS_HOST}/x", proxies=PROXIES, verify=self.certificate, timeout=5)
            self.assertEqual(200, response.status_code)
            self.assertEqual([{"connect": f"{PUBLIC_IP}:443", "host": f"{PUBLIC_IP}:443"},
                              {"tunnelled": "GET /x HTTP/1.1", "host": TLS_HOST}], self.server.requests)
            self.assertEqual([TLS_HOST], self.server.sni)
            self.assertEqual([TLS_HOST], self.lookups)
            self.assertEqual([("proxy.corp.example", 3128)], self.connects)

    def test_proxy_forward_requests_the_checked_address(self):
        # Plain HTTP through a proxy: the absolute URI names the checked address and Host keeps the hostname
        self.served.add(("proxy.corp.example", 3128))
        for make in (requests.Session, lambda: egress.session(policy())):
            self.server.requests.clear()
            self.lookups.clear()
            self.dns["plain.example"] = [[PUBLIC_IP], ["127.0.0.1"]]
            with egress.enforce(policy()):
                response = make().get("http://plain.example:8080/p?q=1", proxies=PROXIES,
                                      headers={"Host": "internal.example"}, timeout=5)
            self.assertEqual(200, response.status_code)
            self.assertEqual([{"path": f"http://{PUBLIC_IP}:8080/p?q=1", "host": "plain.example:8080"}],
                             self.server.requests)
            self.assertEqual(["plain.example"], self.lookups)

    def test_socks_proxy_is_refused(self):
        self.dns["public.example"] = [PUBLIC_IP]
        for scheme in ("socks5", "socks5h", "socks4"):
            proxies = {"http": f"{scheme}://proxy.corp.example:1080", "https": f"{scheme}://proxy.corp.example:1080"}
            with egress.enforce(policy()):
                for s in (requests.Session(), egress.session(policy())):
                    # Without the refusal requests fails on its own (no SOCKS support installed), so catch both
                    with self.assertRaises((SSRFError, requests.RequestException)) as ctx:
                        s.get("https://public.example/", proxies=proxies, timeout=5)
                    self.assertIsInstance(ctx.exception, SSRFError)
                    self.assertIn(f"SOCKS proxy {scheme}://", str(ctx.exception))
                    self.assertEqual([], self.connects)

    # ------------------------------------------------------------------ enforce()

    def _client_is_pinned(self):
        """A plain requests.Session created now: does it refuse an internal address before connecting?"""
        self.dns["internal.example"] = ["10.1.2.3"]
        self.connects.clear()
        try:
            requests.Session().get("http://internal.example/", timeout=5)
        except SSRFError:
            return self.connects == []
        except requests.ConnectionError:
            # Unpinned: urllib3 hands the hostname to the socket layer and resolves it there
            self.assertEqual([("internal.example", 80)], self.connects)
            return False
        self.fail("the request unexpectedly succeeded")
        return None

    def test_enforce_restores_the_adapter_after_the_block(self):
        original = (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for)
        self.assertFalse(self._client_is_pinned())
        with egress.enforce(policy()):
            self.assertTrue(self._client_is_pinned())
            inside = requests.Session()
        self.assertEqual(original, (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for))
        self.assertFalse(self._client_is_pinned())
        # A session created inside the block stays pinned after it
        self.connects.clear()
        self.assert_refused(inside.get, "http://internal.example/", timeout=5)

    def test_enforce_restores_the_adapter_when_the_block_raises(self):
        original = (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for)
        with self.assertRaisesMessage(RuntimeError, "boom"), egress.enforce(policy()):
            self.assertTrue(self._client_is_pinned())
            msg = "boom"
            raise RuntimeError(msg)
        self.assertEqual(original, (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for))
        self.assertFalse(self._client_is_pinned())

    def test_nested_enforce_restores_once(self):
        original = (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for)
        with egress.enforce(policy()):
            with egress.enforce(policy()):
                self.assertTrue(self._client_is_pinned())
            self.assertTrue(self._client_is_pinned(), "leaving the inner block must not unpin the outer one")
        self.assertEqual(original, (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for))
        self.assertFalse(self._client_is_pinned())

        # Overlapping blocks in two threads: the first to leave must not unpin the other
        entered, release, left = threading.Event(), threading.Event(), threading.Event()

        def worker():
            with egress.enforce(policy()):
                entered.set()
                release.wait(5)
            left.set()

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(entered.wait(5))
        with egress.enforce(policy()):
            release.set()
            self.assertTrue(left.wait(5))
            thread.join(5)
            self.assertTrue(self._client_is_pinned(), "the other thread's exit must not unpin this block")
        self.assertEqual(original, (HTTPAdapter.init_poolmanager, HTTPAdapter.proxy_manager_for))

    # ------------------------------------------------------------------ settings and form note

    def test_malformed_entry_fails_the_operation_naming_it(self):
        self.dns["sonar.example.com"] = [PUBLIC_IP]
        connector = self.make_connector("sonarqube", label="Sonar Bad Config",
                                        location="http://sonar.example.com/api", issue_types=["VULNERABILITY"])
        for overrides, entry in (
                ({"PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS": ["10.0.0.0/8", "10.0.0.1/33"]}, "10.0.0.1/33"),
                ({"PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS": ["10.0.0.1/8"]}, "10.0.0.1/8"),
                ({"PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS": ["sonar corp"]}, "sonar corp"),
                ({"PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS": ["*"]}, "*"),
                ({"PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS": ["a.*.example"]}, "a.*.example"),
                ({"PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS": ["10.0.0.1"]}, "10.0.0.1")):
            with self.subTest(entry=entry), override_settings(**overrides):
                self.connects.clear()
                op = services.request_operation(connector, OperationType.DISCOVER, user=self.admin)
                op = services.execute_operation(op.id)
                self.assertEqual(OperationStatus.FAILED, op.status)
                self.assertIn(repr(entry), op.errors[0])
                self.assertEqual([], self.connects)
                # The page still renders; it names the entry (page loads may fetch OSS's own message, so connects
                # are not checked past this point)
                self.client.force_login(self.admin)
                response = self.client.get(reverse("pro_connectors_upstream_new", args=["sonarqube"]))
                self.assertEqual(200, response.status_code)
                self.assertIn(repr(entry), response.context["egress_note"]["error"])

    def test_form_note_names_hosts_and_networks(self):
        self.client.force_login(self.admin)
        url = reverse("pro_connectors_upstream_new", args=["sonarqube"])
        response = self.client.get(url)
        self.assertIsNone(response.context["egress_note"])
        self.assertNotContains(response, "data-egress-note")
        with override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_HOSTS=["sonar.corp.example", "*.build.example"],
                               PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS=["10.20.0.0/16"]):
            response = self.client.get(url)
            edit = self.client.get(reverse("pro_connectors_upstream_edit", args=[
                self.make_connector("sonarqube", label="Sonar Note", location="https://sonar.example.com/api",
                                    issue_types=["VULNERABILITY"]).id]))
        self.assertEqual({"hosts": ["sonar.corp.example", "*.build.example"], "networks": ["10.20.0.0/16"]},
                         response.context["egress_note"])
        for page in (response, edit):
            self.assertContains(page, "data-egress-note")
            self.assertContains(page, "sonar.corp.example, *.build.example")
            self.assertContains(page, "10.20.0.0/16")
        with override_settings(PRO_CONNECTORS_ALLOWED_PRIVATE_NETWORKS=["10.20.0.0/16"]):
            response = self.client.get(url)
        self.assertEqual({"hosts": [], "networks": ["10.20.0.0/16"]}, response.context["egress_note"])
