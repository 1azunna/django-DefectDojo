"""
#34 owner decision: "Use the platform's credentials" for Bedrock (the engine's AWS credentials) and Vertex
(Application Default Credentials).

The credential lookups may reach only the listed credential endpoints (dojo.pro.sensei.credentials), and the AI
provider call still refuses every link-local or private address. Every test runs under fake DNS and a
socket.create_connection recorder, so no real connection is opened: lookups are answered by a CredentialTransport
table at HTTPAdapter.send, or refused before it.
"""
import json
import os
import shutil
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote, urlsplit, urlunsplit

from django.urls import reverse

from dojo.pro.diagnostics.models import DiagnosticEvent
from dojo.pro.sensei import credentials, llm
from dojo.pro.sensei.models import AIModelSettings
from unittests.pro.sensei_fakes import ConnectRecorder, CredentialTransport, LlmTransport, fake_dns, message
from unittests.pro.test_sensei_settings import (
    ANTHROPIC_IP,
    AWS_IP,
    GOOGLE_IP,
    MANTLE_HOST,
    MANTLE_URL,
    VERTEX_HOST,
    VERTEX_URL,
    SenseiWorld,
    form_data,
    save_settings,
    service_account_json,
)

ENV_KEY_ID = "AKIAPLATFORMENV00001"
ENV_SECRET = "platform-env-SECRET-0123456789"
STS_KEY_ID = "ASIAPLATFORMSTS00001"
STS_SECRET = "platform-sts-SECRET-0123456789"
STS_TOKEN = "platform-sts-SESSION-token"
ECS_KEY_ID = "ASIAPLATFORMECS00001"
ECS_SECRET = "platform-ecs-SECRET-0123456789"
IMDS_KEY_ID = "ASIAPLATFORMIMDS0001"
IMDS_SECRET = "platform-imds-SECRET-0123456789"
WEB_IDENTITY_TOKEN = "eyJ-platform-web-identity-token"
POD_TOKEN = "pod-identity-AUTHORIZATION-token"
METADATA_TOKEN = "ya29.platform-metadata-token"
USER_TOKEN = "ya29.platform-user-token"
REFRESH_TOKEN = "1//platform-REFRESH-token"
STS_URL = "https://sts.us-east-1.amazonaws.com/"
ROLE_ARN = "arn:aws:iam::123456789012:role/sensei"
SECRETS = (ENV_SECRET, STS_SECRET, STS_TOKEN, ECS_SECRET, IMDS_SECRET, WEB_IDENTITY_TOKEN, POD_TOKEN, METADATA_TOKEN,
           USER_TOKEN, REFRESH_TOKEN)
FAR = "2099-01-01T00:00:00Z"
VALIDATED = "Validated claude-opus-5-5 with the platform's credentials: "
AMBIENT_PREFIXES = ("AWS_", "GOOGLE_", "GCE_", "CLOUDSDK_", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
                    "NO_PROXY", "no_proxy", "ANTHROPIC_")
GCE_SA = "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/"
GCE_TOKEN = "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"
IAM_URL = ("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com"
           ":generateAccessToken")


def sts_response(key_id=STS_KEY_ID, secret=STS_SECRET, token=STS_TOKEN):
    return (
        '<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
        "<AssumeRoleWithWebIdentityResult><Credentials>"
        f"<AccessKeyId>{key_id}</AccessKeyId><SecretAccessKey>{secret}</SecretAccessKey>"
        f"<SessionToken>{token}</SessionToken><Expiration>{FAR}</Expiration></Credentials>"
        "<SubjectFromWebIdentityToken>system:serviceaccount:dojo:sensei</SubjectFromWebIdentityToken>"
        "<AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/sensei/s</Arn>"
        "<AssumedRoleId>AROAEXAMPLE:s</AssumedRoleId></AssumedRoleUser></AssumeRoleWithWebIdentityResult>"
        "<ResponseMetadata><RequestId>req-1</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>")


def container_credentials(key_id, secret):
    return {"AccessKeyId": key_id, "SecretAccessKey": secret, "Token": "container-session", "Expiration": FAR}


class PlatformCredentialsWorld(SenseiWorld):

    def setUp(self):
        super().setUp()
        self.tmp = Path(tempfile.mkdtemp(prefix="sensei-platform-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.gcloud = self.tmp / "gcloud"
        self.gcloud.mkdir()

    @contextmanager
    def platform(self, env=None, dns=None):
        """The process environment holds only ``env`` (no ambient AWS/Google/proxy variables); no real network."""
        cleared = {name: value for name, value in os.environ.items() if not name.startswith(AMBIENT_PREFIXES)}
        cleared["CLOUDSDK_CONFIG"] = str(self.gcloud)
        cleared.update(env or {})
        recorder = ConnectRecorder()
        with ExitStack() as stack:
            stack.enter_context(patch.dict("os.environ", cleared, clear=True))
            stack.enter_context(fake_dns({VERTEX_HOST: GOOGLE_IP, MANTLE_HOST: AWS_IP, **(dns or {})}))
            stack.enter_context(recorder.installed())
            stack.enter_context(patch("anthropic._base_client.time.sleep"))
            stack.enter_context(patch("botocore.endpoint.time.sleep"))
            yield recorder

    def write(self, name, content):
        path = self.tmp / name
        path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return str(path)

    def bedrock(self, **fields):
        values = {"provider": "bedrock", "api_key": "", "aws_region": "us-east-1", "use_platform_credentials": True}
        values.update(fields)
        return save_settings(**values)

    def vertex(self, **fields):
        values = {"provider": "vertex", "api_key": "", "vertex_project_id": "p", "vertex_region": "us-east5",
                  "use_platform_credentials": True}
        values.update(fields)
        return save_settings(**values)

    def run_connection(self, lookups, llm_calls, env=None, dns=None):
        """Run Test Connection through the view and the task; return (run, lookups, llm transport, recorder)."""
        self.client.force_login(self.admin)
        lookups = CredentialTransport(lookups)
        transport = LlmTransport(llm_calls)
        with self.platform(env, dns) as recorder, lookups.installed(), transport.installed():
            run = self.run_test_connection()
        return run, lookups, transport, recorder

    def assert_no_secrets(self, run):
        event = DiagnosticEvent.objects.get(object_id=run.id, operation="ai.test_connection")
        for text in (run.message, event.summary, str(event.detail), str(run.transcript)):
            for secret in SECRETS:
                self.assertNotIn(secret, text)

    def assert_signed_with(self, transport, key_id, token=None):
        headers = transport.requests[0]["headers"]
        self.assertTrue(headers["authorization"].startswith(f"AWS4-HMAC-SHA256 Credential={key_id}/"),
                        headers["authorization"][:60])
        self.assertEqual(token, headers.get("x-amz-security-token"))

    def assert_pinned(self, lookups, policies):
        """Each lookup used the expected egress policy, and no proxy."""
        self.assertEqual(policies, [r["policy"] for r in lookups.requests])
        for request in lookups.requests:
            self.assertFalse(request["proxies"], "credential lookups never use a proxy")


PUBLIC = credentials.egress.EgressPolicy()


def agent_identity_chain():
    """A throwaway self-signed certificate whose SAN carries an Agent Identity SPIFFE ID, as PEM text."""
    import datetime  # noqa: PLC0415 -- only these tests need it

    from cryptography import x509  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes, serialization  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.x509.oid import NameOID  # noqa: PLC0415

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sensei-agent")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(
                "spiffe://agents.global.proj-123.system.id.goog/ns/dojo/sa/sensei")]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def fixed(address):
    return credentials._FixedAddress(address)


class AwsPlatformCredentialsTest(PlatformCredentialsWorld):

    """Each AWS source resolves through its listed endpoint, and Bedrock is signed with what it returned."""

    def test_environment_variables(self):
        self.bedrock()
        run, lookups, transport, recorder = self.run_connection(
            [], [{"method": "POST", "url": MANTLE_URL, "body": message()}],
            env={"AWS_ACCESS_KEY_ID": ENV_KEY_ID, "AWS_SECRET_ACCESS_KEY": ENV_SECRET})
        transport.assert_complete(self)
        lookups.assert_complete(self)
        self.assertEqual(("success", f"{VALIDATED}AWS environment variables"), (run.status, run.message))
        self.assert_signed_with(transport, ENV_KEY_ID)
        self.assertEqual([], recorder.addresses)
        self.assert_no_secrets(run)

    def test_irsa_web_identity_through_regional_sts(self):
        self.bedrock()
        token_file = self.write("token", WEB_IDENTITY_TOKEN)
        sts = {"method": "POST", "url": STS_URL, "body": sts_response(),
               "response_headers": {"Content-Type": "text/xml"}}
        run, lookups, transport, recorder = self.run_connection(
            [sts], [{"method": "POST", "url": MANTLE_URL, "body": message()}],
            env={"AWS_WEB_IDENTITY_TOKEN_FILE": token_file, "AWS_ROLE_ARN": ROLE_ARN,
                 "HTTPS_PROXY": "http://proxy.example:3128"})
        lookups.assert_complete(self)
        transport.assert_complete(self)
        self.assertEqual(("success", f"{VALIDATED}EKS IRSA (web identity token and STS)"), (run.status, run.message))
        body = lookups.requests[0]["body"]
        body = body.decode() if isinstance(body, bytes) else body
        self.assertIn("Action=AssumeRoleWithWebIdentity", body)
        self.assertIn(f"WebIdentityToken={WEB_IDENTITY_TOKEN}", body)
        self.assertNotIn("authorization", {name.lower() for name in lookups.requests[0]["headers"]})
        self.assert_pinned(lookups, [PUBLIC])
        self.assert_signed_with(transport, STS_KEY_ID, STS_TOKEN)
        self.assertEqual([], recorder.addresses)
        self.assert_no_secrets(run)

    def test_ecs_task_role(self):
        self.bedrock()
        run, lookups, transport, recorder = self.run_connection(
            [{"method": "GET", "url": "http://169.254.170.2/v2/credentials/0f1e2d3c",
              "body": container_credentials(ECS_KEY_ID, ECS_SECRET)}],
            [{"method": "POST", "url": MANTLE_URL, "body": message()}],
            env={"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/0f1e2d3c"})
        lookups.assert_complete(self)
        transport.assert_complete(self)
        self.assertEqual("Validated claude-opus-5-5 with the platform's credentials: ECS task role", run.message)
        self.assert_pinned(lookups, [fixed("169.254.170.2")])
        self.assert_signed_with(transport, ECS_KEY_ID, "container-session")
        self.assertEqual([], recorder.addresses)
        self.assert_no_secrets(run)

    def test_eks_pod_identity_with_authorization_token(self):
        self.bedrock()
        for address, url in (("169.254.170.23", "http://169.254.170.23/v1/credentials"),
                             ("fd00:ec2::23", "http://[fd00:ec2::23]/v1/credentials")):
            with self.subTest(url=url):
                run, lookups, transport, recorder = self.run_connection(
                    [{"method": "GET", "url": url, "headers": {"Authorization": POD_TOKEN},
                      "body": container_credentials(ECS_KEY_ID, ECS_SECRET)}],
                    [{"method": "POST", "url": MANTLE_URL, "body": message()}],
                    env={"AWS_CONTAINER_CREDENTIALS_FULL_URI": url,
                         "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": self.write("pod-token", POD_TOKEN)})
                lookups.assert_complete(self)
                transport.assert_complete(self)
                self.assertEqual("Validated claude-opus-5-5 with the platform's credentials: EKS Pod Identity",
                                 run.message)
                self.assert_pinned(lookups, [fixed(address)])
                self.assertEqual([], recorder.addresses)
                self.assert_no_secrets(run)

    def test_ec2_instance_role_over_imdsv2(self):
        self.bedrock()
        base = "http://169.254.169.254/latest"
        run, lookups, transport, recorder = self.run_connection(
            [{"method": "PUT", "url": f"{base}/api/token", "headers": {"x-aws-ec2-metadata-token-ttl-seconds": "21600"},
              "body": "imds-session-token"},
             {"method": "GET", "url": f"{base}/meta-data/iam/security-credentials/",
              "headers": {"x-aws-ec2-metadata-token": "imds-session-token"}, "body": "sensei-role"},
             {"method": "GET", "url": f"{base}/meta-data/iam/security-credentials/sensei-role",
              "headers": {"x-aws-ec2-metadata-token": "imds-session-token"},
              "body": {"Code": "Success", "Type": "AWS-HMAC", "LastUpdated": "2026-11-05T00:00:00Z",
                       **container_credentials(IMDS_KEY_ID, IMDS_SECRET)}}],
            [{"method": "POST", "url": MANTLE_URL, "body": message()}])
        lookups.assert_complete(self)
        transport.assert_complete(self)
        self.assertEqual("Validated claude-opus-5-5 with the platform's credentials: EC2 instance role (IMDSv2)",
                         run.message)
        self.assert_pinned(lookups, [fixed("169.254.169.254")] * 3)
        self.assert_signed_with(transport, IMDS_KEY_ID, "container-session")
        self.assertEqual([], recorder.addresses)
        self.assert_no_secrets(run)

    def test_no_platform_credentials(self):
        self.bedrock()
        # No variables, and no instance metadata service answers the token PUT
        run, _lookups, transport, recorder = self.run_connection([], [], dns={"169.254.169.254": "169.254.169.254"})
        self.assertEqual(("failed", credentials.NO_AWS_CREDENTIALS), (run.status, run.message))
        self.assertEqual([], transport.requests)
        self.assertEqual([], recorder.addresses)


class VertexPlatformCredentialsTest(PlatformCredentialsWorld):

    """Each Application Default Credentials source resolves through its listed endpoint."""

    vertex_call = {"method": "POST", "url": VERTEX_URL, "body": message()}

    def test_gce_metadata_server(self):
        self.vertex()
        run, lookups, transport, recorder = self.run_connection(
            [{"method": "GET", "url": GCE_SA, "query": {"recursive": "true"},
              "headers": {"metadata-flavor": "Google", "Host": "metadata.google.internal"},
              "body": {"email": "sensei@p.iam.gserviceaccount.com", "scopes": [SCOPE]}},
             {"method": "GET", "url": GCE_TOKEN, "query": {"scopes": SCOPE},
              "headers": {"metadata-flavor": "Google", "Host": "metadata.google.internal"},
              "body": {"access_token": METADATA_TOKEN, "expires_in": 3600, "token_type": "Bearer"}}],
            [{**self.vertex_call, "headers": {"authorization": f"Bearer {METADATA_TOKEN}"}}])
        lookups.assert_complete(self)
        transport.assert_complete(self)
        self.assertEqual(("success", f"{VALIDATED}{credentials.GOOGLE_METADATA}"), (run.status, run.message))
        self.assert_pinned(lookups, [fixed("169.254.169.254")] * 2)
        self.assertEqual([], recorder.addresses)
        self.assert_no_secrets(run)

    def authorized_user(self):
        return {"type": "authorized_user", "client_id": "client.apps.googleusercontent.com",
                "client_secret": "client-secret", "refresh_token": REFRESH_TOKEN}

    def test_credentials_file_and_gcloud_adc(self):
        token_endpoint = {"method": "POST", "url": "https://oauth2.googleapis.com/token",
                          "body": {"access_token": USER_TOKEN, "expires_in": 3600, "token_type": "Bearer"}}
        call = {**self.vertex_call, "headers": {"authorization": f"Bearer {USER_TOKEN}"}}
        file_env = {"GOOGLE_APPLICATION_CREDENTIALS": self.write("adc.json", self.authorized_user())}
        for env, source in ((file_env, "GOOGLE_APPLICATION_CREDENTIALS file"),
                            ({}, "gcloud application default credentials")):
            with self.subTest(source=source):
                AIModelSettings.objects.all().delete()
                self.vertex()
                (self.gcloud / "application_default_credentials.json").write_text(json.dumps(self.authorized_user()))
                run, lookups, transport, recorder = self.run_connection([token_endpoint], [call], env=env)
                lookups.assert_complete(self)
                transport.assert_complete(self)
                self.assertEqual(f"Validated claude-opus-5-5 with the platform's credentials: {source}", run.message)
                self.assertIn("grant_type=refresh_token", str(lookups.requests[0]["body"]))
                self.assert_pinned(lookups, [PUBLIC])
                self.assertEqual([], recorder.addresses)
                self.assert_no_secrets(run)

    def test_gce_bound_token_with_agent_identity_certificate(self):
        self.vertex()
        chain = agent_identity_chain()
        cert_path = self.write("agent.pem", chain)
        config = self.write("certificate_config.json", {"cert_configs": {"workload": {"cert_path": cert_path}}})
        run, lookups, transport, recorder = self.run_connection(
            [{"method": "GET", "url": GCE_SA, "query": {"recursive": "true"},
              "headers": {"metadata-flavor": "Google"},
              "body": {"email": "sensei@p.iam.gserviceaccount.com", "scopes": [SCOPE]}},
             {"method": "POST", "url": GCE_TOKEN, "query": {"scopes": SCOPE},
              "headers": {"metadata-flavor": "Google", "Content-Type": "application/json",
                          "Host": "metadata.google.internal"},
              "body": {"access_token": METADATA_TOKEN, "expires_in": 3600, "token_type": "Bearer"}}],
            [{**self.vertex_call, "headers": {"authorization": f"Bearer {METADATA_TOKEN}"}}],
            env={"GOOGLE_API_CERTIFICATE_CONFIG": config})
        lookups.assert_complete(self)
        transport.assert_complete(self)
        self.assertEqual(("success", f"{VALIDATED}{credentials.GOOGLE_METADATA}"), (run.status, run.message))
        # google-auth's bound-token body: the certificate chain and nothing else
        self.assertEqual({"certificate_chain": chain.strip() + "\n"}, json.loads(lookups.requests[1]["body"]))
        self.assert_pinned(lookups, [fixed("169.254.169.254")] * 2)
        self.assertEqual([], recorder.addresses)

    def test_external_account_through_google_sts_and_impersonation(self):
        self.vertex()
        subject = self.write("subject-token", "oidc-subject-token")
        impersonate = ("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
                       "sensei@p.iam.gserviceaccount.com:generateAccessToken")
        config = {"type": "external_account",
                  "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/o",
                  "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                  "token_url": "https://sts.googleapis.com/v1/token",
                  "service_account_impersonation_url": impersonate,
                  "credential_source": {"file": subject}}
        run, lookups, transport, _recorder = self.run_connection(
            [{"method": "POST", "url": "https://sts.googleapis.com/v1/token",
              "body": {"access_token": "federated-token", "issued_token_type":
                       "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 3600}},
             {"method": "POST", "url": impersonate,
              "body": {"accessToken": USER_TOKEN, "expireTime": "2099-01-01T00:00:00Z"}}],
            [{**self.vertex_call, "headers": {"authorization": f"Bearer {USER_TOKEN}"}}],
            env={"GOOGLE_APPLICATION_CREDENTIALS": self.write("external.json", config)})
        lookups.assert_complete(self)
        transport.assert_complete(self)
        self.assertEqual("success", run.status, run.message)
        self.assert_pinned(lookups, [PUBLIC, PUBLIC])


class PlatformCredentialsBoundaryTest(PlatformCredentialsWorld):

    """What the credential lookups may not do: reach another host or path, follow a redirect, or widen the AI call."""

    ALLOWED = (
        (credentials.AWS_ENDPOINTS, "PUT", "http://169.254.169.254/latest/api/token",
         {"x-aws-ec2-metadata-token-ttl-seconds": "21600"}),
        (credentials.AWS_ENDPOINTS, "PUT", "http://[fd00:ec2::254]/latest/api/token",
         {"x-aws-ec2-metadata-token-ttl-seconds": "21600"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
         {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/meta-data/iam/security-credentials/role",
         {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.170.2/v2/credentials/abc-123", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.170.23/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://[fd00:ec2::23]/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "POST", "https://sts.amazonaws.com/", {}),
        (credentials.AWS_ENDPOINTS, "POST", "https://sts.eu-west-1.amazonaws.com/", {}),
        (credentials.GOOGLE_ENDPOINTS, "GET", f"{GCE_TOKEN}?scopes={quote(SCOPE, safe='')}",
         {"metadata-flavor": "Google"}),
        (credentials.GOOGLE_ENDPOINTS, "GET", ("http://metadata.google.internal/computeMetadata/v1/instance/"
                                                "service-accounts/default/?recursive=true"), {"Metadata-Flavor": "Google"}),
        (credentials.GOOGLE_ENDPOINTS, "POST", "https://oauth2.googleapis.com/token", {}),
        (credentials.GOOGLE_ENDPOINTS, "POST", "https://sts.googleapis.com/v1/token", {}),
        (credentials.GOOGLE_ENDPOINTS, "POST", IAM_URL, {}),
    )
    REFUSED = (
        # Other link-local or private hosts, same paths
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.253/latest/meta-data/iam/security-credentials/",
         {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.170.3/v2/credentials/abc", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://127.0.0.1/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://127.0.0.1/v2/credentials/abc", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://localhost/v2/credentials/abc", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://localhost/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://10.0.0.5/v2/credentials/abc", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://metadata.google.internal/latest/meta-data/iam/security-credentials/", {"x-aws-ec2-metadata-token": "t"}),
        (credentials.GOOGLE_ENDPOINTS, "GET", GCE_TOKEN.replace("169.254.169.254", "169.254.170.2"), {"metadata-flavor": "Google"}),
        # Other paths on the listed hosts
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/user-data", {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/meta-data/", {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/meta-data/iam/security-credentials/a/b",
         {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/meta-data/iam/security-credentials/..",
         {"x-aws-ec2-metadata-token": "t"}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.170.2/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.170.23/v2/credentials/abc", {}),
        (credentials.GOOGLE_ENDPOINTS, "GET", "http://169.254.169.254/computeMetadata/v1/project/project-id",
         {"metadata-flavor": "Google"}),
        (credentials.GOOGLE_ENDPOINTS, "GET", GCE_SA + "identity?audience=x", {"metadata-flavor": "Google"}),
        (credentials.GOOGLE_ENDPOINTS, "GET", "http://169.254.169.254/computeMetadata/v1/instance/attributes/",
         {"metadata-flavor": "Google"}),
        # Other ports, schemes, methods, userinfo, missing headers
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.170.2:8080/v2/credentials/abc", {}),
        (credentials.AWS_ENDPOINTS, "GET", "https://169.254.170.23/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "POST", "http://169.254.170.23/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://user:pw@169.254.170.23/v1/credentials", {}),
        (credentials.AWS_ENDPOINTS, "GET", "http://169.254.169.254/latest/meta-data/iam/security-credentials/", {}),
        (credentials.AWS_ENDPOINTS, "PUT", "http://169.254.169.254/latest/api/token", {}),
        (credentials.GOOGLE_ENDPOINTS, "GET", f"{GCE_TOKEN}", {}),
        (credentials.GOOGLE_ENDPOINTS, "GET", f"{GCE_TOKEN}", {"metadata-flavor": "Other"}),
        (credentials.AWS_ENDPOINTS, "POST", "http://sts.amazonaws.com/", {}),
        # Public hosts outside the list, and each provider's list kept to its own provider
        (credentials.AWS_ENDPOINTS, "POST", "https://sts.amazonaws.com.attacker.example/", {}),
        (credentials.AWS_ENDPOINTS, "POST", "https://attacker.example/", {}),
        (credentials.AWS_ENDPOINTS, "POST", "https://oauth2.googleapis.com/token", {}),
        (credentials.GOOGLE_ENDPOINTS, "POST", "https://sts.amazonaws.com/", {}),
        (credentials.GOOGLE_ENDPOINTS, "POST", "https://oauth2.googleapis.com/token/x", {}),
        (credentials.GOOGLE_ENDPOINTS, "POST", IAM_URL.replace(":generateAccessToken", ":signBlob"), {}),
        (credentials.GOOGLE_ENDPOINTS, "POST", "https://attacker.example/token", {}),
    )

    def test_allow_list_admits_only_the_listed_endpoints(self):
        for endpoints, method, url, headers in self.ALLOWED:
            with self.subTest(url=url, method=method):
                credentials.check(endpoints, method, url, headers)
        for endpoints, method, url, headers in self.REFUSED:
            with self.subTest(url=url, method=method, headers=headers), \
                    self.assertRaises(credentials.CredentialEndpointError):
                credentials.check(endpoints, method, url, headers)

    def test_lookup_to_another_host_or_path_is_refused_before_any_socket(self):
        refused = (
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1:9911/creds"},
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://localhost/v1/credentials"},
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://127.0.0.1/v2/credentials/abc"},
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://localhost/v2/credentials/abc"},
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "https://creds.example.com/v1/credentials"},
            {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.2/latest/meta-data/"},
            {"AWS_EC2_METADATA_SERVICE_ENDPOINT": "http://10.0.0.5/"},
            {"AWS_EC2_METADATA_SERVICE_ENDPOINT": "http://169.254.169.254:8080/"},
            {"AWS_EC2_METADATA_SERVICE_ENDPOINT": "http://169.254.170.2/"},
            {"AWS_WEB_IDENTITY_TOKEN_FILE": "TOKEN", "AWS_ROLE_ARN": ROLE_ARN,
             "AWS_ENDPOINT_URL_STS": "https://10.0.0.5"},
            {"AWS_WEB_IDENTITY_TOKEN_FILE": "TOKEN", "AWS_ROLE_ARN": ROLE_ARN,
             "AWS_ENDPOINT_URL_STS": "https://sts.attacker.example"},
        )
        self.bedrock()
        for case in refused:
            with self.subTest(env=case):
                env = {name: self.write("t", WEB_IDENTITY_TOKEN) if value == "TOKEN" else value
                       for name, value in case.items()}
                run, lookups, transport, recorder = self.run_connection(
                    [], [], env=env, dns={"10.0.0.5": "10.0.0.5", "localhost": "127.0.0.1",
                                          "127.0.0.1": "127.0.0.1", "creds.example.com": AWS_IP})
                self.assertEqual(("failed", llm.CREDENTIAL_ENDPOINT_REFUSED), (run.status, run.message))
                self.assertEqual([], lookups.requests, "a refused lookup never reaches a transport")
                self.assertEqual([], recorder.addresses)
                self.assertEqual([], transport.requests)

    def test_credentials_file_naming_other_endpoints_is_refused(self):
        sa = json.loads(service_account_json())
        ext = {"type": "external_account", "audience": "//iam.googleapis.com/x",
               "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
               "token_url": "https://sts.googleapis.com/v1/token", "credential_source": {"file": "/dev/null"}}
        user = {"type": "authorized_user", "client_id": "c", "client_secret": "s", "refresh_token": REFRESH_TOKEN}
        refused = {
            "service account token_uri": {**sa, "token_uri": "https://attacker.example/token"},
            "authorized user token_uri": {**user, "token_uri": "http://169.254.169.254/token"},
            "token_url": {**ext, "token_url": "https://sts.attacker.example/v1/token"},
            "url source, private": {**ext, "credential_source": {"url": "http://10.0.0.5/token"}},
            "url source, AWS metadata": {**ext, "credential_source": {
                "url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"}},
            "url source, Azure metadata": {**ext, "credential_source": {
                "url": "http://169.254.169.254/metadata/identity/oauth2/token?resource=x"}},
            "executable source": {**ext, "credential_source": {"executable": {"command": "/bin/true"}}},
            "AWS source": {**ext, "subject_token_type": "urn:ietf:params:aws:token-type:aws4_request",
                           "credential_source": {"environment_id": "aws1",
                                                 "region_url": "http://169.254.169.254/latest/meta-data/placement/"}},
            "impersonation url": {**ext, "service_account_impersonation_url": "https://attacker.example/x:"
                                                                              "generateAccessToken"},
            "impersonated source": {"type": "impersonated_service_account",
                                    "service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/"
                                    "projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
                                    "source_credentials": {**user, "token_uri": "https://attacker.example/token"}},
            "universe": {**user, "universe_domain": "attacker.example"},
            "unsupported type": {"type": "external_account_authorized_user", "token_url": "https://attacker.example"},
        }
        self.vertex()
        for name, config in refused.items():
            with self.subTest(name=name):
                run, lookups, transport, recorder = self.run_connection(
                    [], [], env={"GOOGLE_APPLICATION_CREDENTIALS": self.write("refused.json", config)},
                    dns={"10.0.0.5": "10.0.0.5", "attacker.example": AWS_IP})
                self.assertEqual(("failed", credentials.GOOGLE_FILE_REFUSED), (run.status, run.message))
                self.assertEqual([], lookups.requests)
                self.assertEqual([], recorder.addresses)
                self.assertEqual([], transport.requests)

    def test_query_or_fragment_on_any_listed_endpoint_is_refused(self):
        scope = quote(SCOPE, safe="")
        for endpoints, method, url, headers in self.ALLOWED:
            bare = urlunsplit(urlsplit(url)._replace(query="", fragment=""))
            listed = urlsplit(url).query
            variants = [f"{bare}?x=1", f"{bare}?", f"{bare}#f", f"{bare}%3Fx=1", f"{bare}%3F"]
            if listed:
                # The two metadata requests that carry a query: only that exact query is accepted
                variants += [f"{url}&x=1", f"{url}#f", f"{url}&{listed}", bare]
            for variant in variants:
                with self.subTest(url=variant, method=method), self.assertRaises(credentials.CredentialEndpointError):
                    credentials.check(endpoints, method, variant, headers)
        for url in (f"{GCE_TOKEN}?scopes=x", f"{GCE_TOKEN}?scopes={scope}%2Cx", f"{GCE_TOKEN}?SCOPES={scope}",
                    f"{GCE_SA}?recursive=false", f"{GCE_SA}?recursive=true&recursive=true", f"{GCE_TOKEN}?recursive=true",
                    f"{GCE_SA}?scopes={scope}"):
            with self.subTest(url=url), self.assertRaises(credentials.CredentialEndpointError):
                credentials.check(credentials.GOOGLE_ENDPOINTS, "GET", url, {"metadata-flavor": "Google"})

    def test_gce_bound_token_request_is_admitted_only_as_google_auth_sends_it(self):
        chain = agent_identity_chain().strip() + "\n"
        token_url = f"{GCE_TOKEN}?scopes={quote(SCOPE, safe='')}"
        headers = {"metadata-flavor": "Google", "Content-Type": "application/json"}
        body = json.dumps({"certificate_chain": chain}).encode()
        quoted = json.dumps(chain)
        credentials.check(credentials.GOOGLE_ENDPOINTS, "POST", token_url, headers, body)
        credentials.check(credentials.GOOGLE_ENDPOINTS, "POST", token_url, headers,
                          json.dumps({"certificate_chain": chain + chain}).encode())
        refused = {
            "other path": (f"{GCE_SA}?recursive=true", headers, body),
            "identity path": (f"{GCE_SA}identity?scopes={quote(SCOPE, safe='')}", headers, body),
            "extra query": (f"{token_url}&x=1", headers, body),
            "no query": (GCE_TOKEN, headers, body),
            "fragment": (f"{token_url}#f", headers, body),
            "extra body field": (token_url, headers, json.dumps({"certificate_chain": chain, "x": 1}).encode()),
            "unknown body field": (token_url, headers, json.dumps({"audience": "x"}).encode()),
            "empty object": (token_url, headers, b"{}"),
            "chain not a string": (token_url, headers, json.dumps({"certificate_chain": [chain]}).encode()),
            "chain not PEM": (token_url, headers, json.dumps({"certificate_chain": "abc"}).encode()),
            "chain with trailing data": (token_url, headers,
                                         json.dumps({"certificate_chain": chain + "x"}).encode()),
            "body not JSON": (token_url, headers, b"certificate_chain=x"),
            # json.loads keeps the last of duplicate keys; any duplicate is refused, whichever value is valid
            "duplicate key, invalid then valid": (
                token_url, headers, f'{{"certificate_chain": "x", "certificate_chain": {quoted}}}'.encode()),
            "duplicate key, valid then invalid": (
                token_url, headers, f'{{"certificate_chain": {quoted}, "certificate_chain": "x"}}'.encode()),
            "NaN constant": (token_url, headers, f'{{"certificate_chain": {quoted}, "x": NaN}}'.encode()),
            "Infinity as the value": (token_url, headers, b'{"certificate_chain": Infinity}'),
            "no body": (token_url, headers, None),
            "no Metadata-Flavor": (token_url, {"Content-Type": "application/json"}, body),
            "other Content-Type": (token_url, {"metadata-flavor": "Google",
                                               "Content-Type": "application/x-www-form-urlencoded"}, body),
            "other host": (token_url.replace("169.254.169.254", "169.254.170.2"), headers, body),
        }
        for name, (url, request_headers, request_body) in refused.items():
            with self.subTest(case=name), self.platform() as recorder:
                with self.assertRaises(credentials.CredentialEndpointError):
                    credentials.check(credentials.GOOGLE_ENDPOINTS, "POST", url, request_headers, request_body)
                with self.assertRaises(credentials.CredentialEndpointError):
                    credentials.send(credentials.GOOGLE_ENDPOINTS, "POST", url, headers=request_headers,
                                     data=request_body)
                self.assertEqual([], recorder.addresses)
        # The parser itself refuses a duplicate key at any depth and the NaN / Infinity constants
        for text in ('{"a": {"b": 1, "b": 2}}', '[{"a": 1, "a": 1}]', '{"a": NaN}', '{"a": -Infinity}'):
            with self.subTest(json=text), self.assertRaises(ValueError):
                credentials._strict_json(text)
        # The GET token request carries no body; a body on it is not the bound-token form
        with self.assertRaises(credentials.CredentialEndpointError):
            credentials.check(credentials.GOOGLE_ENDPOINTS, "POST", token_url, {"metadata-flavor": "Google"}, None)

    def test_container_url_with_query_or_fragment_is_refused_before_any_socket(self):
        self.bedrock()
        for env in ({"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc?x=1"},
                    {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc?"},
                    {"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc#f"},
                    {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials?x=1"},
                    {"AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials%3Fx=1"}):
            with self.subTest(env=env):
                run, lookups, transport, recorder = self.run_connection(
                    [], [], env=env, dns={"169.254.170.2": "169.254.170.2", "169.254.170.23": "169.254.170.23"})
                self.assertEqual(("failed", llm.CREDENTIAL_ENDPOINT_REFUSED), (run.status, run.message))
                self.assertEqual([], lookups.requests)
                self.assertEqual([], recorder.addresses)
                self.assertEqual([], transport.requests)

    def test_credentials_file_url_with_query_or_extra_header_is_refused(self):
        token_url = f"{GCE_TOKEN}?scopes={quote(SCOPE, safe='')}"
        ext = {"type": "external_account", "audience": "//iam.googleapis.com/x",
               "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
               "token_url": "https://sts.googleapis.com/v1/token",
               "credential_source": {"url": token_url, "headers": {"Metadata-Flavor": "Google"}}}
        # The documented metadata URL with its exact query and only the Metadata-Flavor header is accepted
        credentials.check_google_info(ext)
        credentials.check_google_info({**ext, "service_account_impersonation_url": IAM_URL})
        refused = {
            "url source with an extra query": {**ext, "credential_source": {
                "url": f"{token_url}&x=1", "headers": {"Metadata-Flavor": "Google"}}},
            "url source with a fragment": {**ext, "credential_source": {
                "url": f"{token_url}#f", "headers": {"Metadata-Flavor": "Google"}}},
            "url source with an extra header": {**ext, "credential_source": {
                "url": token_url, "headers": {"Metadata-Flavor": "Google", "X-Forwarded-For": "10.0.0.5"}}},
            "url source with headers not a mapping": {**ext, "credential_source": {"url": token_url, "headers": "x"}},
            "impersonation url with a query": {**ext, "service_account_impersonation_url": f"{IAM_URL}?x=1"},
            "impersonation url with an empty query": {**ext, "service_account_impersonation_url": f"{IAM_URL}?"},
            "impersonated type, url with a fragment": {
                "type": "impersonated_service_account", "service_account_impersonation_url": f"{IAM_URL}#f",
                "source_credentials": {"type": "authorized_user", "client_id": "c", "client_secret": "s",
                                       "refresh_token": REFRESH_TOKEN}},
        }
        self.vertex()
        for name, config in refused.items():
            with self.subTest(name=name):
                with self.assertRaises(credentials.PlatformCredentialsError):
                    credentials.check_google_info(config)
                run, lookups, transport, recorder = self.run_connection(
                    [], [], env={"GOOGLE_APPLICATION_CREDENTIALS": self.write("query.json", config)})
                self.assertEqual(("failed", credentials.GOOGLE_FILE_REFUSED), (run.status, run.message))
                self.assertEqual([], lookups.requests)
                self.assertEqual([], recorder.addresses)
                self.assertEqual([], transport.requests)

    def test_redirect_from_a_credential_endpoint_is_not_followed(self):
        redirect = {"status": 302, "body": "", "response_headers": {
            "Location": "http://169.254.169.254/latest/meta-data/iam/security-credentials/admin"}}
        self.bedrock()
        run, lookups, _transport, recorder = self.run_connection(
            [{"method": "GET", "url": "http://169.254.170.2/v2/credentials/abc", **redirect}], [],
            env={"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc"})
        self.assertEqual("failed", run.status)
        # The fetcher retries a non-200 answer; no request ever went to the redirect target
        self.assertEqual({"http://169.254.170.2/v2/credentials/abc"}, {r["url"] for r in lookups.requests})
        AIModelSettings.objects.all().delete()
        self.vertex()
        run, lookups, _transport, recorder = self.run_connection(
            [{"method": "GET", "url": GCE_SA, "status": 302, "body": "",
              "response_headers": {"Location": "http://10.0.0.5/steal"}}], [])
        self.assertEqual("failed", run.status)
        self.assertEqual({GCE_SA}, {r["url"].split("?")[0] for r in lookups.requests})
        self.assertEqual([], recorder.addresses)

    def test_sts_is_pinned_to_the_checked_public_address(self):
        self.bedrock()
        token = self.write("token", WEB_IDENTITY_TOKEN)
        env = {"AWS_WEB_IDENTITY_TOKEN_FILE": token, "AWS_ROLE_ARN": ROLE_ARN}
        self.client.force_login(self.admin)
        with self.platform(env, {"sts.us-east-1.amazonaws.com": AWS_IP}) as recorder:
            run = self.run_test_connection()
        self.assertEqual("failed", run.status)
        self.assertTrue(recorder.addresses)
        self.assertEqual({AWS_IP}, set(recorder.addresses), "STS is reached by its checked IP, never by name")
        for address in ("169.254.169.254", "10.0.0.5"):
            with self.subTest(address=address), self.platform(env, {"sts.us-east-1.amazonaws.com": address}) as recorder:
                run = self.run_test_connection()
                self.assertEqual("failed", run.status)
                self.assertEqual([], recorder.addresses)

    def test_metadata_is_reached_at_its_fixed_address_without_dns(self):
        self.vertex()
        self.client.force_login(self.admin)
        # metadata.google.internal is not in the DNS table: a lookup by name would fail before any socket
        with self.platform(dns={"169.254.169.254": "169.254.169.254"}) as recorder:
            run = self.run_test_connection()
        self.assertEqual("failed", run.status)
        self.assertTrue(recorder.addresses)
        self.assertEqual({"169.254.169.254"}, set(recorder.addresses))
        AIModelSettings.objects.all().delete()
        self.bedrock()
        with self.platform({"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": "/v2/credentials/abc"},
                           {"169.254.170.2": "169.254.170.2"}) as recorder:
            run = self.run_test_connection()
        self.assertEqual("failed", run.status)
        self.assertEqual({"169.254.170.2"}, set(recorder.addresses))

    def test_ai_call_still_refuses_link_local_and_private_addresses(self):
        # Credential endpoint addresses as the AI provider's base URL: the AI call keeps the public-only rule
        for base_url in ("https://169.254.169.254", "https://[fd00:ec2::254]", "https://169.254.170.2",
                         "https://169.254.170.23", "https://10.0.0.5"):
            with self.subTest(base_url=base_url):
                AIModelSettings.objects.all().delete()
                save_settings(base_url=base_url, api_key_base_url=base_url, use_platform_credentials=True)
                host = base_url.removeprefix("https://").strip("[]")
                run, _lookups, transport, recorder = self.run_connection(
                    [], [{"method": "POST", "url": f"{base_url}/v1/messages", "body": message()}],
                    env={"AWS_ACCESS_KEY_ID": ENV_KEY_ID, "AWS_SECRET_ACCESS_KEY": ENV_SECRET},
                    dns={host: host, "api.anthropic.com": ANTHROPIC_IP})
                self.assertEqual("failed", run.status)
                self.assertIn("must use https and resolve to a public address", run.message)
                self.assertEqual([], transport.requests, "the AI call never reaches the transport")
                self.assertEqual([], recorder.addresses)


class PlatformCredentialsChoiceTest(PlatformCredentialsWorld):

    """Platform credentials are used only when selected, never because the key fields are blank."""

    def test_platform_credentials_are_used_only_when_selected(self):
        self.client.force_login(self.admin)
        env = {"AWS_ACCESS_KEY_ID": ENV_KEY_ID, "AWS_SECRET_ACCESS_KEY": ENV_SECRET,
               "GOOGLE_APPLICATION_CREDENTIALS": self.write("adc.json", {
                   "type": "authorized_user", "client_id": "c", "client_secret": "s", "refresh_token": REFRESH_TOKEN})}
        for row, expected in (({"provider": "bedrock", "aws_region": "us-east-1"}, llm.BEDROCK_KEYS_REQUIRED),
                              ({"provider": "vertex", "vertex_project_id": "p"}, llm.VERTEX_KEY_REQUIRED)):
            with self.subTest(provider=row["provider"]):
                AIModelSettings.objects.all().delete()
                save_settings(api_key="", **row)
                run, lookups, transport, recorder = self.run_connection([], [], env=env)
                self.assertEqual(("failed", expected), (run.status, run.message))
                self.assertEqual([], lookups.requests)
                self.assertEqual([], transport.requests)
                self.assertEqual([], recorder.addresses)

    def test_form_saves_the_explicit_choice(self):
        self.client.force_login(self.admin)
        page = self.client.get(reverse("pro_ai_model_settings")).content.decode()
        self.assertIn('name="use_platform_credentials"', page)
        self.assertEqual(302, self.client.post(reverse("pro_ai_model_settings"), form_data(
            provider="bedrock", aws_region="us-east-1", use_platform_credentials="on")).status_code)
        row = AIModelSettings.objects.get()
        self.assertTrue(row.use_platform_credentials)
        self.assertEqual("", row.aws_secret_access_key)
        self.assertEqual(302, self.client.post(reverse("pro_ai_model_settings"), form_data(
            provider="bedrock", aws_region="us-east-1", aws_access_key_id="AKIAFORMKEY000000001",
            aws_secret_access_key=ECS_SECRET)).status_code)
        row.refresh_from_db()
        self.assertFalse(row.use_platform_credentials)
        self.assertTrue(row.has_static_aws_keys)
