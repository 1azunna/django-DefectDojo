"""
Downstream integrators this edition can push tickets to, in Pro's catalog shape (``useIntegrators``).

Each ``IntegratorSpec`` carries Pro's labels and defaults for its connector form and its issue tracker mapping
form, and names the client class (``dojo.pro.connectors.integrators.<module>``) that talks to the service. The
models (``DownstreamConnector``, ``IssueTrackerMapping``, ...) are generic: adding an integrator is a new entry here
and a new client.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from django.utils.translation import gettext_lazy as _


@dataclass(frozen=True)
class IdentifierField:
    key: str
    label: object
    help_text: object
    required: bool = True


@dataclass(frozen=True)
class IntegratorSpec:
    key: str
    integration_type: str
    display_name: str
    category: str
    payload_kinds: tuple[str, ...]
    client: str
    default_severity_mapping: dict = field(default_factory=dict)
    default_status_mapping: dict = field(default_factory=dict)
    identifier_fields: tuple[IdentifierField, ...] = ()
    location_help: object = ""
    token_help: object = ""
    location_placeholder: str = ""

    @property
    def accepts_tickets(self) -> bool:
        return "ticket" in self.payload_kinds

    @property
    def accepts_messages(self) -> bool:
        return "message" in self.payload_kinds

    def client_class(self):
        from importlib import import_module  # noqa: PLC0415 -- the client modules import requests; load on use

        module, _sep, name = self.client.rpartition(".")
        return getattr(import_module(module), name)


GITHUB = IntegratorSpec(
    key="github",
    integration_type="GitHub",
    display_name="GitHub",
    category="Ticketing",
    payload_kinds=("ticket",),
    client="dojo.pro.connectors.integrators.github.GitHubIssuesClient",
    # Pro's defaults (P0 = Info, P4 = Critical, as Pro's bundle and docs both have it)
    default_severity_mapping={"field_name": "Priority", "info": "P0", "low": "P1", "medium": "P2", "high": "P3",
                              "critical": "P4"},
    default_status_mapping={"field_name": "Status", "active": "In Progress", "closed": "Done",
                            "false_positive": "Done", "risk_accepted": "Done"},
    identifier_fields=(
        IdentifierField("project_number", _("Project Number"),
                        _("The project number associated with the project within the organization.")),
        IdentifierField("repository_name", _("Repository Name"), _("The repository name within the organization.")),
    ),
    location_help=_("Your GitHub user or organization URL, for example https://github.com/your-organization. For "
                    "GitHub Enterprise Server, https://<host>/<organization>."),
    token_help=_("A personal access token with the repo and project scopes."),
    location_placeholder="https://github.com/your-organization",
)

# Messaging (owner answer Q14): one message per publish, no mappings. The Location is the AWS region Test Connection
# checks the key in; each topic is published in the region of its ARN.
AMAZON_SNS = IntegratorSpec(
    key="amazon-sns",
    integration_type="AmazonSNS",
    display_name="Amazon SNS",
    category="Messaging",
    payload_kinds=("message",),
    client="dojo.pro.connectors.integrators.sns.SNSClient",
    location_help=_("The AWS region Test Connection checks the access key in, for example us-east-1. Publishing "
                    "always uses the region in each topic ARN."),
    location_placeholder="us-east-1",
)

INTEGRATORS: dict[str, IntegratorSpec] = {spec.key: spec for spec in (GITHUB, AMAZON_SNS)}
BY_TYPE: dict[str, IntegratorSpec] = {spec.integration_type: spec for spec in INTEGRATORS.values()}


def get_integrator(key: str) -> IntegratorSpec | None:
    return INTEGRATORS.get(key)


def integrator_for(connector) -> IntegratorSpec | None:
    return BY_TYPE.get(connector.integration_type)


def ticket_integrators() -> list[IntegratorSpec]:
    """Pro's ``connectionsAcceptingKind("ticket")``."""
    return [spec for spec in INTEGRATORS.values() if spec.accepts_tickets]


def message_integrators() -> list[IntegratorSpec]:
    """Pro's ``connectionsAcceptingKind("message")`` among this edition's integrators (Amazon SNS)."""
    return [spec for spec in INTEGRATORS.values() if spec.accepts_messages]
