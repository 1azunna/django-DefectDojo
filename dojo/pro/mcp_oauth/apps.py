from django.apps import AppConfig


class McpOAuthConfig(AppConfig):
    name = "dojo.pro.mcp_oauth"
    label = "pro_mcp_oauth"
    verbose_name = "Pro: MCP OAuth"

    def ready(self):
        from dojo.pro.mcp_oauth import signals  # noqa: F401, PLC0415 -- connects the receivers
