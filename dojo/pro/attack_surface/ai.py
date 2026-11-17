"""
The AI Inventory's vocabulary and its catalog of AI packages (no model imports: safe to import anywhere).

Pro fills its AI Inventory from its ai-inventory scanner (coding assistants, MCP servers, models, AI packages, AI
services, agent skills and agent extensions) and decides each component with AI governance policies. This edition has
neither, so the one kind it can show is the AI Package: a finding whose component name is a package in ``CATALOG``
shows that a scanner found the package in the asset. Names are compared after ``normalize`` (lower case, runs of
``-`` and ``_`` as one ``-``, so PyPI's ``llama_index`` is ``llama-index``; dots are kept, as Go module paths and Maven
coordinates need them), and the catalog holds only names that mean the AI
package in every ecosystem that has them: a generic name that is also an unrelated package elsewhere (``ai``,
``together``) is left out rather than guessed at.
"""
import re

from django.utils.translation import gettext_lazy as _

# Pro's component kinds, in the order of its summary tiles.
AI_PACKAGE = "ai_package"
KINDS = (
    ("coding_assistant", _("Coding Assistant")),
    ("mcp_server", _("MCP Server")),
    ("model", _("Model")),
    (AI_PACKAGE, _("AI Package")),
    ("ai_service", _("AI Service")),
    ("agent_skill", _("Agent Skill")),
    ("agent_extension", _("Agent Extension")),
)
KIND_LABELS = dict(KINDS)
# The summary tiles' plural labels and icons (Pro's).
KIND_TILES = (
    ("coding_assistant", _("Coding Assistants"), "fa-solid fa-robot"),
    ("mcp_server", _("MCP Servers"), "fa-solid fa-plug"),
    ("model", _("Models"), "fa-solid fa-brain"),
    (AI_PACKAGE, _("AI Packages"), "fa-solid fa-cubes"),
    ("ai_service", _("AI Services"), "fa-solid fa-cloud"),
    ("agent_skill", _("Agent Skills"), "fa-solid fa-wand-magic-sparkles"),
    ("agent_extension", _("Agent Extensions"), "fa-solid fa-puzzle-piece"),
)

# Pro's authorization decisions. With no AI governance policy in this edition, nothing is ever authorized or
# unauthorized: every component is "not evaluated yet", which Pro treats as needing review.
AUTHORIZED, UNAUTHORIZED, NEEDS_REVIEW = "authorized", "unauthorized", "needs_review"
AUTHORIZATIONS = (
    (AUTHORIZED, _("Authorized")),
    (UNAUTHORIZED, _("Unauthorized")),
    (NEEDS_REVIEW, _("Needs Review")),
)
AUTHORIZATION_LABELS = dict(AUTHORIZATIONS)
AUTHORIZATION_TAG = {AUTHORIZED: "dd-tag--ok", UNAUTHORIZED: "dd-tag--danger", NEEDS_REVIEW: "dd-tag--warn"}
# Shadow AI: every component no policy has authorized.
SHADOW = (UNAUTHORIZED, NEEDS_REVIEW)
# The tag Pro's secret scanning puts on a leaked AI provider key (the AI Provider Keys tile counts these findings).
AI_SECRET_TAG = "ai-secret"  # noqa: S105 -- a tag name, not a secret

# Package categories of the catalog.
LLM_SDK, AGENT_FRAMEWORK, ML_FRAMEWORK, MODEL_HUB, MCP_SDK, LLM_GATEWAY = (
    "llm_sdk", "agent_framework", "ml_framework", "model_hub", "mcp_sdk", "llm_gateway")
CATEGORIES = (
    (LLM_SDK, _("LLM Provider SDK")),
    (AGENT_FRAMEWORK, _("Agent Framework")),
    (ML_FRAMEWORK, _("ML Framework")),
    (MODEL_HUB, _("Model Hub")),
    (MCP_SDK, _("MCP SDK")),
    (LLM_GATEWAY, _("LLM Gateway")),
)
CATEGORY_LABELS = dict(CATEGORIES)

# Normalized package name -> (provider, category).
CATALOG = {
    "openai": ("OpenAI", LLM_SDK),
    "tiktoken": ("OpenAI", LLM_SDK),
    "github.com/openai/openai-go": ("OpenAI", LLM_SDK),
    "github.com/sashabaranov/go-openai": ("OpenAI", LLM_SDK),
    "com.openai:openai-java": ("OpenAI", LLM_SDK),
    "anthropic": ("Anthropic", LLM_SDK),
    "@anthropic-ai/sdk": ("Anthropic", LLM_SDK),
    "github.com/anthropics/anthropic-sdk-go": ("Anthropic", LLM_SDK),
    "google-generativeai": ("Google", LLM_SDK),
    "google-genai": ("Google", LLM_SDK),
    "@google/generative-ai": ("Google", LLM_SDK),
    "@google/genai": ("Google", LLM_SDK),
    "mistralai": ("Mistral AI", LLM_SDK),
    "@mistralai/mistralai": ("Mistral AI", LLM_SDK),
    "cohere": ("Cohere", LLM_SDK),
    "cohere-ai": ("Cohere", LLM_SDK),
    "groq-sdk": ("Groq", LLM_SDK),
    "ollama": ("Ollama", LLM_SDK),
    "langchain": ("LangChain", AGENT_FRAMEWORK),
    "langchain-core": ("LangChain", AGENT_FRAMEWORK),
    "langchain-community": ("LangChain", AGENT_FRAMEWORK),
    "langchain-openai": ("LangChain", AGENT_FRAMEWORK),
    "langchain-anthropic": ("LangChain", AGENT_FRAMEWORK),
    "langgraph": ("LangChain", AGENT_FRAMEWORK),
    "@langchain/core": ("LangChain", AGENT_FRAMEWORK),
    "@langchain/openai": ("LangChain", AGENT_FRAMEWORK),
    "llama-index": ("LlamaIndex", AGENT_FRAMEWORK),
    "llama-index-core": ("LlamaIndex", AGENT_FRAMEWORK),
    "crewai": ("CrewAI", AGENT_FRAMEWORK),
    "semantic-kernel": ("Microsoft", AGENT_FRAMEWORK),
    "pyautogen": ("Microsoft", AGENT_FRAMEWORK),
    "transformers": ("Hugging Face", MODEL_HUB),
    "huggingface-hub": ("Hugging Face", MODEL_HUB),
    "sentence-transformers": ("Hugging Face", MODEL_HUB),
    "@huggingface/inference": ("Hugging Face", MODEL_HUB),
    "@huggingface/transformers": ("Hugging Face", MODEL_HUB),
    "torch": ("PyTorch", ML_FRAMEWORK),
    "tensorflow": ("Google", ML_FRAMEWORK),
    "keras": ("Keras", ML_FRAMEWORK),
    "@modelcontextprotocol/sdk": ("Model Context Protocol", MCP_SDK),
    "mcp": ("Model Context Protocol", MCP_SDK),
    "litellm": ("LiteLLM", LLM_GATEWAY),
}
PROVIDERS = tuple(sorted({provider for provider, _category in CATALOG.values()}))

SEPARATORS = re.compile(r"[-_]+")
# The same rule as ``normalize``, in PostgreSQL's regexp_replace syntax (the list filters in the database).
SEPARATORS_SQL = "[-_]+"


def normalize(name):
    """A component name as the catalog compares it."""
    return SEPARATORS.sub("-", (name or "").strip().lower())
