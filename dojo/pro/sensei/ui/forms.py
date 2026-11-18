import json
import re
from pathlib import Path

from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.authorization.roles_permissions import Permissions
from dojo.models import Product
from dojo.pro.archived import live
from dojo.pro.connectors.ui.forms import style_widgets
from dojo.pro.sensei import llm, scm
from dojo.pro.sensei.app_services import MAX_ONBOARD
from dojo.pro.sensei.constants import (
    DEFAULT_BASE_URLS,
    DESIGN_EXTENSIONS,
    DESIGN_FILE_MAX_BYTES,
    DESIGN_TEXT_MAX_CHARS,
    DIAGRAM_MAX_BYTES,
    GOOGLE_TOKEN_URI,
    UNAVAILABLE_SCM,
    Provider,
    ScmProvider,
)
from dojo.pro.sensei.github_app import split_full_name
from dojo.pro.sensei.models import AIModelSettings, GitHubAppInstallation, SenseiRepository
from dojo.pro.sensei.queries import editable_products
from dojo.product.queries import get_authorized_products
from dojo.utils import dojo_crypto_encrypt
from dojo.utils_ssrf import SSRFError

OPENAI = "openai"
KEEP_HELP = _("Leave blank to keep the saved value.")
# Used with fullmatch, after the form strips the typed text
GITHUB_FULL_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}")
GITLAB_FULL_NAME = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.][A-Za-z0-9_.-]*){1,20}")


class OptionSelect(forms.Select):

    """A select whose listed values render as disabled options carrying a title."""

    def __init__(self, *args, disabled_choices: dict[str, str] | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.disabled_choices = disabled_choices or {}

    def create_option(self, name, value, label, selected, index, subindex=None, attrs=None):
        option = super().create_option(name, value, label, selected, index, subindex=subindex, attrs=attrs)
        if value in self.disabled_choices:
            option["attrs"]["disabled"] = True
            option["attrs"]["title"] = self.disabled_choices[value]
        return option


class SecretTextarea(forms.Textarea):

    """A textarea for a multi-line secret (a JSON key file) that, like PasswordInput, never renders its value."""

    def format_value(self, value):
        return None


def _secret_field(label, *, textarea=False, max_length=4000):
    widget = (SecretTextarea(attrs={"rows": 4, "autocomplete": "off", "spellcheck": "false"}) if textarea
              else forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    return forms.CharField(label=label, required=False, strip=True, max_length=max_length, widget=widget,
                           help_text=KEEP_HELP)


class AIModelSettingsForm(forms.ModelForm):

    """
    AI Model Settings. Secrets are write-only: blank keeps the saved value, and a saved secret is tied to the API
    Base URL it was saved for (see llm.build_client, which applies the same rule when the settings are used).
    """

    provider = forms.ChoiceField(
        label=_("LLM Provider"),
        choices=[(Provider.ANTHROPIC, Provider.ANTHROPIC.label),
                 (OPENAI, _("OpenAI (not available in this build)")),
                 (Provider.BEDROCK, Provider.BEDROCK.label),
                 (Provider.VERTEX, Provider.VERTEX.label)],
        widget=OptionSelect(disabled_choices={OPENAI: _("Not available in this build")}))
    api_key = _secret_field(_("LLM API Key"), max_length=500)
    aws_access_key_id = _secret_field(_("AWS Access Key ID"), max_length=256)
    aws_secret_access_key = _secret_field(_("AWS Secret Access Key"), max_length=256)
    aws_session_token = _secret_field(_("AWS Session Token"), max_length=4000)
    vertex_service_account_json = _secret_field(_("Service Account Key (JSON)"), textarea=True, max_length=20000)

    class Meta:
        model = AIModelSettings
        fields = ("provider", "model", "base_url", "aws_region", "vertex_project_id", "vertex_region",
                  "use_platform_credentials", "daily_fix_quota", "advisor_daily_limit")
        help_texts = {
            "model": _("Blank uses the provider default. On Bedrock, a model ID or inference-profile ARN."),
            "base_url": _("Blank uses the provider default. Must use https."),
            "aws_region": _("For example us-east-1."),
            "vertex_region": _("For example us-east5. Defaults to global."),
            "daily_fix_quota": _("Fixes Sensei may start per day across the instance. 0 turns fixes off."),
        }

    field_order = ("provider", "model", "base_url", "api_key", "aws_region", "vertex_project_id", "vertex_region",
                   "use_platform_credentials", "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
                   "vertex_service_account_json", "daily_fix_quota", "advisor_daily_limit")

    def __init__(self, *args, user=None, **kwargs):
        self.user = user
        super().__init__(*args, **kwargs)
        self.saved = {name: bool(getattr(self.instance, name)) for name in (
            "api_key", "aws_access_key_id", "aws_secret_access_key", "aws_session_token",
            "vertex_service_account_json")}
        self.fields["base_url"].widget.attrs["placeholder"] = DEFAULT_BASE_URLS[Provider.ANTHROPIC]
        self.fields["aws_region"].widget.attrs["placeholder"] = "us-east-1"
        self.fields["vertex_region"].widget.attrs["placeholder"] = "global"
        style_widgets(self)

    def secret_rows(self):
        """(bound field, is saved) for the template's Set / Not set tags."""
        return {name: (self[name], saved) for name, saved in self.saved.items()}

    def clean_provider(self):
        value = self.cleaned_data["provider"]
        if value not in Provider.values:
            raise forms.ValidationError(_("This provider is not available in this build."))
        return value

    def clean_base_url(self):
        value = (self.cleaned_data.get("base_url") or "").strip().rstrip("/")
        if value:
            try:
                llm.check_base_url(value)
            except SSRFError as exc:
                raise forms.ValidationError(_("Enter a public https URL: %(reason)s") % {"reason": exc}) from exc
        return value

    def clean_vertex_service_account_json(self):
        value = self.cleaned_data.get("vertex_service_account_json") or ""
        if not value:
            return value
        try:
            info = json.loads(value)
        except ValueError as exc:
            raise forms.ValidationError(_("Paste the service account key file (JSON).")) from exc
        if not isinstance(info, dict) or info.get("type") != "service_account" or not info.get("private_key") \
                or not info.get("client_email"):
            raise forms.ValidationError(_("This is not a service account key file."))
        if info.get("token_uri", GOOGLE_TOKEN_URI) != GOOGLE_TOKEN_URI:
            raise forms.ValidationError(_("The key file's token_uri must be %(uri)s.") % {"uri": GOOGLE_TOKEN_URI})
        return value

    def _has(self, name):
        """A secret entered now, or saved before."""
        return bool(self.cleaned_data.get(name)) or self.saved[name]

    def clean(self):
        cleaned = super().clean()
        provider = cleaned.get("provider")
        base_url = cleaned.get("base_url") or ""
        instance = self.instance
        if provider == Provider.ANTHROPIC:
            if not self._has("api_key"):
                self.add_error("api_key", _("Enter the API key."))
            elif base_url and base_url != instance.api_key_base_url and not cleaned.get("api_key"):
                self.add_error("api_key", _(llm.KEY_FOR_OTHER_BASE_URL))
        elif provider == Provider.BEDROCK:
            if not cleaned.get("aws_region"):
                self.add_error("aws_region", _("Enter the AWS region."))
            if self._has("aws_access_key_id") != self._has("aws_secret_access_key"):
                self.add_error("aws_secret_access_key", _("Enter both the access key ID and the secret access "
                                                          "key."))
            elif self.saved["aws_secret_access_key"] and base_url and base_url != instance.aws_secret_base_url \
                    and not cleaned.get("aws_secret_access_key"):
                self.add_error("aws_secret_access_key", _(llm.AWS_SECRET_FOR_OTHER_BASE_URL))
        elif provider == Provider.VERTEX:
            if not cleaned.get("vertex_project_id"):
                self.add_error("vertex_project_id", _("Enter the Vertex project ID."))
            if (cleaned.get("model") or "").lower().startswith("gemini-"):
                self.add_error("model", _("Gemini models are not available in this build."))
            # Vertex has no API Base URL field
            cleaned["base_url"] = instance.base_url if instance.pk else ""
        return cleaned

    def save(self, commit=True):  # noqa: FBT002 -- ModelForm.save signature
        instance = super().save(commit=False)
        cleaned = self.cleaned_data
        base_url = cleaned.get("base_url") or ""
        previous_base_url = AIModelSettings.objects.filter(pk=instance.pk).values_list("base_url", flat=True).first() \
            if instance.pk else ""
        if cleaned.get("api_key"):
            instance.api_key = dojo_crypto_encrypt(cleaned["api_key"])
            instance.api_key_base_url = base_url
        if cleaned.get("aws_access_key_id"):
            instance.aws_access_key_id = dojo_crypto_encrypt(cleaned["aws_access_key_id"])
        if cleaned.get("aws_secret_access_key"):
            instance.aws_secret_access_key = dojo_crypto_encrypt(cleaned["aws_secret_access_key"])
            instance.aws_secret_base_url = base_url
        if cleaned.get("aws_session_token"):
            instance.aws_session_token = dojo_crypto_encrypt(cleaned["aws_session_token"])
        elif base_url != (previous_base_url or ""):
            instance.aws_session_token = ""
        if cleaned.get("vertex_service_account_json"):
            instance.vertex_service_account_json = dojo_crypto_encrypt(cleaned["vertex_service_account_json"])
        if self.user is not None:
            instance.updated_by = self.user
        if commit:
            instance.save()
        return instance


class RepositoryForm(forms.Form):

    """Link or configure a repository. The access token is write-only and tied to the API Base URL it was saved for."""

    product = forms.ModelChoiceField(queryset=Product.objects.none(), label=_("Asset"))
    provider = forms.ChoiceField(
        label=_("Provider"), choices=ScmProvider.choices,
        widget=OptionSelect(disabled_choices={value: _("Not available in this build") for value in UNAVAILABLE_SCM}))
    full_name = forms.CharField(label=_("Repository"), max_length=255,
                                help_text=_("owner/name on GitHub; the project path (group/project) on GitLab."))
    api_base_url = forms.CharField(label=_("API Base URL (Optional)"), max_length=500, required=False,
                                   help_text=_("Blank uses https://api.github.com or https://gitlab.com/api/v4."))
    access_token = forms.CharField(
        label=_("Access Token"), required=False, strip=True, max_length=1000,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}),
        help_text=_("Use a token that can read code and open pull requests. Sensei never merges."))

    def __init__(self, *args, user, repository=None, **kwargs):
        self.user = user
        self.repository = repository
        super().__init__(*args, **kwargs)
        self.fields["product"].queryset = editable_products(user).order_by("name")
        if repository is not None:
            self.fields["access_token"].help_text = KEEP_HELP
            self.initial.update({"product": repository.product_id, "provider": repository.provider,
                                 "full_name": repository.full_name, "api_base_url": repository.api_base_url})
        style_widgets(self)

    @property
    def token_saved(self):
        return bool(self.repository is not None and self.repository.access_token)

    def clean_provider(self):
        value = self.cleaned_data["provider"]
        if value in UNAVAILABLE_SCM:
            raise forms.ValidationError(_("This provider is not available in this build."))
        return value

    def clean_api_base_url(self):
        value = (self.cleaned_data.get("api_base_url") or "").strip().rstrip("/")
        if value:
            try:
                scm.check_api_base_url(value)
            except SSRFError as exc:
                raise forms.ValidationError(_("Enter a public https URL: %(reason)s") % {"reason": exc}) from exc
        return value

    def clean(self):
        cleaned = super().clean()
        provider = cleaned.get("provider")
        full_name = (cleaned.get("full_name") or "").strip().strip("/")
        pattern = GITHUB_FULL_NAME if provider == ScmProvider.GITHUB else GITLAB_FULL_NAME
        if full_name and not pattern.fullmatch(full_name):
            self.add_error("full_name", _("Enter the repository as owner/name (GitHub) or group/project (GitLab)."))
        cleaned["full_name"] = full_name
        token = cleaned.get("access_token")
        if not token and not self.token_saved:
            self.add_error("access_token", _("Enter an access token."))
        elif not token and provider and provider != self.repository.token_provider:
            # A token is bound to its provider: a GitHub token must not go to GitLab (services repeats the check)
            self.add_error("access_token", _(scm.TOKEN_FOR_OTHER_PROVIDER))
        elif not token and (cleaned.get("api_base_url") or "") != self.repository.token_base_url:
            # Stricter than AI Model Settings: clearing the URL would send the token to the public provider
            self.add_error("access_token", _(scm.TOKEN_FOR_OTHER_BASE_URL))
        product = cleaned.get("product")
        if product is not None and provider and full_name:
            clash = SenseiRepository.objects.filter(product=product, provider=provider, full_name=full_name)
            if self.repository is not None:
                clash = clash.exclude(pk=self.repository.pk)
            if clash.exists():
                self.add_error("full_name", _("This repository is already linked to the asset."))
        return cleaned


# ---------------------------------------------------------------------------
# Threat Modeling
# ---------------------------------------------------------------------------

def _magic_type(head: bytes) -> str:
    """The file type its first bytes show: pdf, png, jpeg, gif, webp or ""."""
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head[:6] in {b"GIF87a", b"GIF89a"}:
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    return ""


DIAGRAM_MAGIC = {".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".gif": "gif", ".webp": "webp"}


def _head(upload, size=16) -> bytes:
    upload.seek(0)
    head = upload.read(size)
    upload.seek(0)
    return head


class ThreatModelForm(forms.Form):
    product = forms.ModelChoiceField(queryset=Product.objects.none(), label=_("Asset"))
    name = forms.CharField(max_length=200, label=_("Name"))
    design_text = forms.CharField(required=False, label=_("Design"), max_length=DESIGN_TEXT_MAX_CHARS,
                                  widget=forms.Textarea(attrs={"rows": 10,
                                                               "placeholder": _("Paste the feature design")}))
    design_file = forms.FileField(required=False, label=_("Design Document"),
                                  help_text=_(".md, .markdown, .txt, .text or .pdf, at most 10 MB. PDF extraction is "
                                              "best-effort."))
    diagram = forms.FileField(required=False, label=_("Architecture Diagram"),
                              help_text=_("PNG, JPEG, WebP or GIF, at most 5 MB."))
    consent = forms.BooleanField(required=True)

    def __init__(self, *args, user=None, destination="", **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["product"].queryset = live(get_authorized_products(Permissions.Product_Edit, user))
        self.fields["consent"].label = _("Send this design to %(provider)s to generate the threat model.") % {
            "provider": destination or _("the AI provider")}
        style_widgets(self)

    def clean_design_file(self):
        upload = self.cleaned_data.get("design_file")
        if not upload:
            return upload
        suffix = Path(upload.name).suffix.lower()
        if suffix not in DESIGN_EXTENSIONS:
            raise forms.ValidationError(_("Upload a .md, .markdown, .txt, .text or .pdf file."))
        if upload.size > DESIGN_FILE_MAX_BYTES:
            raise forms.ValidationError(_("The design document must be at most 10 MB."))
        if suffix == ".pdf":
            if _magic_type(_head(upload)) != "pdf":
                raise forms.ValidationError(_("This file is not a PDF."))
        else:
            upload.seek(0)
            data = upload.read()
            upload.seek(0)
            if _magic_type(data[:16]) or b"\x00" in data:
                raise forms.ValidationError(_("This file is not a text document."))
            try:
                data.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise forms.ValidationError(_("The design document must be UTF-8 text.")) from exc
        return upload

    def clean_diagram(self):
        upload = self.cleaned_data.get("diagram")
        if not upload:
            return upload
        suffix = Path(upload.name).suffix.lower()
        if suffix not in DIAGRAM_MAGIC:
            raise forms.ValidationError(_("Upload a PNG, JPEG, WebP or GIF image."))
        if upload.size > DIAGRAM_MAX_BYTES:
            raise forms.ValidationError(_("The diagram must be at most 5 MB."))
        if _magic_type(_head(upload)) != DIAGRAM_MAGIC[suffix]:
            raise forms.ValidationError(_("The diagram's content does not match its file type."))
        return upload

    def clean(self):
        cleaned = super().clean()
        if not ((cleaned.get("design_text") or "").strip() or cleaned.get("design_file") or cleaned.get("diagram")):
            raise forms.ValidationError(_("Provide the design as text, a document, a diagram or a mix of them."))
        return cleaned


# ---------------------------------------------------------------------------
# GitHub App (Pro: SenseiSetup)
# ---------------------------------------------------------------------------

class GitHubAppCreateForm(forms.Form):

    """Pro's "Create GitHub App": the account the App is created on and the GitHub it lives on."""

    org = forms.CharField(label=_("Organization (Optional)"), max_length=39, required=False,
                          widget=forms.TextInput(attrs={"placeholder": _("Leave blank to create on a personal account")}))
    host = forms.CharField(label=_("GitHub Host"), max_length=500, required=False, initial="https://github.com",
                           help_text=_("GitHub.com by default. For GitHub Enterprise Server, enter the host (e.g. "
                                       "https://github.example.com)."))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        style_widgets(self)


class GitHubAppManualForm(forms.Form):

    """Pro's manual setup: the App's credentials, pasted. The secrets are write-only and never rendered back."""

    app_id = forms.CharField(label=_("App ID"), max_length=20)
    client_id = forms.CharField(label=_("Client ID"), max_length=64, required=False)
    private_key = forms.CharField(
        label=_("Private Key (PEM)"), max_length=16000, strip=True,
        widget=forms.Textarea(attrs={"rows": 5, "class": "font-mono", "autocomplete": "off", "spellcheck": "false"}))
    client_secret = forms.CharField(label=_("Client Secret"), max_length=255, required=False,
                                    widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    webhook_secret = forms.CharField(label=_("Webhook Secret"), max_length=255, required=False,
                                     widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    host = forms.CharField(label=_("GitHub Enterprise Host (Optional)"), max_length=500, required=False,
                           help_text=_("Leave blank for GitHub.com. For Enterprise Server, enter the host. The API "
                                       "(/api/v3) and web origins are derived from it."))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        style_widgets(self)

    def clean_app_id(self):
        value = (self.cleaned_data.get("app_id") or "").strip()
        if not value.isdigit() or int(value) <= 0:
            raise forms.ValidationError(_("Enter the number GitHub shows."))
        return int(value)

    def clean_private_key(self):
        from dojo.pro import github_app as app_auth  # noqa: PLC0415 -- cryptography, on use

        value = self.cleaned_data.get("private_key") or ""
        try:
            app_auth.load_private_key(value)
        except app_auth.AppKeyError:
            # Never echo the pasted text back
            raise forms.ValidationError(_("The private key must be the GitHub App's RSA private key in PEM format, "
                                          "as GitHub downloads it.")) from None
        return value

    def clean_host(self):
        from dojo.pro.sensei.github_app import GitHubAppError, parse_host  # noqa: PLC0415 -- on use

        value = (self.cleaned_data.get("host") or "").strip()
        try:
            parse_host(value)
        except GitHubAppError as exc:
            raise forms.ValidationError(exc.message) from None
        return value


class RepositoryOnboardForm(forms.Form):

    """
    Repositories onboarded through a GitHub App installation, typed as owner/repo onto one asset. Nothing lists an
    installation's repositories (owner decision 2026-11-15): each name is checked on GitHub by ``app_services.onboard``.
    """

    installation = forms.ModelChoiceField(queryset=GitHubAppInstallation.objects.none(), label=_("GitHub App Installation"))
    product = forms.ModelChoiceField(queryset=Product.objects.none(), label=_("Asset"))
    repositories = forms.CharField(
        label=_("Repositories"), max_length=4000,
        help_text=_("One owner/repo per line, for example acme/shop. Each must belong to the account the installation "
                    "is on, and the installation must have access to it."),
        widget=forms.Textarea(attrs={"rows": 6, "class": "font-mono", "autocomplete": "off", "spellcheck": "false",
                                     "placeholder": "acme/shop", "data-sensei-repo-names": ""}))

    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["installation"].queryset = GitHubAppInstallation.objects.select_related("registration").order_by(
            "account_login", "id")
        self.fields["installation"].label_from_instance = lambda item: (
            f"{item.account_login or item.installation_id} ({item.registration.name})")
        self.fields["product"].queryset = editable_products(user).order_by("name")
        style_widgets(self)

    def clean_repositories(self):
        """Trimmed, split on lines, commas and spaces, deduplicated without regard to case; owner/repo only."""
        names = {}
        for item in re.split(r"[\s,]+", self.cleaned_data.get("repositories") or ""):
            if item:
                names.setdefault(item.casefold(), item)
        invalid = [name for name in names.values() if split_full_name(name) is None]
        if invalid:
            raise forms.ValidationError(_("Enter each repository as owner/repo, for example acme/shop: %(names)s")
                                        % {"names": ", ".join(invalid[:5])})
        if not names:
            raise forms.ValidationError(_("Enter at least one repository as owner/repo."))
        if len(names) > MAX_ONBOARD:
            raise forms.ValidationError(_("Enter at most %(count)s repositories at a time.") % {"count": MAX_ONBOARD})
        return list(names.values())
