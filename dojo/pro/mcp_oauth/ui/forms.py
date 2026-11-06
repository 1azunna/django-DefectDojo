from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.pro.mcp_oauth import services
from dojo.pro.mcp_oauth.constants import DCR_MAX_NAME_LENGTH, DCR_MAX_REDIRECT_URIS


class McpClientForm(forms.Form):

    """Administrator pre-registration of an MCP OAuth client."""

    name = forms.CharField(label=_("Client Name"), max_length=DCR_MAX_NAME_LENGTH,
                           widget=forms.TextInput(attrs={"class": "dd-input"}))
    redirect_uris = forms.CharField(
        label=_("Redirect URIs"), widget=forms.Textarea(attrs={"class": "dd-input", "rows": 3}),
        help_text=_("One per line, at most %(n)d. https, or http on 127.0.0.1, [::1] or localhost (any port is "
                    "accepted there).") % {"n": DCR_MAX_REDIRECT_URIS})
    confidential = forms.BooleanField(
        label=_("Confidential client"), required=False,
        help_text=_("Issue a client secret, shown once. Leave off for desktop and command-line clients, which use "
                    "PKCE only."))

    def clean_name(self):
        name = " ".join(self.cleaned_data["name"].split())
        if not name:
            raise forms.ValidationError(_("Enter a name."))
        return name

    def clean_redirect_uris(self):
        uris = [line.strip() for line in self.cleaned_data["redirect_uris"].splitlines() if line.strip()]
        try:
            return services.clean_redirect_uris(uris)
        except services.RegistrationError as exc:
            raise forms.ValidationError(exc.description) from exc
