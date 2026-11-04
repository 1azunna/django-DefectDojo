"""api-token-auth for accounts with MFA: the password and a second factor (a current code or a recovery code)."""
from rest_framework import serializers

from dojo.pro.identity import mfa
from dojo.pro.identity.constants import TOKEN_REFUSAL
from dojo.user.api.serializer import ForcedResetAuthTokenSerializer
from dojo.user.api.views import ForcedResetObtainAuthToken


class MFAAuthTokenSerializer(ForcedResetAuthTokenSerializer):
    mfa_code = serializers.CharField(required=False, write_only=True, allow_blank=True,
                                     help_text="A current authenticator code or an unused recovery code. Required "
                                               "for accounts with multi-factor authentication.")

    def validate(self, attrs):
        attrs = super().validate(attrs)
        user = attrs["user"]
        if mfa.is_enrolled(user):
            # A missing or wrong code gets the bad-password error, so the endpoint does not reveal who has MFA
            request = self.context.get("request")
            if (request is None or mfa.rate_limited(request, user)
                    or not mfa.verify_second_factor(user, attrs.get("mfa_code", ""))):
                raise serializers.ValidationError(str(TOKEN_REFUSAL), code="authorization")
        return attrs


class MFAObtainAuthToken(ForcedResetObtainAuthToken):
    serializer_class = MFAAuthTokenSerializer
