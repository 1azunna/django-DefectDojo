"""
api-token-auth for accounts with MFA: the password and a second factor (a current code or a recovery code). Every
attempt is a row of the login attempt ledger (kind api_token), wrong credentials through user_login_failed.
"""
from rest_framework import serializers

from dojo.pro.identity import ledger, mfa, sign_ins
from dojo.pro.identity.constants import TOKEN_REFUSAL
from dojo.user.api.serializer import ForcedResetAuthTokenSerializer
from dojo.user.api.views import ForcedResetObtainAuthToken


class MFAAuthTokenSerializer(ForcedResetAuthTokenSerializer):
    mfa_code = serializers.CharField(required=False, write_only=True, allow_blank=True,
                                     help_text="A current authenticator code or an unused recovery code. Required "
                                               "for accounts with multi-factor authentication.")

    def validate(self, attrs):
        request = self.context.get("request")
        try:
            attrs = super().validate(attrs)
        except serializers.ValidationError:
            # Wrong credentials were recorded by the ledger's user_login_failed receiver; what is left is the
            # forced password reset refusal of a right password
            if request is not None and not getattr(request, sign_ins.RECORDED, False):
                self.record(request, "failure", typed_username=self.initial_data.get("username"),
                            error="password_reset_required")
            raise
        user = attrs["user"]
        if mfa.is_enrolled(user):
            # A missing or wrong code gets the bad-password error, so the endpoint does not reveal who has MFA
            code = attrs.get("mfa_code", "")
            limited = request is None or mfa.rate_limited(request, user)
            if limited or not mfa.verify_second_factor(user, code):
                if request is not None:
                    self.record(request, "failure", user=user, error="rate_limited" if limited else
                                "wrong_mfa_code" if code else "mfa_required")
                raise serializers.ValidationError(str(TOKEN_REFUSAL), code="authorization")
        self.record(request, "success", user=user)
        return attrs

    @staticmethod
    def record(request, outcome, **kwargs):
        ledger.record_sign_in(request, "api_token", sign_ins.API_TOKEN_BACKEND, outcome, **kwargs)


class MFAObtainAuthToken(ForcedResetObtainAuthToken):
    serializer_class = MFAAuthTokenSerializer
