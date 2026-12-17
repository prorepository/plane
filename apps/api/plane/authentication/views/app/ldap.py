# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from plane.app.serializers import UserSerializer
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.provider.custom import get_ldap_config
from plane.authentication.provider.custom.ldap_provider import LDAPProvider
from plane.authentication.rate_limit import AuthenticationThrottle
from plane.authentication.utils.login import user_login
from plane.authentication.utils.redirection_path import get_redirection_path
from plane.authentication.utils.user_auth_workflow import post_user_auth_workflow
from plane.license.models import Instance
from plane.utils.path_validator import validate_next_path


@method_decorator(csrf_protect, name="dispatch")
class LDAPSignInEndpoint(APIView):
    """Direct LDAP / Active Directory credential sign-in endpoint.

    Uses Django's csrf_protect middleware check (matching SignInAuthEndpoint)
    paired with /auth/get-csrf-token/ so browser requests carrying X-CSRFToken
    succeed reliably without DRF SessionAuthentication 403 conflicts.
    """

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [AuthenticationThrottle]

    def post(self, request):
        instance = Instance.objects.first()
        if instance is None or not instance.is_setup_done:
            exc = AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["INSTANCE_NOT_CONFIGURED"],
                error_message="INSTANCE_NOT_CONFIGURED",
            )
            return Response(exc.get_error_dict(), status=status.HTTP_400_BAD_REQUEST)

        identifier = request.data.get("identifier")
        password = request.data.get("password")
        raw_next_path = request.data.get("next_path")

        # Reject empty identifier or empty password immediately before reaching LDAP
        if not isinstance(identifier, str) or not identifier.strip() or not isinstance(password, str) or password == "":
            exc = AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["REQUIRED_EMAIL_PASSWORD_SIGN_IN"],
                error_message="REQUIRED_EMAIL_PASSWORD_SIGN_IN",
                payload={"error": "Username or email and password are required"},
            )
            return Response(exc.get_error_dict(), status=status.HTTP_400_BAD_REQUEST)

        ldap_config = get_ldap_config()
        if not ldap_config["enable_ldap"]:
            exc = AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["LDAP_NOT_CONFIGURED"],
                error_message="LDAP_NOT_CONFIGURED",
            )
            return Response(exc.get_error_dict(), status=status.HTTP_400_BAD_REQUEST)

        try:
            provider = LDAPProvider(
                request=request,
                identifier=identifier,
                password=password,
                callback=post_user_auth_workflow,
            )
            user = provider.authenticate()
            user_login(request=request, user=user, is_app=True)

            if isinstance(raw_next_path, str) and raw_next_path and validate_next_path(raw_next_path):
                redirect_path = raw_next_path
            else:
                resolved = get_redirection_path(user=user).lstrip("/")
                redirect_path = f"/{resolved}"

            return Response(
                {
                    "user": UserSerializer(user).data,
                    "next_path": redirect_path,
                },
                status=status.HTTP_200_OK,
            )
        except AuthenticationException as exc:
            if exc.error_code == AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"]:
                return Response(
                    {
                        "error_code": exc.error_code,
                        "error_message": "AUTHENTICATION_FAILED_SIGN_IN",
                        "error": "Invalid credentials",
                    },
                    status=status.HTTP_401_UNAUTHORIZED,
                )
            if exc.error_code in (
                AUTHENTICATION_ERROR_CODES["LDAP_EMAIL_REQUIRED"],
                AUTHENTICATION_ERROR_CODES["INVALID_EMAIL"],
            ):
                return Response(
                    {
                        "error_code": exc.error_code,
                        "error_message": exc.error_message,
                        "error": exc.error_message,
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            return Response(exc.get_error_dict(), status=status.HTTP_400_BAD_REQUEST)
