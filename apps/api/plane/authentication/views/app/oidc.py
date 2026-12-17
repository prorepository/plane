# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import secrets

from django.http import HttpResponseRedirect, JsonResponse
from django.views import View

from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.provider.custom.oidc_provider import OIDCOAuthProvider
from plane.authentication.utils.host import base_host
from plane.authentication.utils.login import user_login
from plane.authentication.utils.oauth_state import validate_oauth_state
from plane.authentication.utils.redirection_path import get_redirection_path
from plane.authentication.utils.user_auth_workflow import post_user_auth_workflow
from plane.license.models import Instance
from plane.utils.path_validator import get_safe_redirect_url


class OIDCOauthInitiateEndpoint(View):
    def get(self, request):
        request.session["host"] = base_host(request=request, is_app=True)
        next_path = request.GET.get("next_path")
        if next_path:
            request.session["next_path"] = str(next_path)
        else:
            request.session.pop("next_path", None)

        instance = Instance.objects.first()
        if instance is None or not instance.is_setup_done:
            exc = AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["INSTANCE_NOT_CONFIGURED"],
                error_message="INSTANCE_NOT_CONFIGURED",
            )
            url = get_safe_redirect_url(
                base_url=base_host(request=request, is_app=True),
                next_path=next_path,
                params=exc.get_error_dict(),
            )
            return HttpResponseRedirect(url)

        try:
            state = secrets.token_urlsafe(32)
            code_verifier, code_challenge = OIDCOAuthProvider.generate_pkce_pair()
            provider = OIDCOAuthProvider(
                request=request,
                state=state,
                code_challenge=code_challenge,
            )
            request.session["state"] = state
            request.session["oidc_code_verifier"] = code_verifier
            return HttpResponseRedirect(provider.get_auth_url())
        except AuthenticationException as exc:
            url = get_safe_redirect_url(
                base_url=base_host(request=request, is_app=True),
                next_path=next_path,
                params=exc.get_error_dict(),
            )
            return HttpResponseRedirect(url)


class OIDCCallbackEndpoint(View):
    def get(self, request):
        code = request.GET.get("code")
        state = request.GET.get("state")
        next_path = request.session.get("next_path")

        if not validate_oauth_state(request=request, state=state):
            return JsonResponse(
                {
                    "error_code": AUTHENTICATION_ERROR_CODES["OIDC_OAUTH_PROVIDER_ERROR"],
                    "error_message": "OIDC_OAUTH_PROVIDER_ERROR",
                    "error": "Invalid or missing OIDC state parameter",
                },
                status=400,
            )

        request.session.pop("next_path", None)
        code_verifier = request.session.pop("oidc_code_verifier", None)

        if not code:
            return JsonResponse(
                {
                    "error_code": AUTHENTICATION_ERROR_CODES["OIDC_OAUTH_PROVIDER_ERROR"],
                    "error_message": "OIDC_OAUTH_PROVIDER_ERROR",
                    "error": "Missing OIDC authorization code",
                },
                status=400,
            )

        try:
            provider = OIDCOAuthProvider(
                request=request,
                code=code,
                code_verifier=code_verifier,
                callback=post_user_auth_workflow,
            )
            user = provider.authenticate()
            user_login(request=request, user=user, is_app=True)

            path = next_path if next_path else get_redirection_path(user=user)
            url = get_safe_redirect_url(
                base_url=base_host(request=request, is_app=True),
                next_path=path,
                params={},
            )
            return HttpResponseRedirect(url)
        except AuthenticationException as exc:
            if exc.error_code in (
                AUTHENTICATION_ERROR_CODES["OIDC_EMAIL_REQUIRED"],
                AUTHENTICATION_ERROR_CODES["INVALID_EMAIL"],
            ):
                return JsonResponse(
                    {
                        "error_code": exc.error_code,
                        "error_message": exc.error_message,
                        "error": exc.error_message,
                    },
                    status=400,
                )
            url = get_safe_redirect_url(
                base_url=base_host(request=request, is_app=True),
                next_path=next_path,
                params=exc.get_error_dict(),
            )
            return HttpResponseRedirect(url)
