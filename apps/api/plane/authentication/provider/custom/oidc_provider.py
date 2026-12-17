# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import base64
import hashlib
import secrets
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlparse

import jwt
import pytz
import requests
from django.core.cache import cache

from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.adapter.oauth import OauthAdapter
from plane.authentication.provider.custom import get_custom_auth_str, get_oidc_config

OIDC_DISCOVERY_CACHE_TTL = 60 * 60  # 1 hour


def _is_http_url(url: str) -> bool:
    if not url:
        return False
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


class OIDCOAuthProvider(OauthAdapter):
    provider = "oidc"

    def __init__(
        self,
        request,
        code=None,
        state=None,
        code_challenge=None,
        code_verifier=None,
        callback=None,
    ):
        config = get_oidc_config()
        if not config["enable_oidc"]:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_NOT_CONFIGURED"],
                error_message="OIDC_NOT_CONFIGURED",
            )

        client_id = config["client_id"]
        client_secret = config["client_secret"]
        issuer_url = config["issuer_url"].rstrip("/")
        scope = config["scopes"]
        self.code_verifier = code_verifier

        has_explicit_endpoints = bool(config["authorization_url"] and config["token_url"] and config["userinfo_url"])
        if not (client_id and client_secret and (issuer_url or has_explicit_endpoints)):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_NOT_CONFIGURED"],
                error_message="OIDC_NOT_CONFIGURED",
            )

        if issuer_url and not _is_http_url(issuer_url):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_NOT_CONFIGURED"],
                error_message="OIDC_NOT_CONFIGURED",
            )

        discovery = {}
        if not has_explicit_endpoints:
            discovery = self._fetch_discovery_document(issuer_url)

        authorization_endpoint = config["authorization_url"] or discovery.get("authorization_endpoint", "")
        self.token_url = config["token_url"] or discovery.get("token_endpoint", "")
        self.userinfo_url = config["userinfo_url"] or discovery.get("userinfo_endpoint", "")

        if not (
            _is_http_url(authorization_endpoint) and _is_http_url(self.token_url) and _is_http_url(self.userinfo_url)
        ):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_OAUTH_PROVIDER_ERROR"],
                error_message="OIDC_OAUTH_PROVIDER_ERROR",
            )

        web_url = get_custom_auth_str("WEB_URL", "").rstrip("/")
        if web_url and _is_http_url(web_url):
            redirect_uri = f"{web_url}/auth/oidc/callback/"
        else:
            scheme = "https" if request.is_secure() else "http"
            redirect_uri = f"{scheme}://{request.get_host()}/auth/oidc/callback/"

        url_params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": scope,
        }
        if state:
            url_params["state"] = state
        if code_challenge:
            url_params["code_challenge"] = code_challenge
            url_params["code_challenge_method"] = "S256"

        separator = "&" if "?" in authorization_endpoint else "?"
        auth_url = f"{authorization_endpoint}{separator}{urlencode(url_params)}"

        super().__init__(
            request=request,
            provider=self.provider,
            client_id=client_id,
            scope=scope,
            redirect_uri=redirect_uri,
            auth_url=auth_url,
            token_url=self.token_url,
            userinfo_url=self.userinfo_url,
            client_secret=client_secret,
            code=code,
            callback=callback,
        )

    @staticmethod
    def generate_pkce_pair() -> tuple[str, str]:
        code_verifier = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        code_challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
        return code_verifier, code_challenge

    @classmethod
    def _fetch_discovery_document(cls, issuer_url: str) -> dict:
        cache_key = f"oidc_discovery:{issuer_url}"
        try:
            cached = cache.get(cache_key)
            if isinstance(cached, dict) and cached:
                return cached
        except Exception:
            cached = None

        discovery_url = f"{issuer_url}/.well-known/openid-configuration"
        try:
            response = requests.get(discovery_url, headers={"Accept": "application/json"}, timeout=10)
            response.raise_for_status()
            data = response.json()
        except (requests.RequestException, ValueError):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_OAUTH_PROVIDER_ERROR"],
                error_message="OIDC_OAUTH_PROVIDER_ERROR",
            )

        if not isinstance(data, dict):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_OAUTH_PROVIDER_ERROR"],
                error_message="OIDC_OAUTH_PROVIDER_ERROR",
            )

        try:
            cache.set(cache_key, data, OIDC_DISCOVERY_CACHE_TTL)
        except Exception:
            pass

        return data

    def set_token_data(self):
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": self.code,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
        }
        if self.code_verifier:
            data["code_verifier"] = self.code_verifier

        token_response = self.get_user_token(data=data, headers={"Accept": "application/json"})
        access_token = token_response.get("access_token")
        if not access_token:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_OAUTH_PROVIDER_ERROR"],
                error_message="OIDC_OAUTH_PROVIDER_ERROR",
            )

        now = datetime.now(tz=pytz.utc)
        expires_in = token_response.get("expires_in")
        refresh_expires_in = token_response.get("refresh_expires_in")

        super().set_token_data(
            {
                "access_token": access_token,
                "refresh_token": token_response.get("refresh_token"),
                "access_token_expired_at": (now + timedelta(seconds=int(expires_in)) if expires_in else None),
                "refresh_token_expired_at": (
                    now + timedelta(seconds=int(refresh_expires_in)) if refresh_expires_in else None
                ),
                "id_token": token_response.get("id_token", ""),
            }
        )

    def _decode_id_token_claims(self) -> dict:
        raw_id_token = (self.token_data or {}).get("id_token")
        if not raw_id_token:
            return {}
        try:
            decoded = jwt.decode(
                raw_id_token,
                options={"verify_signature": False},
                algorithms=["RS256", "RS384", "RS512", "ES256", "HS256"],
            )
            return decoded if isinstance(decoded, dict) else {}
        except Exception:
            return {}

    def set_user_data(self):
        user_info_response = self.get_user_response()
        if not isinstance(user_info_response, dict):
            user_info_response = {}

        id_token_claims = self._decode_id_token_claims()
        claims = {**id_token_claims, **user_info_response}

        raw_email = claims.get("email")
        email = str(raw_email).strip().lower() if raw_email is not None else ""
        if not email:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["OIDC_EMAIL_REQUIRED"],
                error_message="Directory account missing email attribute",
            )

        first_name = claims.get("given_name") or claims.get("first_name") or ""
        last_name = claims.get("family_name") or claims.get("last_name") or ""
        if not first_name and claims.get("name"):
            name_parts = str(claims.get("name")).strip().split(" ", 1)
            first_name = name_parts[0]
            if len(name_parts) > 1 and not last_name:
                last_name = name_parts[1]

        sub = claims.get("sub") or email
        avatar = claims.get("picture") or ""

        super().set_user_data(
            {
                "email": email,
                "user": {
                    "provider_id": str(sub),
                    "email": email,
                    "avatar": str(avatar) if avatar else "",
                    "first_name": str(first_name) if first_name else "",
                    "last_name": str(last_name) if last_name else "",
                    "is_password_autoset": True,
                },
            }
        )
