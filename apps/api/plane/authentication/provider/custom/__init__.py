# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import os
from typing import Any

from django.conf import settings


def _is_overridden_in_django_settings(key: str) -> bool:
    wrapped = getattr(settings, "_wrapped", None)
    return (
        wrapped is not None
        and type(wrapped).__name__ == "UserSettingsHolder"
        and key in getattr(wrapped, "__dict__", {})
    )


def get_custom_auth_bool(key: str, default: bool = False) -> bool:
    if _is_overridden_in_django_settings(key):
        val = getattr(settings, key, default)
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() in ("1", "true", "yes", "on")

    raw = os.environ.get(key)
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in ("1", "true", "yes", "on")

    val = getattr(settings, key, default)
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in ("1", "true", "yes", "on")


def get_custom_auth_str(key: str, default: str = "") -> str:
    if _is_overridden_in_django_settings(key):
        val = getattr(settings, key, default)
        if val is None:
            return default
        stripped = str(val).strip()
        return stripped if stripped != "" else default

    raw = os.environ.get(key)
    if raw is not None:
        stripped = raw.strip()
        return stripped if stripped != "" else default

    val = getattr(settings, key, default)
    if val is None:
        return default
    stripped = str(val).strip()
    return stripped if stripped != "" else default


def get_oidc_config() -> dict[str, Any]:
    return {
        "enable_oidc": get_custom_auth_bool("ENABLE_OIDC", False),
        "oidc_provider_name": get_custom_auth_str("OIDC_PROVIDER_NAME", "Keycloak"),
        "client_id": get_custom_auth_str("OIDC_CLIENT_ID", ""),
        "client_secret": get_custom_auth_str("OIDC_CLIENT_SECRET", ""),
        "issuer_url": get_custom_auth_str("OIDC_ISSUER_URL", ""),
        "authorization_url": get_custom_auth_str("OIDC_AUTHORIZATION_URL", ""),
        "token_url": get_custom_auth_str("OIDC_TOKEN_URL", ""),
        "userinfo_url": get_custom_auth_str("OIDC_USERINFO_URL", ""),
        "scopes": get_custom_auth_str("OIDC_SCOPES", "openid profile email"),
    }


def get_ldap_config() -> dict[str, Any]:
    return {
        "enable_ldap": get_custom_auth_bool("ENABLE_LDAP", False),
        "server_uri": get_custom_auth_str("LDAP_SERVER_URI", ""),
        "start_tls": get_custom_auth_bool("LDAP_START_TLS", False),
        "tls_verify": get_custom_auth_bool("LDAP_TLS_VERIFY", True),
        "bind_dn": get_custom_auth_str("LDAP_BIND_DN", ""),
        "bind_password": get_custom_auth_str("LDAP_BIND_PASSWORD", ""),
        "user_search_base": get_custom_auth_str("LDAP_USER_SEARCH_BASE", ""),
        "user_filter": get_custom_auth_str(
            "LDAP_USER_FILTER",
            "(|(uid=%(user)s)(sAMAccountName=%(user)s)(mail=%(user)s))",
        ),
        "attr_email": get_custom_auth_str("LDAP_ATTR_EMAIL", "mail"),
        "attr_first_name": get_custom_auth_str("LDAP_ATTR_FIRST_NAME", "givenName"),
        "attr_last_name": get_custom_auth_str("LDAP_ATTR_LAST_NAME", "sn"),
    }
