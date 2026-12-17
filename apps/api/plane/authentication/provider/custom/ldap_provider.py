# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import ssl
from typing import Any

from ldap3 import SAFE_SYNC, SUBTREE, Connection, Server, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.utils.conv import escape_filter_chars

from plane.authentication.adapter.credential import CredentialAdapter
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.provider.custom import get_ldap_config


def _extract_attr_str(attributes: dict[str, Any], attr_name: str) -> str:
    if not attr_name or not isinstance(attributes, dict):
        return ""
    raw = attributes.get(attr_name)
    if raw is None:
        # Case-insensitive fallback for LDAP attribute names
        lower_target = attr_name.lower()
        for key, value in attributes.items():
            if str(key).lower() == lower_target:
                raw = value
                break
    if raw is None:
        return ""
    if isinstance(raw, (list, tuple)):
        if not raw:
            return ""
        raw = raw[0]
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="ignore").strip()
    return str(raw).strip()


class LDAPProvider(CredentialAdapter):
    provider = "ldap"

    def __init__(self, request, identifier=None, password=None, callback=None):
        super().__init__(request=request, provider=self.provider, callback=callback)
        self.identifier = identifier
        self.password = password

        # Reject empty identifier or empty password immediately before touching LDAP
        # to prevent anonymous LDAP binds.
        if (
            not isinstance(self.identifier, str)
            or not self.identifier.strip()
            or not isinstance(self.password, str)
            or self.password == ""
        ):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["INVALID_PASSWORD"],
                error_message="Identifier and non-empty password are required.",
            )

        self.config = get_ldap_config()
        if not (self.config["enable_ldap"] and self.config["server_uri"] and self.config["user_search_base"]):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["LDAP_NOT_CONFIGURED"],
                error_message="LDAP_NOT_CONFIGURED",
            )

    @staticmethod
    def _unpack_result(result: Any, conn: Any = None) -> tuple[bool, list[Any]]:
        if isinstance(result, tuple):
            status_ok = bool(result[0]) if len(result) > 0 else False
            response = result[2] if len(result) > 2 and isinstance(result[2], list) else []
            return status_ok, response
        if isinstance(result, bool):
            fallback_entries = []
            if conn is not None:
                resp = getattr(conn, "response", None)
                if isinstance(resp, list):
                    fallback_entries = resp
                else:
                    entries = getattr(conn, "entries", None)
                    if isinstance(entries, list):
                        fallback_entries = entries
            return result, fallback_entries
        return False, []

    @classmethod
    def _check_tls_result(cls, result: Any) -> bool:
        if isinstance(result, tuple):
            return bool(result[0]) if len(result) > 0 else False
        return bool(result)

    @staticmethod
    def _normalize_entries(raw_entries: list[Any]) -> list[tuple[str, dict[str, Any]]]:
        normalized: list[tuple[str, dict[str, Any]]] = []
        for item in raw_entries:
            if isinstance(item, dict):
                if item.get("type", "searchResEntry") != "searchResEntry":
                    continue
                dn = item.get("dn")
                attrs = item.get("attributes") or item.get("raw_attributes") or {}
                if dn:
                    normalized.append((str(dn), attrs if isinstance(attrs, dict) else {}))
            else:
                dn = getattr(item, "entry_dn", None) or getattr(item, "dn", None)
                attrs = getattr(item, "entry_attributes_as_dict", None)
                if not isinstance(attrs, dict):
                    attrs = getattr(item, "attributes", {})
                if dn:
                    normalized.append((str(dn), attrs if isinstance(attrs, dict) else {}))
        return normalized

    def build_search_filter(self) -> str:
        escaped_user = escape_filter_chars(self.identifier.strip())
        return self.config["user_filter"] % {"user": escaped_user}

    def set_user_data(self):
        server_uri = self.config["server_uri"]
        use_ssl = server_uri.lower().startswith("ldaps://")
        start_tls = self.config["start_tls"] and not use_ssl
        tls = Tls(validate=ssl.CERT_REQUIRED if self.config["tls_verify"] else ssl.CERT_NONE)
        server = Server(server_uri, use_ssl=use_ssl, tls=tls)

        search_filter = self.build_search_filter()
        attr_email = self.config["attr_email"]
        attr_first_name = self.config["attr_first_name"]
        attr_last_name = self.config["attr_last_name"]
        requested_attrs = list(dict.fromkeys(a for a in (attr_email, attr_first_name, attr_last_name) if a))

        # Step A & B: Service account bind and user DN search
        search_conn = None
        try:
            search_conn = Connection(
                server,
                user=self.config["bind_dn"] or None,
                password=self.config["bind_password"] or None,
                client_strategy=SAFE_SYNC,
                auto_bind=False,
                raise_exceptions=False,
            )
            if start_tls:
                search_conn.open()
                if not self._check_tls_result(search_conn.start_tls()):
                    raise AuthenticationException(
                        error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                        error_message="Invalid credentials",
                    )

            bind_ok, _ = self._unpack_result(search_conn.bind(), search_conn)
            if not bind_ok:
                self.logger.warning("LDAP service bind failed")
                raise AuthenticationException(
                    error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                    error_message="Invalid credentials",
                )

            search_ok, raw_entries = self._unpack_result(
                search_conn.search(
                    search_base=self.config["user_search_base"],
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=requested_attrs,
                ),
                search_conn,
            )
        except LDAPException as exc:
            self.logger.warning("LDAP search connection error: %s", type(exc).__name__)
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                error_message="Invalid credentials",
            )
        finally:
            if search_conn is not None:
                try:
                    search_conn.unbind()
                except Exception:
                    pass

        entries = self._normalize_entries(raw_entries) if search_ok else []
        # Reject if 0 or >1 entries match without leaking whether user DN exists
        if len(entries) != 1:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                error_message="Invalid credentials",
            )

        user_dn, attributes = entries[0]

        # Step C: Re-bind using resolved user DN and submitted plaintext password
        user_conn = None
        try:
            user_conn = Connection(
                server,
                user=user_dn,
                password=self.password,
                client_strategy=SAFE_SYNC,
                auto_bind=False,
                raise_exceptions=False,
            )
            if start_tls:
                user_conn.open()
                if not self._check_tls_result(user_conn.start_tls()):
                    raise AuthenticationException(
                        error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                        error_message="Invalid credentials",
                    )

            user_bind_ok, _ = self._unpack_result(user_conn.bind(), user_conn)
            if not user_bind_ok:
                raise AuthenticationException(
                    error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                    error_message="Invalid credentials",
                )
        except LDAPException as exc:
            self.logger.warning("LDAP user bind connection error: %s", type(exc).__name__)
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["LDAP_AUTHENTICATION_FAILED"],
                error_message="Invalid credentials",
            )
        finally:
            if user_conn is not None:
                try:
                    user_conn.unbind()
                except Exception:
                    pass

        email = _extract_attr_str(attributes, attr_email).lower()
        if not email:
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["LDAP_EMAIL_REQUIRED"],
                error_message="Directory account missing email attribute",
            )

        first_name = _extract_attr_str(attributes, attr_first_name)
        last_name = _extract_attr_str(attributes, attr_last_name)

        super().set_user_data(
            {
                "email": email,
                "user": {
                    "provider_id": user_dn,
                    "email": email,
                    "avatar": "",
                    "first_name": first_name,
                    "last_name": last_name,
                    "is_password_autoset": True,
                },
            }
        )
