# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import uuid
from unittest.mock import MagicMock

import pytest
from django.core.cache import cache
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from plane.db.models import Profile, User
from plane.license.models import Instance


@pytest.fixture(autouse=True)
def _reset_throttle():
    try:
        cache.delete_pattern("throttle_authentication_*")
    except Exception:
        cache.clear()
    yield
    try:
        cache.delete_pattern("throttle_authentication_*")
    except Exception:
        cache.clear()


@pytest.fixture
def configured_instance(db):
    instance_id = uuid.uuid4() if not Instance.objects.exists() else Instance.objects.first().id
    instance, _ = Instance.objects.update_or_create(
        id=instance_id,
        defaults={
            "instance_name": "Test Plane Instance",
            "instance_id": uuid.uuid4().hex,
            "current_version": "1.5.2",
            "domain": "http://localhost:3000",
            "last_checked_at": timezone.now(),
            "is_setup_done": True,
        },
    )
    return instance


@pytest.fixture
def ldap_env(monkeypatch):
    monkeypatch.setenv("ENABLE_LDAP", "true")
    monkeypatch.setenv("LDAP_SERVER_URI", "ldap://ldap.example.com:389")
    monkeypatch.setenv("LDAP_START_TLS", "false")
    monkeypatch.setenv("LDAP_TLS_VERIFY", "true")
    monkeypatch.setenv("LDAP_BIND_DN", "cn=readonly,dc=example,dc=com")
    monkeypatch.setenv("LDAP_BIND_PASSWORD", "readonly-secret")
    monkeypatch.setenv("LDAP_USER_SEARCH_BASE", "ou=users,dc=example,dc=com")
    monkeypatch.setenv(
        "LDAP_USER_FILTER",
        "(|(uid=%(user)s)(sAMAccountName=%(user)s)(mail=%(user)s))",
    )
    monkeypatch.setenv("LDAP_ATTR_EMAIL", "mail")
    monkeypatch.setenv("LDAP_ATTR_FIRST_NAME", "givenName")
    monkeypatch.setenv("LDAP_ATTR_LAST_NAME", "sn")
    monkeypatch.setenv("ENABLE_SIGNUP", "1")
    monkeypatch.setenv("SKIP_ENV_VAR", "0")


def _build_ldap_connection_factory(
    *,
    service_bind_ok: bool = True,
    search_entries: list | None = None,
    user_bind_ok: bool = True,
    captured_filters: list[str] | None = None,
):
    entries = search_entries if search_entries is not None else []

    def _factory(server, user=None, password=None, **kwargs):
        conn = MagicMock()
        if user == "cn=readonly,dc=example,dc=com":
            conn.bind.return_value = (service_bind_ok, {}, [], {})

            def _search(search_base, search_filter, **search_kwargs):
                if captured_filters is not None:
                    captured_filters.append(search_filter)
                return (True, {}, entries, {})

            conn.search.side_effect = _search
        else:
            conn.bind.return_value = (user_bind_ok, {}, [], {})
        return conn

    return _factory


@pytest.mark.unit
class TestCustomLDAPAuthentication:
    @pytest.mark.django_db
    @pytest.mark.parametrize(
        "payload",
        [
            {"identifier": "jdoe", "password": ""},
            {"identifier": "", "password": "secret"},
            {"identifier": "   ", "password": "secret"},
            {"identifier": "jdoe"},
        ],
    )
    def test_empty_password_or_identifier_rejected_before_ldap_call(
        self, api_client, configured_instance, ldap_env, mocker, payload
    ):
        mock_conn = mocker.patch("plane.authentication.provider.custom.ldap_provider.Connection")
        mock_server = mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")

        response = api_client.post(reverse("ldap-sign-in"), payload, format="json")

        assert response.status_code == status.HTTP_400_BAD_REQUEST
        mock_conn.assert_not_called()
        mock_server.assert_not_called()

    @pytest.mark.django_db
    def test_special_characters_escaped_against_ldap_injection(self, api_client, configured_instance, ldap_env, mocker):
        captured_filters: list[str] = []
        mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(
                search_entries=[],
                captured_filters=captured_filters,
            ),
        )

        malicious_input = "admin*)(|(uid=*))\\\x00"
        response = api_client.post(
            reverse("ldap-sign-in"),
            {"identifier": malicious_input, "password": "some-password"},
            format="json",
        )

        assert response.status_code == status.HTTP_401_UNAUTHORIZED
        assert len(captured_filters) == 1
        rendered_filter = captured_filters[0]
        # Unescaped injection sequences must never appear in the rendered LDAP filter
        assert "*)(|(uid=*))" not in rendered_filter
        assert "\x00" not in rendered_filter
        assert r"\2a" in rendered_filter
        assert r"\28" in rendered_filter
        assert r"\29" in rendered_filter
        assert r"\5c" in rendered_filter
        assert r"\00" in rendered_filter

    @pytest.mark.django_db
    def test_valid_ldap_login_autoprovisions_new_user_and_sets_session(
        self, api_client, configured_instance, ldap_env, mocker
    ):
        mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(
                search_entries=[
                    {
                        "dn": "uid=carlos,ou=users,dc=example,dc=com",
                        "type": "searchResEntry",
                        "attributes": {
                            "mail": ["Carlos.Ruiz@Example.com"],
                            "givenName": ["Carlos"],
                            "sn": ["Ruiz"],
                        },
                    }
                ],
                user_bind_ok=True,
            ),
        )

        response = api_client.post(
            reverse("ldap-sign-in"),
            {"identifier": "carlos", "password": "correct-horse-battery"},
            format="json",
        )

        assert response.status_code == status.HTTP_200_OK
        assert response.data["next_path"] == "/onboarding"

        user = User.objects.get(email="carlos.ruiz@example.com")
        assert user.first_name == "Carlos"
        assert user.last_name == "Ruiz"
        assert user.is_email_verified is True
        assert user.is_password_autoset is True
        assert user.last_login_medium == "ldap"
        assert Profile.objects.filter(user=user).exists()
        assert api_client.session.get("_auth_user_id") == str(user.id)

    @pytest.mark.django_db
    def test_valid_ldap_login_links_existing_user_by_email(self, api_client, configured_instance, ldap_env, mocker):
        existing = User.objects.create(
            email="linked.ldap@example.com",
            username=uuid.uuid4().hex,
            first_name="Linked",
            last_name="User",
            is_email_verified=False,
            last_login_medium="email",
        )
        Profile.objects.create(user=existing, is_onboarded=True)

        mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(
                search_entries=[
                    {
                        "dn": "uid=linked,ou=users,dc=example,dc=com",
                        "type": "searchResEntry",
                        "attributes": {
                            "mail": ["LINKED.LDAP@example.com"],
                            "givenName": ["Linked"],
                            "sn": ["User"],
                        },
                    }
                ],
                user_bind_ok=True,
            ),
        )

        response = api_client.post(
            reverse("ldap-sign-in"),
            {
                "identifier": "linked",
                "password": "valid-password",
                "next_path": "/invitations",
            },
            format="json",
        )

        assert response.status_code == status.HTTP_200_OK
        assert response.data["next_path"] == "/invitations"
        assert User.objects.filter(email="linked.ldap@example.com").count() == 1

        existing.refresh_from_db()
        assert existing.last_login_medium == "ldap"
        assert existing.is_email_verified is True
        assert api_client.session.get("_auth_user_id") == str(existing.id)

    @pytest.mark.django_db
    def test_invalid_password_and_missing_or_duplicate_dn_return_identical_401(
        self, api_client, configured_instance, ldap_env, mocker
    ):
        entry = {
            "dn": "uid=alice,ou=users,dc=example,dc=com",
            "type": "searchResEntry",
            "attributes": {"mail": ["alice@example.com"]},
        }
        mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")

        # Case 1: wrong password (user re-bind fails)
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(search_entries=[entry], user_bind_ok=False),
        )
        resp_bad_pw = api_client.post(
            reverse("ldap-sign-in"),
            {"identifier": "alice", "password": "wrong-password"},
            format="json",
        )

        # Case 2: 0 entries matched
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(search_entries=[], user_bind_ok=True),
        )
        resp_no_user = api_client.post(
            reverse("ldap-sign-in"),
            {"identifier": "nobody", "password": "wrong-password"},
            format="json",
        )

        # Case 3: >1 entries matched
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(
                search_entries=[entry, {**entry, "dn": "uid=alice2,ou=users,dc=example,dc=com"}],
                user_bind_ok=True,
            ),
        )
        resp_ambiguous = api_client.post(
            reverse("ldap-sign-in"),
            {"identifier": "alice", "password": "wrong-password"},
            format="json",
        )

        for resp in (resp_bad_pw, resp_no_user, resp_ambiguous):
            assert resp.status_code == status.HTTP_401_UNAUTHORIZED
            assert resp.data["error"] == "Invalid credentials"
        assert resp_bad_pw.data == resp_no_user.data == resp_ambiguous.data

    @pytest.mark.django_db
    def test_missing_email_attribute_rejected_with_400(self, api_client, configured_instance, ldap_env, mocker):
        mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(
                search_entries=[
                    {
                        "dn": "uid=nomail,ou=users,dc=example,dc=com",
                        "type": "searchResEntry",
                        "attributes": {"givenName": ["No"], "sn": ["Mail"]},
                    }
                ],
                user_bind_ok=True,
            ),
        )

        response = api_client.post(
            reverse("ldap-sign-in"),
            {"identifier": "nomail", "password": "valid-password"},
            format="json",
        )

        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert "Directory account missing email attribute" in response.data["error"]

    @pytest.mark.django_db
    def test_csrf_flow_matches_native_sign_in_endpoint(self, configured_instance, ldap_env, mocker):
        mocker.patch("plane.authentication.provider.custom.ldap_provider.Server")
        mocker.patch(
            "plane.authentication.provider.custom.ldap_provider.Connection",
            side_effect=_build_ldap_connection_factory(
                search_entries=[
                    {
                        "dn": "uid=csrfuser,ou=users,dc=example,dc=com",
                        "type": "searchResEntry",
                        "attributes": {"mail": ["csrfuser@example.com"]},
                    }
                ],
                user_bind_ok=True,
            ),
        )

        csrf_client = APIClient(enforce_csrf_checks=True)
        token_resp = csrf_client.get(reverse("get_csrf_token"))
        assert token_resp.status_code == status.HTTP_200_OK
        csrf_token = token_resp.data["csrf_token"]

        login_resp = csrf_client.post(
            reverse("ldap-sign-in"),
            {"identifier": "csrfuser", "password": "valid-password"},
            format="json",
            HTTP_X_CSRFTOKEN=csrf_token,
        )
        assert login_resp.status_code == status.HTTP_200_OK
