# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import json
import uuid
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import pytest
from django.apps import apps
from django.core.cache import cache
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from rest_framework import status

from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.provider.custom.oidc_provider import OIDCOAuthProvider
from plane.db.models import Profile, User
from plane.license.models import Instance

ISSUER_URL = "https://sso.example.com/realms/main"
DISCOVERY_DOC = {
    "authorization_endpoint": f"{ISSUER_URL}/protocol/openid-connect/auth",
    "token_endpoint": f"{ISSUER_URL}/protocol/openid-connect/token",
    "userinfo_endpoint": f"{ISSUER_URL}/protocol/openid-connect/userinfo",
}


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
def oidc_env(monkeypatch):
    cache.delete(f"oidc_discovery:{ISSUER_URL}")
    monkeypatch.setenv("ENABLE_OIDC", "true")
    monkeypatch.setenv("OIDC_PROVIDER_NAME", "Keycloak SSO")
    monkeypatch.setenv("OIDC_CLIENT_ID", "plane-client")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "plane-secret")
    monkeypatch.setenv("OIDC_ISSUER_URL", ISSUER_URL)
    monkeypatch.setenv("OIDC_SCOPES", "openid profile email")
    monkeypatch.setenv("WEB_URL", "http://localhost:3000")
    monkeypatch.setenv("ENABLE_SIGNUP", "1")
    monkeypatch.setenv("SKIP_ENV_VAR", "0")
    yield
    cache.delete(f"oidc_discovery:{ISSUER_URL}")


def _mock_response(payload: dict, status_code: int = 200):
    resp = MagicMock()
    resp.status_code = status_code
    resp.ok = 200 <= status_code < 300
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None
    return resp


@pytest.mark.unit
class TestCustomOIDCAuthentication:
    def test_disabled_oidc_raises_not_configured(self, rf, monkeypatch):
        monkeypatch.setenv("ENABLE_OIDC", "false")
        request = rf.get("/auth/oidc/")
        with pytest.raises(AuthenticationException) as exc_info:
            OIDCOAuthProvider(request=request, state="test-state")
        assert exc_info.value.error_code == AUTHENTICATION_ERROR_CODES["OIDC_NOT_CONFIGURED"]

    def test_discovery_document_is_cached(self, rf, oidc_env, mocker):
        mock_get = mocker.patch(
            "plane.authentication.provider.custom.oidc_provider.requests.get",
            return_value=_mock_response(DISCOVERY_DOC),
        )
        request = rf.get("/auth/oidc/")

        provider_1 = OIDCOAuthProvider(request=request, state="state-1")
        provider_2 = OIDCOAuthProvider(request=request, state="state-2")

        assert mock_get.call_count == 1
        assert provider_1.get_token_url() == DISCOVERY_DOC["token_endpoint"]
        assert provider_2.get_user_info_url() == DISCOVERY_DOC["userinfo_endpoint"]

    @pytest.mark.django_db
    def test_initiate_redirects_to_keycloak_with_state_and_pkce(self, configured_instance, oidc_env, mocker):
        mocker.patch(
            "plane.authentication.provider.custom.oidc_provider.requests.get",
            return_value=_mock_response(DISCOVERY_DOC),
        )
        client = Client()
        response = client.get(reverse("oidc-initiate"), {"next_path": "/invitations"})

        assert response.status_code == 302
        parsed = urlparse(response["Location"])
        query = parse_qs(parsed.query)
        assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == DISCOVERY_DOC["authorization_endpoint"]
        assert query["client_id"] == ["plane-client"]
        assert query["redirect_uri"] == ["http://localhost:3000/auth/oidc/callback/"]
        assert query["response_type"] == ["code"]
        assert query["scope"] == ["openid profile email"]
        assert query["code_challenge_method"] == ["S256"]
        assert query["state"] == [client.session["state"]]
        assert client.session.get("oidc_code_verifier")
        assert client.session.get("next_path") == "/invitations"

    @pytest.mark.django_db
    def test_callback_rejects_missing_or_mismatched_state_with_400(self, configured_instance, oidc_env):
        client = Client()
        # Missing state
        resp_missing = client.get(reverse("oidc-callback"), {"code": "auth-code"})
        assert resp_missing.status_code == 400

        # Mismatched state
        session = client.session
        session["state"] = "expected-state"
        session.save()
        resp_mismatch = client.get(
            reverse("oidc-callback"),
            {"code": "auth-code", "state": "attacker-state"},
        )
        assert resp_mismatch.status_code == 400

    @pytest.mark.django_db
    def test_callback_autoprovisions_new_user_and_logs_in(self, configured_instance, oidc_env, mocker):
        def fake_get(url, *args, **kwargs):
            if url.endswith("/.well-known/openid-configuration"):
                return _mock_response(DISCOVERY_DOC)
            if url == DISCOVERY_DOC["userinfo_endpoint"]:
                return _mock_response(
                    {
                        "sub": "kc-user-001",
                        "email": "New.OIDC.User@Example.com",
                        "given_name": " Elena ",
                        "family_name": "Navarro",
                    }
                )
            raise AssertionError(f"Unexpected GET URL: {url}")

        mocker.patch("requests.get", side_effect=fake_get)
        mock_post = mocker.patch(
            "requests.post",
            return_value=_mock_response(
                {
                    "access_token": "oidc-access-token",
                    "refresh_token": "oidc-refresh-token",
                    "expires_in": 300,
                    "id_token": "",
                }
            ),
        )

        client = Client()
        init_resp = client.get(reverse("oidc-initiate"), {"next_path": "/invitations"})
        state = parse_qs(urlparse(init_resp["Location"]).query)["state"][0]

        cb_resp = client.get(reverse("oidc-callback"), {"code": "valid-code", "state": state})
        assert cb_resp.status_code == 302
        assert parse_qs(urlparse(cb_resp["Location"]).query)["next_path"] == ["/invitations"]

        # Verify PKCE code_verifier was sent during token exchange
        posted_data = mock_post.call_args.kwargs.get("data") or mock_post.call_args[1].get("data")
        assert posted_data["code"] == "valid-code"
        assert "code_verifier" in posted_data

        user = User.objects.get(email="new.oidc.user@example.com")
        assert user.is_email_verified is True
        assert user.is_password_autoset is True
        assert user.last_login_medium == "oidc"
        assert user.first_name.strip() == "Elena"
        assert user.last_name == "Navarro"
        assert Profile.objects.filter(user=user).exists()
        assert client.session.get("_auth_user_id") == str(user.id)

    @pytest.mark.django_db
    def test_callback_links_existing_user_by_email(self, configured_instance, oidc_env, mocker):
        existing = User.objects.create(
            email="existing.sso@example.com",
            username=uuid.uuid4().hex,
            first_name="Existing",
            last_name="Member",
            is_email_verified=False,
            last_login_medium="email",
        )
        Profile.objects.create(user=existing, is_onboarded=True)

        def fake_get(url, *args, **kwargs):
            if url.endswith("/.well-known/openid-configuration"):
                return _mock_response(DISCOVERY_DOC)
            return _mock_response(
                {
                    "sub": "kc-existing-99",
                    "email": "EXISTING.SSO@example.com",
                    "given_name": "Existing",
                    "family_name": "Member",
                }
            )

        mocker.patch("requests.get", side_effect=fake_get)
        mocker.patch(
            "requests.post",
            return_value=_mock_response({"access_token": "tok-existing", "expires_in": 300}),
        )

        client = Client()
        init_resp = client.get(reverse("oidc-initiate"))
        state = parse_qs(urlparse(init_resp["Location"]).query)["state"][0]

        cb_resp = client.get(reverse("oidc-callback"), {"code": "code-existing", "state": state})
        assert cb_resp.status_code == 302
        assert User.objects.filter(email="existing.sso@example.com").count() == 1

        existing.refresh_from_db()
        assert existing.last_login_medium == "oidc"
        assert existing.is_email_verified is True
        assert client.session.get("_auth_user_id") == str(existing.id)

    @pytest.mark.django_db
    def test_callback_rejects_missing_email_claim_with_400(self, configured_instance, oidc_env, mocker):
        def fake_get(url, *args, **kwargs):
            if url.endswith("/.well-known/openid-configuration"):
                return _mock_response(DISCOVERY_DOC)
            return _mock_response({"sub": "kc-no-email", "given_name": "NoEmail"})

        mocker.patch("requests.get", side_effect=fake_get)
        mocker.patch(
            "requests.post",
            return_value=_mock_response({"access_token": "tok-no-email", "expires_in": 300}),
        )

        client = Client()
        init_resp = client.get(reverse("oidc-initiate"))
        state = parse_qs(urlparse(init_resp["Location"]).query)["state"][0]

        cb_resp = client.get(reverse("oidc-callback"), {"code": "code-no-email", "state": state})
        assert cb_resp.status_code == 400
        body = json.loads(cb_resp.content)
        assert "Directory account missing email attribute" in body["error"]

    @pytest.mark.django_db
    def test_instance_endpoint_exposes_flags_and_updates_despite_redis_cache(
        self, api_client, configured_instance, monkeypatch, settings
    ):
        settings.DEBUG = False
        cache.delete("/api/instances/")

        monkeypatch.setenv("ENABLE_OIDC", "false")
        monkeypatch.setenv("OIDC_PROVIDER_NAME", "Keycloak")
        monkeypatch.setenv("ENABLE_LDAP", "false")

        resp_initial = api_client.get("/api/instances/")
        assert resp_initial.status_code == status.HTTP_200_OK
        assert resp_initial.data["config"]["enable_oidc"] is False
        assert resp_initial.data["config"]["oidc_provider_name"] == "Keycloak"
        assert resp_initial.data["config"]["enable_ldap"] is False
        assert cache.get("/api/instances/") is not None

        # Simulate environment update + service restart without manual Redis flush
        monkeypatch.setenv("ENABLE_OIDC", "true")
        monkeypatch.setenv("OIDC_PROVIDER_NAME", "CorpKeycloak")
        monkeypatch.setenv("ENABLE_LDAP", "true")

        resp_updated = api_client.get("/api/instances/")
        assert resp_updated.status_code == status.HTTP_200_OK
        assert resp_updated.data["config"]["enable_oidc"] is True
        assert resp_updated.data["config"]["oidc_provider_name"] == "CorpKeycloak"
        assert resp_updated.data["config"]["enable_ldap"] is True

        # Also verify LicenseConfig.ready() evicts the /api/instances/ Redis cache key
        apps.get_app_config("license").ready()
        assert cache.get("/api/instances/") is None
