# AGENTS.md — Custom Authentication Module (OIDC / Keycloak + LDAP) for Plane CE

## 1. Objective

Implement two enterprise authentication providers on top of Plane Community Edition (`makeplane/plane`):

1. **OIDC (OpenID Connect) Provider** tailored for **Keycloak** (Authorization Code Flow with PKCE/Client Secret).
2. **Direct LDAP / Active Directory Authentication** (Simple Bind + Search Bind) for username/password login.

Both mechanisms must reuse Plane's native `User` model, `Profile` creation hooks, session/cookie generation (`user_login`), and workspace invite/auto-provisioning lifecycle without breaking existing local email/magic-code login.

---

## 2. Architecture & Codebase Map

Before writing code, inspect the existing authentication pipeline to match conventions, error codes, and session helpers:

- **Backend (`apiserver/` - Django / DRF):**
  - `plane/authentication/views/` — Existing sign-in, callback, and sign-out endpoints (`SignInAuthEndpoint`, `CallbackEndpoint`).
  - `plane/authentication/provider/oauth/` — Existing OAuth providers (e.g., `github.py`, `gitlab.py`, `google.py`). Use `gitlab.py` as the primary structural template for OIDC.
  - `plane/authentication/adapter/oauth.py` & `plane/authentication/utils/login.py` — Helpers that resolve or create `User` records, set `last_login_medium`, bind sessions in Redis, and issue HTTP-only session cookies.
  - `plane/api/views/instance.py` & `plane/db/models/instance.py` — Exposes `InstanceConfiguration` to the frontend (`/api/instances/`) to control which login buttons/forms are rendered.
  - `plane/settings/common.py` — Environment variable definitions.
- **Frontend (`web/` - Next.js / TypeScript):**
  - `web/pages/signin.tsx` (or `web/app/(auth)/signin/`) and `web/components/account/auth-forms/` — Sign-in UI, OAuth buttons, and credential submission forms.
  - `web/services/auth.service.ts` — API calls for authentication endpoints.
  - `web/types/instance.d.ts` — TypeScript definitions for instance configuration flags.

---

## 3. Environment Variables Contract (`apiserver/plane/settings/common.py`)

Read all configuration strictly from environment variables so secrets never touch the codebase:

### OIDC (Keycloak)

- `ENABLE_OIDC` (`bool`, default `False`)
- `OIDC_PROVIDER_NAME` (`str`, default `"Keycloak"`)
- `OIDC_CLIENT_ID` (`str`)
- `OIDC_CLIENT_SECRET` (`str`)
- `OIDC_ISSUER_URL` (`str`, e.g., `https://sso.example.com/realms/main`)
- `OIDC_AUTHORIZATION_URL` (`str`, optional override if not derived from `.well-known/openid-configuration`)
- `OIDC_TOKEN_URL` (`str`, optional override)
- `OIDC_USERINFO_URL` (`str`, optional override)
- `OIDC_SCOPES` (`str`, default `"openid profile email"`)

### LDAP / Active Directory

- `ENABLE_LDAP` (`bool`, default `False`)
- `LDAP_SERVER_URI` (`str`, e.g., `ldap://ldap.example.com:389` or `ldaps://ldap.example.com:636`)
- `LDAP_START_TLS` (`bool`, default `False`)
- `LDAP_TLS_VERIFY` (`bool`, default `True`)
- `LDAP_BIND_DN` (`str`, service account DN for searching users, e.g., `cn=readonly,dc=example,dc=com`)
- `LDAP_BIND_PASSWORD` (`str`)
- `LDAP_USER_SEARCH_BASE` (`str`, e.g., `ou=users,dc=example,dc=com`)
- `LDAP_USER_FILTER` (`str`, default `"(|(uid=%(user)s)(sAMAccountName=%(user)s)(mail=%(user)s))"`)
- `LDAP_ATTR_EMAIL` (`str`, default `"mail"`)
- `LDAP_ATTR_FIRST_NAME` (`str`, default `"givenName"`)
- `LDAP_ATTR_LAST_NAME` (`str`, default `"sn"`)

---

## 4. Implementation Plan

### Phase 1: Dependencies & Isolation

- Add `ldap3` (pure Python, avoids C-level `openldap-dev` build failures in slim Docker images) and `requests` (if not already present) to `apiserver/requirements/base.txt`.
- Create isolated modules under `plane/authentication/provider/custom/`:
  - `oidc_provider.py`
  - `ldap_provider.py`
- Keep modifications to existing core files (`urls.py`, `instance.py`, `signin` UI) minimal and guarded behind feature flags (`ENABLE_OIDC`, `ENABLE_LDAP`) to ease upstream rebases.

### Phase 2: OIDC (Keycloak) Implementation

1. **Discovery & State:**
   - Fetch `{OIDC_ISSUER_URL}/.well-known/openid-configuration` (cached in Redis/Django cache for 1 hour) to resolve authorization, token, and userinfo endpoints dynamically.
   - Generate a cryptographically secure `state` parameter stored in Redis/session before redirecting the user to Keycloak.
2. **Endpoints (`plane/authentication/urls.py`):**
   - `GET /auth/oidc/` -> Redirects to Keycloak authorization URL with `client_id`, `redirect_uri` (`{WEB_URL}/auth/oidc/callback/`), `response_type=code`, `scope`, and `state`.
   - `GET /auth/oidc/callback/` -> Validates `state`, exchanges `code` for tokens at `token_endpoint`, fetches claims from `userinfo_endpoint` (or decodes `id_token`), extracts `email`, `given_name`, `family_name`, and `sub`.
3. **User Resolution & Session:**
   - Look up `User` by normalized lowercase `email`.
   - If not found, create `User` (`is_email_verified=True`, `is_password_autoset=True`, `last_login_medium="oidc"`) and trigger Plane's standard post-signup/profile initialization helper.
   - Invoke Plane's native `user_login(request, user)` helper and redirect to `WEB_URL` (preserving any `next_path` / workspace invitation redirect).

### Phase 3: LDAP Implementation

1. **LDAP Service (`ldap_provider.py`):**
   - Use `ldap3` (`Server`, `Connection`, `SAFE_SYNC`).
   - Escape user input using `ldap3.utils.conv.escape_filter_chars` before interpolating into `LDAP_USER_FILTER` to prevent LDAP injection.
   - Step A: Bind with `LDAP_BIND_DN` and `LDAP_BIND_PASSWORD`.
   - Step B: Search under `LDAP_USER_SEARCH_BASE` for the matching entry DN and retrieve `LDAP_ATTR_EMAIL`, `LDAP_ATTR_FIRST_NAME`, `LDAP_ATTR_LAST_NAME`. Reject if 0 or >1 entries match.
   - Step C: Re-bind using the resolved user DN and the submitted plaintext password. Reject empty passwords immediately (prevent anonymous LDAP bind).
2. **Endpoint (`plane/authentication/urls.py`):**
   - `POST /auth/ldap/` -> Accepts JSON `{ "identifier": "<username_or_email>", "password": "<password>" }`.
   - On success, resolve or auto-provision the `User` by the LDAP `mail` attribute (`is_email_verified=True`, `last_login_medium="ldap"`), execute `user_login(request, user)`, and return `200 OK` with the standard Plane login response payload.
   - On invalid credentials, return `401 Unauthorized` without leaking whether the user DN exists or the password failed.

### Phase 4: Instance Config & Frontend UI

1. **Instance Config Exposure:**
   - Extend the public instance configuration serializer/view (`/api/instances/`) to expose:
     - `enable_oidc`: `bool`
     - `oidc_provider_name`: `str`
     - `enable_ldap`: `bool`
2. **Frontend Sign-In UI (`web/`):**
   - Read `enable_oidc`, `oidc_provider_name`, and `enable_ldap` from the instance store/context.
   - If `enable_oidc` is `true`, render a primary SSO button (`Continue with {oidc_provider_name}`) that navigates directly to `${NEXT_PUBLIC_API_BASE_URL}/auth/oidc/`.
   - If `enable_ldap` is `true`, render a clean toggle/tab or inline credential form (`Username or Email` + `Password`) that posts to `/auth/ldap/` and triggers the exact same post-login router redirect (`router.push("/")` / workspace check) as native email login.

---

## 5. Verification & Acceptance Criteria

Before completing the task, verify:

1. **Security:**
   - Empty passwords on `/auth/ldap/` fail with `400`/`401` before reaching the LDAP server.
   - Special characters (`*`, `(`, `)`, `\`, `\x00`) in LDAP username input are escaped.
   - OIDC callback rejects missing or mismatched `state` tokens (`400 Bad Request`).
   - Users without an `email` attribute in LDAP or OIDC claims are rejected cleanly with a descriptive error message (`400 Bad Request`, e.g., `"Directory account missing email attribute"`).
2. **Compatibility:**
   - Existing local email / SMTP code login still works when `ENABLE_OIDC=False` and `ENABLE_LDAP=False`.
   - No database schema migrations (`makemigrations`) are required unless strictly necessary; rely on existing `User` fields (`last_login_medium` is a `CharField` in Plane—verify max_length before writing `"oidc"` or `"ldap"`).
3. **Tests:**
   - Add unit tests in `apiserver/plane/authentication/tests/` mocking `ldap3.Connection` and `requests` (for OIDC discovery/token/userinfo) covering valid login, auto-provisioning of a new `User`, existing `User` linking by email, invalid password, and missing email claim.
