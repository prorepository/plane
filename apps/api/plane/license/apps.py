# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

from django.apps import AppConfig


class LicenseConfig(AppConfig):
    name = "plane.license"

    def ready(self):
        # Evict any cached /api/instances/ payload in Redis when the API process starts
        # so environment changes (e.g. ENABLE_OIDC / ENABLE_LDAP) take effect immediately.
        try:
            from plane.utils.cache import invalidate_cache_directly

            invalidate_cache_directly(path="/api/instances/", user=False)
        except Exception:
            pass
