/**
 * Copyright (c) 2023-present Plane Software, Inc. and contributors
 * SPDX-License-Identifier: AGPL-3.0-only
 * See the LICENSE file for details.
 */

import { describe, expect, it, vi } from "vitest";
import { AuthService } from "./auth.service";

describe("AuthService.ldapSignIn", () => {
  it("submits credentials with a provided X-CSRFTOKEN header and validateStatus: null", async () => {
    const service = new AuthService("http://localhost:8000");
    const requestCsrfSpy = vi.spyOn(service, "requestCSRFToken");
    const postSpy = vi.spyOn(service, "post").mockResolvedValue({
      status: 200,
      data: { next_path: "/acme" },
    } as never);

    const result = await service.ldapSignIn(
      {
        identifier: "alice",
        password: "secret-password",
        next_path: "/acme",
      },
      "csrf-token-123"
    );

    expect(requestCsrfSpy).not.toHaveBeenCalled();
    expect(postSpy).toHaveBeenCalledWith(
      "/auth/ldap/",
      {
        identifier: "alice",
        password: "secret-password",
        next_path: "/acme",
      },
      {
        headers: {
          "X-CSRFTOKEN": "csrf-token-123",
        },
        validateStatus: null,
      }
    );
    expect(result).toEqual({ next_path: "/acme" });
  });

  it("fetches a CSRF token automatically when none is passed", async () => {
    const service = new AuthService("http://localhost:8000");
    const requestCsrfSpy = vi.spyOn(service, "requestCSRFToken").mockResolvedValue({
      csrf_token: "auto-csrf-456",
    });
    const postSpy = vi.spyOn(service, "post").mockResolvedValue({
      status: 200,
      data: { next_path: "/onboarding" },
    } as never);

    const result = await service.ldapSignIn({
      identifier: "bob@example.com",
      password: "valid-password",
    });

    expect(requestCsrfSpy).toHaveBeenCalledTimes(1);
    expect(postSpy).toHaveBeenCalledWith(
      "/auth/ldap/",
      {
        identifier: "bob@example.com",
        password: "valid-password",
      },
      {
        headers: {
          "X-CSRFTOKEN": "auto-csrf-456",
        },
        validateStatus: null,
      }
    );
    expect(result).toEqual({ next_path: "/onboarding" });
  });

  it("throws the backend error payload on 401 and 400 responses", async () => {
    const service = new AuthService("http://localhost:8000");
    vi.spyOn(service, "post").mockResolvedValueOnce({
      status: 401,
      data: {
        error_code: 5204,
        error_message: "AUTHENTICATION_FAILED_SIGN_IN",
        error: "Invalid credentials",
      },
    } as never);

    await expect(
      service.ldapSignIn(
        {
          identifier: "alice",
          password: "wrong",
        },
        "csrf-token"
      )
    ).rejects.toEqual({
      error_code: 5204,
      error_message: "AUTHENTICATION_FAILED_SIGN_IN",
      error: "Invalid credentials",
    });

    vi.spyOn(service, "post").mockResolvedValueOnce({
      status: 400,
      data: {
        error_code: 5205,
        error_message: "Directory account missing email attribute",
        error: "Directory account missing email attribute",
      },
    } as never);

    await expect(
      service.ldapSignIn(
        {
          identifier: "nomail",
          password: "valid",
        },
        "csrf-token"
      )
    ).rejects.toEqual({
      error_code: 5205,
      error_message: "Directory account missing email attribute",
      error: "Directory account missing email attribute",
    });
  });
});
