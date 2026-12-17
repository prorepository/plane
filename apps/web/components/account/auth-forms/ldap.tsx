/**
 * Copyright (c) 2023-present Plane Software, Inc. and contributors
 * SPDX-License-Identifier: AGPL-3.0-only
 * See the LICENSE file for details.
 */

import type { FormEvent } from "react";
import { useEffect, useRef, useState } from "react";
import { observer } from "mobx-react";
import { useSWRConfig } from "swr";
// icons
import { CloseCircleOutline, HideOutline, ShowOutline } from "@makeplane/propel/icons";
// plane imports
import { Button } from "@makeplane/propel/components/button";
import { InputField } from "@makeplane/propel/components/input-field";
import { useTranslation } from "@plane/i18n";
import { isValidNextPath } from "@plane/utils";
// helpers
import type { TAuthErrorInfo } from "@/helpers/authentication.helper";
import { EAuthenticationErrorCodes, EErrorAlertType, authErrorHandler } from "@/helpers/authentication.helper";
// hooks
import { useUser } from "@/hooks/store/user";
import { useAppRouter } from "@/hooks/use-app-router";
// services
import { AuthService } from "@/services/auth.service";

type TAuthLdapFormProps = {
  nextPath?: string;
  setErrorInfo: (errorInfo: TAuthErrorInfo | undefined) => void;
};

const authService = new AuthService();

export const AuthLdapForm = observer(function AuthLdapForm(props: TAuthLdapFormProps) {
  const { nextPath, setErrorInfo } = props;
  // hooks
  const { t } = useTranslation();
  const router = useAppRouter();
  const { mutate } = useSWRConfig();
  const { fetchCurrentUser } = useUser();
  // refs
  const identifierRef = useRef<HTMLInputElement>(null);
  // states
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [csrfPromise, setCsrfPromise] = useState<Promise<{ csrf_token: string }> | undefined>(undefined);

  useEffect(() => {
    if (csrfPromise === undefined) {
      setCsrfPromise(authService.requestCSRFToken());
    }
  }, [csrfPromise]);

  const resolveLdapError = (rawError: unknown): TAuthErrorInfo => {
    const errObj = (rawError && typeof rawError === "object" ? rawError : {}) as {
      error_code?: string | number;
    };
    const code = errObj.error_code !== undefined ? (String(errObj.error_code) as EAuthenticationErrorCodes) : undefined;

    if (code === EAuthenticationErrorCodes.LDAP_EMAIL_REQUIRED) {
      return {
        type: EErrorAlertType.BANNER_ALERT,
        code,
        title: "",
        message: t("auth.ldap.errors.missing_email"),
      };
    }
    if (code === EAuthenticationErrorCodes.LDAP_NOT_CONFIGURED) {
      return {
        type: EErrorAlertType.BANNER_ALERT,
        code,
        title: "",
        message: t("auth.ldap.errors.not_configured"),
      };
    }
    if (code && code !== EAuthenticationErrorCodes.LDAP_AUTHENTICATION_FAILED) {
      const mapped = authErrorHandler(code);
      if (mapped) return mapped;
    }

    return {
      type: EErrorAlertType.BANNER_ALERT,
      code: EAuthenticationErrorCodes.LDAP_AUTHENTICATION_FAILED,
      title: "",
      message: t("auth.ldap.errors.invalid_credentials"),
    };
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmedIdentifier = identifier.trim();
    if (!trimmedIdentifier || !password || isSubmitting) return;

    setIsSubmitting(true);
    setErrorInfo(undefined);

    try {
      const csrfData = await (csrfPromise ?? authService.requestCSRFToken());
      const response = await authService.ldapSignIn(
        {
          identifier: trimmedIdentifier,
          password,
          ...(nextPath ? { next_path: nextPath } : {}),
        },
        csrfData?.csrf_token
      );

      await fetchCurrentUser();
      await mutate("USER_INFORMATION");

      const redirectTarget =
        nextPath && isValidNextPath(nextPath)
          ? nextPath
          : response?.next_path && isValidNextPath(response.next_path)
            ? response.next_path
            : "/";
      router.push(redirectTarget);
    } catch (error) {
      setCsrfPromise(authService.requestCSRFToken());
      setErrorInfo(resolveLdapError(error));
    } finally {
      setIsSubmitting(false);
    }
  };

  const isButtonDisabled = identifier.trim().length === 0 || password.length === 0 || isSubmitting;

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <InputField
        size="xl"
        orientation="vertical"
        label={t("auth.ldap.identifier.label")}
        id="ldap-identifier"
        name="identifier"
        type="text"
        value={identifier}
        onChange={(e) => setIdentifier(e.target.value)}
        placeholder={t("auth.ldap.identifier.placeholder")}
        autoComplete="username"
        ref={identifierRef}
        endIcon={
          identifier.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setIdentifier("");
                identifierRef.current?.focus();
              }}
              className="grid size-5 shrink-0 place-items-center"
              aria-label={t("aria_labels.auth_forms.clear_email")}
              tabIndex={-1}
            >
              <CloseCircleOutline className="size-5 text-placeholder" />
            </button>
          )
        }
      />
      <InputField
        size="xl"
        orientation="vertical"
        label={t("auth.common.password.label")}
        id="ldap-password"
        name="password"
        type={showPassword ? "text" : "password"}
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        placeholder={t("auth.common.password.placeholder")}
        autoComplete="current-password"
        endIcon={
          <button
            type="button"
            onClick={() => setShowPassword((prev) => !prev)}
            className="grid size-5 shrink-0 place-items-center"
            aria-label={t(
              showPassword ? "aria_labels.auth_forms.hide_password" : "aria_labels.auth_forms.show_password"
            )}
          >
            {showPassword ? (
              <HideOutline className="size-5 text-placeholder" />
            ) : (
              <ShowOutline className="size-5 text-placeholder" />
            )}
          </button>
        }
      />
      <Button
        type="submit"
        variant="primary"
        size="lg"
        stretch="full"
        disabled={isButtonDisabled}
        loading={isSubmitting}
        label={t("auth.common.login")}
      />
    </form>
  );
});
