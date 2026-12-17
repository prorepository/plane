/**
 * Copyright (c) 2023-present Plane Software, Inc. and contributors
 * SPDX-License-Identifier: AGPL-3.0-only
 * See the LICENSE file for details.
 */

import { useEffect, useState } from "react";
import { observer } from "mobx-react";
import { useSearchParams } from "next/navigation";
// plane imports
import { Banner } from "@makeplane/propel/components/banner";
import { Button } from "@makeplane/propel/components/button";
import { OAuthOptions } from "@plane/blocks/auth";
import { useTranslation } from "@plane/i18n";
// helpers
import type { TAuthErrorInfo } from "@/helpers/authentication.helper";
import {
  EAuthModes,
  EAuthSteps,
  EAuthenticationErrorCodes,
  EErrorAlertType,
  authErrorHandler,
} from "@/helpers/authentication.helper";
// hooks
import { useOAuthConfig } from "@/hooks/oauth";
import { useInstance } from "@/hooks/store/use-instance";
// local imports
import { TermsAndConditions } from "../terms-and-conditions";
import { AuthHeader, AuthHeaderBase } from "./auth-header";
import { AuthFormRoot } from "./form-root";
import { AuthLdapForm } from "./ldap";

type TAuthRoot = {
  authMode: EAuthModes;
};

export const AuthRoot = observer(function AuthRoot(props: TAuthRoot) {
  //router
  const searchParams = useSearchParams();
  // query params
  const emailParam = searchParams.get("email");
  const invitation_id = searchParams.get("invitation_id");
  const workspaceSlug = searchParams.get("slug");
  const error_code = searchParams.get("error_code");
  const nextPath = searchParams.get("next_path");
  // props
  const { authMode: currentAuthMode } = props;
  // states
  const [authMode, setAuthMode] = useState<EAuthModes | undefined>(undefined);
  const [authStep, setAuthStep] = useState<EAuthSteps>(EAuthSteps.EMAIL);
  const [email, setEmail] = useState(emailParam ? emailParam.toString() : "");
  const [errorInfo, setErrorInfo] = useState<TAuthErrorInfo | undefined>(undefined);
  const [isLdapSelected, setIsLdapSelected] = useState(false);
  // store hooks
  const { config } = useInstance();
  // translation
  const { t } = useTranslation();
  // derived values
  const oAuthActionText = authMode === EAuthModes.SIGN_UP ? "Sign up" : "Sign in";
  const { isOAuthEnabled, oAuthOptions } = useOAuthConfig(oAuthActionText);
  const isEmailBasedAuthEnabled = Boolean(config?.is_email_password_enabled || config?.is_magic_login_enabled);
  const isLdapEnabled = Boolean(config?.enable_ldap);
  const showLdapForm = isLdapEnabled && (!isEmailBasedAuthEnabled || isLdapSelected);
  const noAuthMethodsAvailable = !isOAuthEnabled && !isEmailBasedAuthEnabled && !isLdapEnabled;

  useEffect(() => {
    if (!authMode && currentAuthMode) setAuthMode(currentAuthMode);
  }, [currentAuthMode, authMode]);

  useEffect(() => {
    if (error_code && authMode) {
      const codeStr = error_code.toString() as EAuthenticationErrorCodes;
      if (codeStr === EAuthenticationErrorCodes.OIDC_NOT_CONFIGURED) {
        setErrorInfo({
          type: EErrorAlertType.BANNER_ALERT,
          code: codeStr,
          title: "",
          message: t("auth.oidc.errors.not_configured"),
        });
        return;
      }
      if (codeStr === EAuthenticationErrorCodes.OIDC_OAUTH_PROVIDER_ERROR) {
        setErrorInfo({
          type: EErrorAlertType.BANNER_ALERT,
          code: codeStr,
          title: "",
          message: t("auth.oidc.errors.provider_error"),
        });
        return;
      }
      if (codeStr === EAuthenticationErrorCodes.OIDC_EMAIL_REQUIRED) {
        setErrorInfo({
          type: EErrorAlertType.BANNER_ALERT,
          code: codeStr,
          title: "",
          message: t("auth.oidc.errors.missing_email"),
        });
        return;
      }
      const errorhandler = authErrorHandler(codeStr);
      if (errorhandler) {
        // password error handler
        if ([EAuthenticationErrorCodes.AUTHENTICATION_FAILED_SIGN_UP].includes(errorhandler.code)) {
          setAuthMode(EAuthModes.SIGN_UP);
          setAuthStep(EAuthSteps.PASSWORD);
        }
        if ([EAuthenticationErrorCodes.AUTHENTICATION_FAILED_SIGN_IN].includes(errorhandler.code)) {
          setAuthMode(EAuthModes.SIGN_IN);
          setAuthStep(EAuthSteps.PASSWORD);
        }
        // magic_code error handler
        if (
          [
            EAuthenticationErrorCodes.INVALID_MAGIC_CODE_SIGN_UP,
            EAuthenticationErrorCodes.INVALID_EMAIL_MAGIC_SIGN_UP,
            EAuthenticationErrorCodes.EXPIRED_MAGIC_CODE_SIGN_UP,
            EAuthenticationErrorCodes.EMAIL_CODE_ATTEMPT_EXHAUSTED_SIGN_UP,
          ].includes(errorhandler.code)
        ) {
          setAuthMode(EAuthModes.SIGN_UP);
          setAuthStep(EAuthSteps.UNIQUE_CODE);
        }
        if (
          [
            EAuthenticationErrorCodes.INVALID_MAGIC_CODE_SIGN_IN,
            EAuthenticationErrorCodes.INVALID_EMAIL_MAGIC_SIGN_IN,
            EAuthenticationErrorCodes.EXPIRED_MAGIC_CODE_SIGN_IN,
            EAuthenticationErrorCodes.EMAIL_CODE_ATTEMPT_EXHAUSTED_SIGN_IN,
          ].includes(errorhandler.code)
        ) {
          setAuthMode(EAuthModes.SIGN_IN);
          setAuthStep(EAuthSteps.UNIQUE_CODE);
        }

        setErrorInfo(errorhandler);
      }
    }
  }, [error_code, authMode, t]);

  if (!authMode) return <></>;

  if (noAuthMethodsAvailable) {
    return (
      <AuthContainer>
        <AuthHeaderBase
          header="No authentication methods available"
          subHeader="Please contact your administrator to enable authentication for your instance."
        />
      </AuthContainer>
    );
  }

  return (
    <AuthContainer>
      {errorInfo && errorInfo?.type === EErrorAlertType.BANNER_ALERT && (
        <Banner
          placement="inline"
          variant="info"
          role="alert"
          description={errorInfo.message}
          dismissLabel={t("close")}
          onDismiss={() => setErrorInfo(undefined)}
        />
      )}
      <AuthHeader
        workspaceSlug={workspaceSlug?.toString() || undefined}
        invitationId={invitation_id?.toString() || undefined}
        invitationEmail={email || undefined}
        authMode={authMode}
        currentAuthStep={authStep}
      />
      {isOAuthEnabled && (
        <OAuthOptions
          options={oAuthOptions}
          compact={authStep === EAuthSteps.PASSWORD && !showLdapForm}
          showDivider={isEmailBasedAuthEnabled || isLdapEnabled}
        />
      )}
      {showLdapForm ? (
        <AuthLdapForm nextPath={nextPath || undefined} setErrorInfo={(info) => setErrorInfo(info)} />
      ) : (
        isEmailBasedAuthEnabled && (
          <AuthFormRoot
            authStep={authStep}
            authMode={authMode}
            email={email}
            setEmail={(nextEmail) => setEmail(nextEmail)}
            setAuthMode={(nextAuthMode) => setAuthMode(nextAuthMode)}
            setAuthStep={(nextAuthStep) => setAuthStep(nextAuthStep)}
            setErrorInfo={(nextErrorInfo) => setErrorInfo(nextErrorInfo)}
            currentAuthMode={currentAuthMode}
          />
        )
      )}
      {isEmailBasedAuthEnabled && isLdapEnabled && (
        <Button
          type="button"
          variant="secondary"
          size="lg"
          stretch="full"
          onClick={() => {
            setErrorInfo(undefined);
            setIsLdapSelected((prev) => !prev);
          }}
          label={showLdapForm ? t("auth.ldap.toggle.use_email") : t("auth.ldap.toggle.use_ldap")}
        />
      )}
      <TermsAndConditions authType={authMode} />
    </AuthContainer>
  );
});

function AuthContainer({ children }: { children: React.ReactNode }) {
  return (
    <div className="mt-10 flex w-full flex-grow flex-col items-center justify-center py-6">
      <div className="relative flex w-full max-w-[22.5rem] flex-col gap-6">{children}</div>
    </div>
  );
}
