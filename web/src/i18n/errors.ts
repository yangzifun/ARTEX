import type { TFunction } from "i18next";

/**
 * Platform-authorization failures (P3-8). Keep the raw server message and
 * append a pointer to VulnHub API management so operators know where to check
 * project authorization and the key's scope grants (pull/upload/callback).
 */
const VULNHUB_PROJECT_AUTH_CODES = new Set([
  "ARTEX_PROJECT_DENIED",
  "PROJECT_AUTHORIZATION_REVOKED",
  "PROJECT_AUTH_CHECK_FAILED",
]);

export function isVulnhubProjectAuthCode(code: string | null | undefined): boolean {
  return typeof code === "string" && VULNHUB_PROJECT_AUTH_CODES.has(code.trim());
}

export function localizedError(error: unknown, translate: TFunction): string {
  if (typeof error === "string") return translate(error, { defaultValue: error });
  if (error instanceof Error) {
    const { code, params } = error as Error & { code?: string; params?: Record<string, unknown> };
    const message = code ? translate(`error.${code}`, { ...params, defaultValue: error.message }) : error.message;
    if (isVulnhubProjectAuthCode(code)) return `${message} ${translate("error.vulnhubProjectAuthGuidance")}`;
    return message;
  }
  return translate("auth.backendUnavailable");
}
