"use client";

import type { ReactNode } from "react";

import { Badge } from "@/components/ui/badge";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { type Tone, toneClasses, toneDot } from "@/lib/status";
import { cn } from "@/lib/utils";

/** Filter values mirrored from the VulnHub workbench API (comma-separated lists are accepted by the backend). */
export const SEVERITY_VALUES = ["critical", "high", "medium", "low", "info"] as const;
export const VULN_STATUS_VALUES = ["open", "confirmed", "rejected", "fixed"] as const;
export const VULN_FLOW_STATE_VALUES = [
  "discovered",
  "auditing",
  "sent_back",
  "retest_pending",
  "passed",
  "delivered",
  "false_positive",
] as const;

const SEVERITY_TONES: Record<string, Tone> = {
  critical: "rose",
  high: "red",
  medium: "amber",
  low: "slate",
  info: "blue",
};

const VULN_STATUS_TONES: Record<string, Tone> = {
  open: "blue",
  confirmed: "red",
  rejected: "slate",
  fixed: "green",
};

const FLOW_STATE_TONES: Record<string, Tone> = {
  discovered: "blue",
  auditing: "violet",
  sent_back: "amber",
  retest_pending: "amber",
  passed: "green",
  delivered: "green",
  false_positive: "slate",
};

const SUBMISSION_STATE_TONES: Record<string, Tone> = {
  pending: "amber",
  submitting: "blue",
  submitted: "green",
  blocked: "red",
  failed: "red",
  conflict: "violet",
  halted: "rose",
};

const VERIFICATION_TONES: Record<string, Tone> = {
  reproduced: "green",
  evidenced: "blue",
  inferred: "amber",
  unverified: "slate",
};

function MetaBadge({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <Badge variant="outline" className={cn("gap-1.5 font-normal", toneClasses[tone])}>
      <span className={cn("size-1.5 rounded-full", toneDot[tone])} aria-hidden="true" />
      {children}
    </Badge>
  );
}

function EmptyValue() {
  return <span className="text-muted-foreground">—</span>;
}

export function SeverityBadge({ value }: { value?: string | null }) {
  const { t } = useLiveTranslation();
  const raw = (value ?? "").trim();
  if (!raw) {
    return <MetaBadge tone="neutral">{t("vulnhubPage.common.unknown")}</MetaBadge>;
  }
  const key = raw.toLowerCase();
  const known = Object.hasOwn(SEVERITY_TONES, key);
  return (
    <MetaBadge tone={known ? SEVERITY_TONES[key] : "neutral"}>
      {known ? t(`vulnhubPage.severity.${key}`) : raw}
    </MetaBadge>
  );
}

export function VulnStatusBadge({ value }: { value?: string | null }) {
  const { t } = useLiveTranslation();
  const raw = (value ?? "").trim();
  if (!raw) return <EmptyValue />;
  const key = raw.toLowerCase();
  const known = Object.hasOwn(VULN_STATUS_TONES, key);
  return (
    <MetaBadge tone={known ? VULN_STATUS_TONES[key] : "neutral"}>
      {known ? t(`vulnhubPage.vulnStatus.${key}`) : raw}
    </MetaBadge>
  );
}

export function FlowStateBadge({ value }: { value?: string | null }) {
  const { t } = useLiveTranslation();
  const raw = (value ?? "").trim();
  if (!raw) return <EmptyValue />;
  const key = raw.toLowerCase();
  const known = Object.hasOwn(FLOW_STATE_TONES, key);
  return (
    <MetaBadge tone={known ? FLOW_STATE_TONES[key] : "neutral"}>
      {known ? t(`vulnhubPage.flowState.${key}`) : raw}
    </MetaBadge>
  );
}

export function SubmissionStateBadge({ value }: { value?: string | null }) {
  const { t } = useLiveTranslation();
  const raw = (value ?? "").trim();
  if (!raw) return <EmptyValue />;
  const key = raw.toLowerCase();
  const known = Object.hasOwn(SUBMISSION_STATE_TONES, key);
  return (
    <MetaBadge tone={known ? SUBMISSION_STATE_TONES[key] : "neutral"}>
      {known ? t(`vulnhubPage.submissionState.${key}`) : raw}
    </MetaBadge>
  );
}

export function VerificationBadge({ value }: { value?: string | null }) {
  const { t } = useLiveTranslation();
  const raw = (value ?? "").trim();
  if (!raw) return <EmptyValue />;
  const key = raw.toLowerCase();
  const known = Object.hasOwn(VERIFICATION_TONES, key);
  return (
    <MetaBadge tone={known ? VERIFICATION_TONES[key] : "neutral"}>
      {known ? t(`vulnhubPage.verification.${key}`) : raw}
    </MetaBadge>
  );
}
