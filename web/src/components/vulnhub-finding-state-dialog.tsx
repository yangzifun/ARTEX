"use client";
import * as React from "react";

import Link from "next/link";

import type { TFunction } from "i18next";
import { CircleAlertIcon, Clock3Icon, HistoryIcon, RefreshCwIcon, SendIcon } from "lucide-react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { isVulnhubProjectAuthCode } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { ApiError, api } from "@/lib/api";
import type { Finding, VulnhubFindingState, VulnhubSubmission, VulnhubSubmissionEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

export type VulnhubStateTone = "success" | "danger" | "warning" | "info" | "neutral";

/** Shared visual tone for a persisted VulnHub submission state. */
export function vulnhubStateTone(state?: string | null): VulnhubStateTone {
  switch ((state ?? "").toLowerCase()) {
    case "submitted":
      return "success";
    case "failed":
    case "halted":
      return "danger";
    case "blocked":
    case "conflict":
      return "warning";
    case "pending":
    case "submitting":
      return "info";
    default:
      return "neutral";
  }
}

/** Shared badge classes so the table and dialogs agree on state colours. */
export function vulnhubStateBadgeClass(state?: string | null): string {
  switch (vulnhubStateTone(state)) {
    case "success":
      return "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300";
    case "danger":
      return "border-destructive/40 bg-destructive/10 text-destructive";
    case "warning":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    case "info":
      return "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    default:
      return "border-border bg-muted/40 text-muted-foreground";
  }
}

/** Localized label for a submission state; unknown platform states fall back to the raw value. */
export function vulnhubStateLabel(state: string | null | undefined, t: TFunction): string {
  switch ((state ?? "").toLowerCase()) {
    case "pending":
      return t("vulnhubAction.state.pending");
    case "submitting":
      return t("vulnhubAction.state.submitting");
    case "submitted":
      return t("vulnhubAction.state.submitted");
    case "blocked":
      return t("vulnhubAction.state.blocked");
    case "failed":
      return t("vulnhubAction.state.failed");
    case "conflict":
      return t("vulnhubAction.state.conflict");
    case "halted":
      return t("vulnhubAction.state.halted");
    default:
      return (state ?? "").trim() || t("vulnhubAction.state.unknown");
  }
}

interface VulnhubFindingStateDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  finding: Finding | null;
  onResubmit?: () => void;
}

function findingDisplayName(finding: Finding): string {
  const name = (finding.name ?? "").trim();
  if (name) return name;
  const vulnclass = (finding.vulnclass ?? "").trim();
  if (vulnclass) return vulnclass;
  const id = finding.finding_id ?? finding.id;
  return id ? `#${id}` : "";
}

function asMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  if (typeof error === "string" && error.trim()) return error.trim();
  return fallback;
}

function parseTimestamp(value?: string | null): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  // Go zero times (0001-01-01T00:00:00Z) are serialized for unset timestamps.
  if (!Number.isFinite(ms) || ms < Date.UTC(2000, 0, 1)) return null;
  return ms;
}

function formatDateTime(value: string | null | undefined, locale: string): string {
  const ms = parseTimestamp(value);
  if (ms === null) return "";
  try {
    return new Date(ms).toLocaleString(locale === "en" ? "en-US" : "zh-CN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return new Date(ms).toISOString();
  }
}

function detailPreview(detail: unknown, maxLength = 320): string {
  if (detail === null || detail === undefined || detail === "") return "";
  let text = "";
  if (typeof detail === "string") {
    text = detail;
  } else {
    try {
      text = JSON.stringify(detail) ?? "";
    } catch {
      text = String(detail);
    }
  }
  const compact = text.replace(/\s+/g, " ").trim();
  return compact.length > maxLength ? `${compact.slice(0, maxLength)}…` : compact;
}

function SubmissionSummary({ submission }: { submission: VulnhubSubmission }) {
  const { t, locale } = useLiveTranslation();
  const empty = t("vulnhubAction.action.none");
  const submittedAt = formatDateTime(submission.submitted_at, locale) || empty;
  const updatedAt = formatDateTime(submission.updated_at, locale) || empty;
  const lastErrorCode = (submission.last_error_code ?? "").trim();
  const lastError = (submission.last_error ?? "").trim();

  return (
    <dl className="grid gap-x-3 gap-y-2.5 rounded-lg border bg-card p-3 text-xs sm:grid-cols-2">
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldState")}</dt>
        <dd className="mt-1">
          <Badge variant="outline" className={cn("w-fit", vulnhubStateBadgeClass(submission.state))}>
            {vulnhubStateLabel(submission.state, t)}
          </Badge>
        </dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldPlatformCode")}</dt>
        <dd className="mt-1 break-all font-mono">{submission.platform_code ? submission.platform_code : empty}</dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldPlatformVulnId")}</dt>
        <dd className="mt-1 break-all font-mono">
          {submission.platform_vuln_id ? submission.platform_vuln_id : empty}
        </dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldExternalId")}</dt>
        <dd className="mt-1 break-all font-mono">{submission.external_id ? submission.external_id : empty}</dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldProjectId")}</dt>
        <dd className="mt-1 break-all font-mono">{submission.project_id || empty}</dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldVerification")}</dt>
        <dd className="mt-1 break-all">{submission.verification ? submission.verification : empty}</dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldAttempts")}</dt>
        <dd className="mt-1 font-medium tabular-nums">{submission.attempts ?? 0}</dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldSubmittedAt")}</dt>
        <dd className="mt-1 break-all tabular-nums">{submittedAt}</dd>
      </div>
      <div className="min-w-0">
        <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldUpdatedAt")}</dt>
        <dd className="mt-1 break-all tabular-nums">{updatedAt}</dd>
      </div>
      {lastErrorCode ? (
        <div className="min-w-0 sm:col-span-2">
          <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldLastErrorCode")}</dt>
          <dd className="mt-1 break-all font-mono text-destructive">{lastErrorCode}</dd>
        </div>
      ) : null}
      {lastError ? (
        <div className="min-w-0 sm:col-span-2">
          <dt className="text-muted-foreground">{t("vulnhubAction.stateDialog.fieldLastError")}</dt>
          <dd className="mt-1 break-all whitespace-pre-wrap text-destructive">{lastError}</dd>
        </div>
      ) : null}
      {isVulnhubProjectAuthCode(lastErrorCode) ? (
        <div className="min-w-0 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-amber-900 text-xs leading-relaxed sm:col-span-2 dark:text-amber-100">
          {t("error.vulnhubProjectAuthGuidance")}
        </div>
      ) : null}
    </dl>
  );
}

function EventsSection({ events }: { events: VulnhubSubmissionEvent[] }) {
  const { t, locale } = useLiveTranslation();
  const empty = t("vulnhubAction.action.none");

  return (
    <section className="space-y-2">
      <h3 className="flex items-center gap-1.5 font-medium text-sm">
        <HistoryIcon className="size-3.5" aria-hidden="true" />
        {t("vulnhubAction.stateDialog.eventsTitle")}
      </h3>
      {events.length === 0 ? (
        <p className="rounded-md border border-dashed px-3 py-4 text-center text-xs text-muted-foreground">
          {t("vulnhubAction.stateDialog.eventsEmpty")}
        </p>
      ) : (
        <ul className="max-h-60 space-y-2 overflow-y-auto">
          {events.map((event) => {
            const preview = detailPreview(event.detail);
            return (
              <li key={event.id} className="rounded-md border bg-muted/20 p-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <Badge variant="outline" className="font-mono text-[11px]">
                    {event.kind || empty}
                  </Badge>
                  <span className="inline-flex items-center gap-1 text-muted-foreground tabular-nums">
                    <Clock3Icon className="size-3" aria-hidden="true" />
                    {formatDateTime(event.created_at, locale) || empty}
                  </span>
                </div>
                {preview ? (
                  <pre className="mt-1.5 overflow-x-auto font-mono text-[11px] text-muted-foreground whitespace-pre-wrap break-all">
                    {preview}
                  </pre>
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}

// Shows the persisted VulnHub mapping and audit events for one finding. An empty
// mapping offers a direct hand-off back to the submit dialog.
export function VulnhubFindingStateDialog({ open, onOpenChange, finding, onResubmit }: VulnhubFindingStateDialogProps) {
  const { t } = useLiveTranslation();
  const [state, setState] = React.useState<VulnhubFindingState | null>(null);
  const [loading, setLoading] = React.useState(open);
  const [error, setError] = React.useState<unknown>(null);
  const [reloadKey, setReloadKey] = React.useState(0);
  const requestRef = React.useRef(0);

  const findingId = finding?.finding_id ?? "";

  React.useEffect(() => {
    void reloadKey;
    if (!open) {
      requestRef.current += 1;
      return;
    }
    const request = ++requestRef.current;
    let cancelled = false;
    setState(null);
    setError(null);
    if (!findingId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    void (async () => {
      try {
        const result = await api.vulnhubFindingState(findingId);
        if (cancelled || requestRef.current !== request) return;
        setState(result);
      } catch (e) {
        if (cancelled || requestRef.current !== request) return;
        setError(e);
      } finally {
        if (!cancelled && requestRef.current === request) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [findingId, open, reloadKey]);

  const submission = state?.submission ?? null;
  const events = state?.events ?? [];
  const configError = (state?.config_error ?? "").trim();
  const configured = state?.configured !== false;
  const showConfigAlert = Boolean(state && (!configured || configError));
  const autoSubmit = Boolean(state?.auto_submit);
  const defaultProject = (state?.default_project_id ?? "").trim();
  const errorCode = error instanceof ApiError ? error.code : undefined;

  function refresh() {
    setReloadKey((value) => value + 1);
  }

  function handleResubmit() {
    onOpenChange(false);
    onResubmit?.();
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("vulnhubAction.stateDialog.title")}</DialogTitle>
          <DialogDescription className="break-words">
            {finding ? (
              <span className="mb-1 block font-medium text-foreground">
                {findingDisplayName(finding)}
                {finding.finding_id ? (
                  <span className="ml-1.5 font-mono text-muted-foreground text-xs">#{finding.finding_id}</span>
                ) : null}
              </span>
            ) : null}
            {t("vulnhubAction.stateDialog.description")}
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="flex min-h-24 flex-col items-center justify-center gap-2 text-muted-foreground text-xs">
            <Spinner />
            <span>{t("vulnhubAction.stateDialog.loading")}</span>
          </div>
        ) : !findingId ? (
          <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
            <CircleAlertIcon />
            <AlertTitle>{t("vulnhubAction.stateDialog.loadErrorTitle")}</AlertTitle>
            <AlertDescription className="break-all">{t("vulnhubAction.stateDialog.missingFindingId")}</AlertDescription>
          </Alert>
        ) : error ? (
          <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
            <CircleAlertIcon />
            <AlertTitle>{t("vulnhubAction.stateDialog.loadErrorTitle")}</AlertTitle>
            <AlertDescription className="space-y-2">
              <p className="break-all">
                {t("vulnhubAction.stateDialog.loadFailed", {
                  message: asMessage(error, t("vulnhubAction.error.unknown")),
                })}
              </p>
              {errorCode ? (
                <p className="font-mono text-[11px]">{t("vulnhubAction.error.code", { code: errorCode })}</p>
              ) : null}
              <Button type="button" size="sm" variant="outline" onClick={refresh}>
                <RefreshCwIcon />
                {t("vulnhubAction.stateDialog.refresh")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : state ? (
          <div className="space-y-4">
            {showConfigAlert ? (
              <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                <CircleAlertIcon />
                <AlertTitle>
                  {configured
                    ? t("vulnhubAction.stateDialog.configErrorTitle")
                    : t("vulnhubAction.stateDialog.notConfiguredTitle")}
                </AlertTitle>
                <AlertDescription className="space-y-2">
                  {!configured ? <p>{t("vulnhubAction.stateDialog.notConfigured")}</p> : null}
                  {configError ? (
                    <p className="break-all">{t("vulnhubAction.stateDialog.configError", { message: configError })}</p>
                  ) : null}
                  <Button type="button" size="sm" variant="outline" asChild>
                    <Link href="/system/settings#vulnhub">{t("vulnhubAction.action.settingsLink")}</Link>
                  </Button>
                </AlertDescription>
              </Alert>
            ) : null}

            {!submission ? (
              <div className="flex flex-col items-center gap-2 rounded-lg border border-dashed bg-muted/20 px-4 py-6 text-center">
                <p className="font-medium text-sm">{t("vulnhubAction.stateDialog.emptyTitle")}</p>
                <p className="text-muted-foreground text-xs">{t("vulnhubAction.stateDialog.emptyDescription")}</p>
                <Button type="button" size="sm" className="mt-1" onClick={handleResubmit}>
                  <SendIcon data-icon="inline-start" />
                  {t("vulnhubAction.stateDialog.submitNow")}
                </Button>
              </div>
            ) : (
              <section className="space-y-2">
                <h3 className="font-medium text-sm">{t("vulnhubAction.stateDialog.summaryTitle")}</h3>
                <SubmissionSummary submission={submission} />
              </section>
            )}

            {!configError ? (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md border bg-muted/20 px-2.5 py-2 text-muted-foreground text-xs">
                <span className="inline-flex items-center gap-1.5">
                  <Clock3Icon className="size-3.5" aria-hidden="true" />
                  {t("vulnhubAction.stateDialog.autoSubmit", {
                    state: autoSubmit ? t("vulnhubAction.stateDialog.autoOn") : t("vulnhubAction.stateDialog.autoOff"),
                  })}
                </span>
                <span>
                  {t("vulnhubAction.stateDialog.defaultProject", {
                    project: defaultProject || t("vulnhubAction.stateDialog.noDefaultProject"),
                  })}
                </span>
              </div>
            ) : null}

            {submission || events.length > 0 ? <EventsSection events={events} /> : null}
          </div>
        ) : null}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={refresh} disabled={loading || !findingId}>
            <RefreshCwIcon className={cn(loading && "animate-spin")} />
            {t("vulnhubAction.stateDialog.refresh")}
          </Button>
          <Button type="button" onClick={() => onOpenChange(false)}>
            {t("vulnhubAction.action.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
