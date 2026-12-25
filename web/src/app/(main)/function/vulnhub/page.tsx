"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BugIcon,
  CheckCircle2Icon,
  EyeIcon,
  HistoryIcon,
  InfoIcon,
  ListChecksIcon,
  RefreshCwIcon,
  SendIcon,
  Settings2Icon,
  ShieldCheckIcon,
  TriangleAlertIcon,
} from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { VulnhubFindingStateDialog, vulnhubStateBadgeClass, vulnhubStateLabel } from "@/components/vulnhub-finding-state-dialog";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { isVulnhubProjectAuthCode, localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { Finding, Severity, VulnhubStatus, VulnhubSubmission } from "@/lib/types";
import { cn } from "@/lib/utils";

import { VulnhubProjectsPanel } from "./_components/vulnhub-projects-panel";

type SyncTab = "submitted" | "records" | "projects";

const SUBMITTED_TAB: SyncTab = "submitted";
const RECORDS_TAB: SyncTab = "records";
const PROJECTS_TAB: SyncTab = "projects";
const SUBMISSION_LIMIT = 500;
const EMPTY_VALUE = "—";

function parseServerTime(value?: string | null): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || ms < Date.UTC(2000, 0, 1)) return null;
  return ms;
}

function formatTimestamp(value: string | number | null | undefined, locale: string): string {
  const ms = typeof value === "number" ? value : parseServerTime(value);
  if (ms === null || !Number.isFinite(ms)) return "";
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

function normalizeSeverity(value?: string | null): Severity | null {
  const s = (value ?? "").trim().toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low") return s;
  if (s === "info" || s === "informational") return "low";
  return null;
}

function submissionTime(sub: VulnhubSubmission): number {
  return parseServerTime(sub.updated_at ?? sub.submitted_at ?? sub.created_at) ?? 0;
}

function findingIsMissing(sub: VulnhubSubmission): boolean {
  return !(sub.finding_name ?? "").trim() && (!sub.finding_severity || !sub.finding_severity.trim());
}

/** Bulk-async job results are written back into submissions with a receipt marker. */
function bulkJobId(sub: VulnhubSubmission): string {
  const receipt = sub.receipt;
  if (!receipt || typeof receipt !== "object") return "";
  const value = (receipt as Record<string, unknown>).bulk_job_id;
  return typeof value === "string" ? value.trim() : "";
}

function synthFinding(sub: VulnhubSubmission): Finding {
  const id = String(sub.finding_id);
  return {
    id,
    finding_id: id,
    name: (sub.finding_name ?? "").trim() || `#${id}`,
    vulnclass: "",
    severity: normalizeSeverity(sub.finding_severity) ?? "low",
    status: "pending",
    summary: "",
    evidence: "",
    ts: sub.submitted_at ?? sub.updated_at ?? sub.created_at ?? "",
  };
}

function EmptyState({
  icon: Icon,
  title,
  description,
  action,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-12 text-center">
      <span
        className="flex size-11 items-center justify-center rounded-full border bg-muted/40 text-muted-foreground"
        aria-hidden="true"
      >
        <Icon className="size-5" />
      </span>
      <p className="font-medium text-sm">{title}</p>
      <p className="max-w-md text-muted-foreground text-xs leading-relaxed">{description}</p>
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

function TableSkeleton({ label }: { label: string }) {
  return (
    <div className="flex flex-col gap-3 px-4 py-5 lg:px-6" aria-busy="true">
      <span className="sr-only">{label}</span>
      {Array.from({ length: 5 }, (_, i) => (
        <div key={i} className="flex items-center gap-3">
          <Skeleton className="h-4 w-16 shrink-0" />
          <Skeleton className="h-4 min-w-0 flex-1" />
          <Skeleton className="hidden h-5 w-20 shrink-0 sm:block" />
          <Skeleton className="h-5 w-16 shrink-0" />
        </div>
      ))}
    </div>
  );
}

function StatCard({
  icon: Icon,
  label,
  value,
  hint,
  loading,
  tone,
}: {
  icon: React.ComponentType<{ className?: string }>;
  label: string;
  value: string | number;
  hint?: string;
  loading?: boolean;
  tone?: string;
}) {
  return (
    <Card className="gap-3 py-4">
      <CardHeader className="px-4">
        <CardDescription className="flex items-center gap-1.5 text-xs">
          <Icon className="size-3.5" aria-hidden="true" />
          {label}
        </CardDescription>
        <CardTitle className={cn("text-2xl tabular-nums", tone)}>
          {loading ? <Skeleton className="h-7 w-16" /> : value}
        </CardTitle>
      </CardHeader>
      {hint ? <CardContent className="px-4 text-muted-foreground text-xs leading-relaxed">{hint}</CardContent> : null}
    </Card>
  );
}

export default function VulnhubSyncPage() {
  const { t, locale } = useLiveTranslation();
  const [status, setStatus] = React.useState<VulnhubStatus | null>(null);
  const [statusError, setStatusError] = React.useState<unknown>(null);
  const [submissions, setSubmissions] = React.useState<VulnhubSubmission[]>([]);
  const [localTotal, setLocalTotal] = React.useState<number | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [submissionsError, setSubmissionsError] = React.useState<unknown>(null);
  const [tab, setTab] = React.useState<SyncTab>(SUBMITTED_TAB);
  const [stateTarget, setStateTarget] = React.useState<Finding | null>(null);
  const [lastLoadedAt, setLastLoadedAt] = React.useState<number | null>(null);
  const aliveRef = React.useRef(true);

  const load = React.useCallback(async () => {
    setLoading(true);
    setSubmissionsError(null);
    setStatusError(null);
    const [statusRes, submissionsRes, statsRes] = await Promise.allSettled([
      api.vulnhubStatus(),
      api.vulnhubSubmissions({ limit: SUBMISSION_LIMIT }),
      api.findingStats(),
    ]);
    if (!aliveRef.current) return;
    if (statusRes.status === "fulfilled") setStatus(statusRes.value);
    else setStatusError(statusRes.reason);
    if (submissionsRes.status === "fulfilled") {
      setSubmissions([...submissionsRes.value.items].sort((a, b) => submissionTime(b) - submissionTime(a)));
    } else {
      setSubmissionsError(submissionsRes.reason);
    }
    if (statsRes.status === "fulfilled") setLocalTotal(Number(statsRes.value.total) || 0);
    else setLocalTotal(null);
    setLastLoadedAt(Date.now());
    setLoading(false);
  }, []);

  React.useEffect(() => {
    aliveRef.current = true;
    void load();
    return () => {
      aliveRef.current = false;
    };
  }, [load]);

  React.useEffect(() => {
    if (window.location.hash !== "#projects") return;
    setTab(PROJECTS_TAB);
    // The panel mounts only after the tab switch; scroll once it exists.
    const timer = window.setTimeout(() => {
      document.getElementById("projects")?.scrollIntoView({ block: "start" });
    }, 120);
    return () => window.clearTimeout(timer);
  }, []);

  const submitted = React.useMemo(
    () => submissions.filter((sub) => (sub.platform_vuln_id ?? "").trim() !== ""),
    [submissions],
  );
  const submittedFindingCount = React.useMemo(
    () => new Set(submitted.map((sub) => sub.finding_id)).size,
    [submitted],
  );
  const submittedCount = submittedFindingCount || submitted.length;
  const configured = Boolean(status?.configured);
  const autoSubmit = Boolean(status?.auto_submit);

  const openState = React.useCallback((sub: VulnhubSubmission) => {
    setStateTarget(synthFinding(sub));
  }, []);

  const findingLabel = (sub: VulnhubSubmission) =>
    (sub.finding_name ?? "").trim() || `#${sub.finding_id}`;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">{t("vulnhubSync.title")}</h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">{t("vulnhubSync.description")}</p>
          <p className="mt-2 inline-flex items-center gap-1.5 rounded-md border bg-muted/40 px-2 py-1 text-muted-foreground text-xs">
            <SendIcon className="size-3" aria-hidden="true" />
            {t("vulnhubSync.direction")}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href="/function/findings">
              <SendIcon className="size-3.5" aria-hidden="true" />
              {t("vulnhubSync.openFindings")}
            </Link>
          </Button>
          <Button asChild size="sm" variant="ghost">
            <Link href="/system/settings#vulnhub">
              <Settings2Icon className="size-3.5" aria-hidden="true" />
              {t("vulnhubSync.openSettings")}
            </Link>
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => void load()}
            disabled={loading}
            aria-busy={loading || undefined}
          >
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} aria-hidden="true" />
            {loading ? t("vulnhubSync.refreshing") : t("vulnhubSync.refresh")}
          </Button>
        </div>
      </div>

      {status && !configured ? (
        <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
          <TriangleAlertIcon />
          <AlertTitle>{t("vulnhubSync.unconfiguredTitle")}</AlertTitle>
          <AlertDescription className="space-y-2 text-amber-900/80 dark:text-amber-100/80">
            <p>{t("vulnhubSync.unconfiguredDescription")}</p>
            <Link
              href="/system/settings#vulnhub"
              className="inline-flex items-center gap-1 font-medium text-amber-900 dark:text-amber-100"
            >
              <Settings2Icon className="size-3.5" aria-hidden="true" />
              {t("vulnhubSync.openSettings")}
            </Link>
          </AlertDescription>
        </Alert>
      ) : null}

      {statusError ? (
        <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
          <ShieldCheckIcon />
          <AlertDescription className="break-all">
            {localizedError(statusError, t)}
          </AlertDescription>
        </Alert>
      ) : null}

      <Alert className="border-sky-500/30 bg-sky-500/5 text-sky-900 dark:text-sky-100 [&>svg]:text-sky-600 dark:[&>svg]:text-sky-300">
        <InfoIcon />
        <AlertDescription className="text-sky-900/80 dark:text-sky-100/80">
          {t("vulnhubSync.localOnlyNote")}
        </AlertDescription>
      </Alert>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard
          icon={CheckCircle2Icon}
          label={t("vulnhubSync.stat.submitted")}
          value={submittedCount}
          hint={t("vulnhubSync.stat.submittedHint")}
          loading={loading}
          tone="text-emerald-600 dark:text-emerald-400"
        />
        <StatCard
          icon={HistoryIcon}
          label={t("vulnhubSync.stat.records")}
          value={submissions.length}
          hint={t("vulnhubSync.stat.recordsHint")}
          loading={loading}
        />
        <StatCard
          icon={BugIcon}
          label={t("vulnhubSync.stat.localFindings")}
          value={localTotal === null ? EMPTY_VALUE : localTotal}
          loading={loading}
        />
        <StatCard
          icon={ShieldCheckIcon}
          label={t("vulnhubSync.stat.autoSubmit")}
          value={autoSubmit ? t("vulnhubSync.stat.autoOn") : t("vulnhubSync.stat.autoOff")}
          loading={loading || (!status && !statusError)}
          tone={autoSubmit ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"}
        />
      </div>

      {submissionsError ? (
        <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
          <TriangleAlertIcon />
          <AlertTitle>{t("vulnhubSync.stat.records")}</AlertTitle>
          <AlertDescription className="space-y-2">
            <p className="break-all">
              {t("vulnhubSync.loadFailed", { message: localizedError(submissionsError, t) })}
            </p>
            <Button type="button" size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
              <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} aria-hidden="true" />
              {t("vulnhubSync.retry")}
            </Button>
          </AlertDescription>
        </Alert>
      ) : null}

      <Tabs value={tab} onValueChange={(value) => setTab(value as SyncTab)} className="gap-4">
        <TabsList>
          <TabsTrigger value={SUBMITTED_TAB}>
            <CheckCircle2Icon aria-hidden="true" />
            {t("vulnhubSync.tabs.submitted")}
            <Badge variant="secondary" className="ml-1 h-5 px-1.5 text-[11px] tabular-nums">
              {submittedCount}
            </Badge>
          </TabsTrigger>
          <TabsTrigger value={RECORDS_TAB}>
            <HistoryIcon aria-hidden="true" />
            {t("vulnhubSync.tabs.records")}
            <Badge variant="secondary" className="ml-1 h-5 px-1.5 text-[11px] tabular-nums">
              {submissions.length}
            </Badge>
          </TabsTrigger>
          <TabsTrigger value={PROJECTS_TAB}>
            <ListChecksIcon aria-hidden="true" />
            {t("vulnhubSync.tabs.projects")}
          </TabsTrigger>
        </TabsList>

        {tab === PROJECTS_TAB ? (
          <VulnhubProjectsPanel />
        ) : tab === SUBMITTED_TAB ? (
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="border-b px-4 py-3 lg:px-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardDescription className="max-w-3xl leading-relaxed">
                  {t("vulnhubSync.submitted.description")}
                </CardDescription>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {t("vulnhubSync.count", { count: submitted.length })}
                </span>
              </div>
            </CardHeader>
            <CardContent className="px-0">
              {loading && submissions.length === 0 ? (
                <TableSkeleton label={t("vulnhubSync.tabs.submitted")} />
              ) : submitted.length === 0 ? (
                <EmptyState
                  icon={CheckCircle2Icon}
                  title={t("vulnhubSync.empty.submittedTitle")}
                  description={t("vulnhubSync.empty.submittedDescription")}
                  action={
                    <div className="flex flex-wrap items-center justify-center gap-2">
                      <Button asChild size="sm" variant="outline">
                        <Link href="/function/findings">
                          <SendIcon className="size-3.5" aria-hidden="true" />
                          {t("vulnhubSync.openFindings")}
                        </Link>
                      </Button>
                      {submissions.length > 0 ? (
                        <Button type="button" size="sm" variant="ghost" onClick={() => setTab(RECORDS_TAB)}>
                          {t("vulnhubSync.empty.viewRecords")}
                        </Button>
                      ) : null}
                    </div>
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <Table className="min-w-[960px]">
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-4 lg:pl-6">{t("vulnhubSync.column.finding")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.severity")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.platformCode")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.platformVulnId")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.verification")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.submittedAt")}</TableHead>
                        <TableHead className="pr-4 lg:pr-6">{t("vulnhubSync.column.actions")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {submitted.map((sub) => {
                        const severity = normalizeSeverity(sub.finding_severity);
                        const submittedAt = formatTimestamp(sub.submitted_at ?? sub.updated_at, locale);
                        const bulkJob = bulkJobId(sub);
                        return (
                          <TableRow key={sub.id}>
                            <TableCell className="max-w-[22rem] pl-4 lg:pl-6">
                              <div className="flex min-w-0 flex-col gap-0.5">
                                <Link
                                  href={`/function/findings/detail?id=${encodeURIComponent(String(sub.finding_id))}`}
                                  className="inline-flex max-w-full items-center gap-1 font-medium text-primary hover:underline"
                                  title={findingLabel(sub)}
                                >
                                  <span className="truncate">{findingLabel(sub)}</span>
                                  <ArrowUpRightIcon className="size-3 shrink-0" aria-hidden="true" />
                                </Link>
                                <span className="flex flex-wrap items-center gap-1.5 text-muted-foreground text-xs tabular-nums">
                                  #{sub.finding_id}
                                  {bulkJob ? (
                                    <Badge
                                      variant="outline"
                                      className="font-normal text-[10px]"
                                      title={t("vulnhubSync.bulkBadgeTitle", { jobId: bulkJob })}
                                    >
                                      {t("vulnhubSync.bulkBadge")}
                                    </Badge>
                                  ) : null}
                                </span>
                                {findingIsMissing(sub) ? (
                                  <span className="text-amber-700 text-xs dark:text-amber-400">
                                    {t("vulnhubSync.findingMissing", { id: sub.finding_id })}
                                  </span>
                                ) : null}
                              </div>
                            </TableCell>
                            <TableCell>
                              {severity ? (
                                <StatusBadge domain="severity" value={severity} dot />
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell>
                              {(sub.platform_code ?? "").trim() ? (
                                <span className="font-mono text-xs">{(sub.platform_code ?? "").trim()}</span>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell>
                              {(sub.platform_vuln_id ?? "").trim() ? (
                                <span
                                  className="block max-w-[15rem] truncate font-mono text-[11px] text-muted-foreground"
                                  title={(sub.platform_vuln_id ?? "").trim()}
                                >
                                  {(sub.platform_vuln_id ?? "").trim()}
                                </span>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell>
                              <Badge variant="outline" className="font-normal">
                                {(sub.verification ?? "").trim() || EMPTY_VALUE}
                              </Badge>
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-xs tabular-nums">
                              {submittedAt || <span className="text-muted-foreground">{EMPTY_VALUE}</span>}
                            </TableCell>
                            <TableCell className="pr-4 lg:pr-6">
                              <Button type="button" size="sm" variant="ghost" onClick={() => openState(sub)}>
                                <EyeIcon className="size-3.5" aria-hidden="true" />
                                {t("vulnhubSync.column.viewState")}
                              </Button>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        ) : (
          <Card className="gap-0 overflow-hidden py-0">
            <CardHeader className="border-b px-4 py-3 lg:px-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <CardDescription className="max-w-3xl leading-relaxed">
                  {t("vulnhubSync.records.description")}
                </CardDescription>
                <span className="text-muted-foreground text-xs tabular-nums">
                  {t("vulnhubSync.count", { count: submissions.length })}
                </span>
              </div>
            </CardHeader>
            <CardContent className="px-0">
              {loading && submissions.length === 0 ? (
                <TableSkeleton label={t("vulnhubSync.tabs.records")} />
              ) : submissions.length === 0 ? (
                <EmptyState
                  icon={HistoryIcon}
                  title={t("vulnhubSync.empty.recordsTitle")}
                  description={t("vulnhubSync.empty.recordsDescription")}
                  action={
                    <Button asChild size="sm" variant="outline">
                      <Link href="/function/findings">
                        <SendIcon className="size-3.5" aria-hidden="true" />
                        {t("vulnhubSync.openFindings")}
                      </Link>
                    </Button>
                  }
                />
              ) : (
                <div className="overflow-x-auto">
                  <Table className="min-w-[1040px]">
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-4 lg:pl-6">{t("vulnhubSync.column.finding")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.state")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.platformCode")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.attempts")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.lastError")}</TableHead>
                        <TableHead>{t("vulnhubSync.column.updatedAt")}</TableHead>
                        <TableHead className="pr-4 lg:pr-6">{t("vulnhubSync.column.actions")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {submissions.map((sub) => {
                        const updatedAt = formatTimestamp(sub.updated_at ?? sub.created_at, locale);
                        const errorCode = (sub.last_error_code ?? "").trim();
                        const errorMessage = (sub.last_error ?? "").trim();
                        return (
                          <TableRow key={sub.id}>
                            <TableCell className="max-w-[20rem] pl-4 lg:pl-6">
                              <div className="flex min-w-0 flex-col gap-0.5">
                                <Link
                                  href={`/function/findings/detail?id=${encodeURIComponent(String(sub.finding_id))}`}
                                  className="inline-flex max-w-full items-center gap-1 font-medium text-primary hover:underline"
                                  title={findingLabel(sub)}
                                >
                                  <span className="truncate">{findingLabel(sub)}</span>
                                  <ArrowUpRightIcon className="size-3 shrink-0" aria-hidden="true" />
                                </Link>
                                <span className="text-muted-foreground text-xs tabular-nums">#{sub.finding_id}</span>
                              </div>
                            </TableCell>
                            <TableCell>
                              <Badge
                                variant="outline"
                                className={cn("font-normal", vulnhubStateBadgeClass(sub.state))}
                                title={vulnhubStateLabel(sub.state, t)}
                              >
                                {vulnhubStateLabel(sub.state, t)}
                              </Badge>
                            </TableCell>
                            <TableCell>
                              {(sub.platform_code ?? "").trim() ? (
                                <span className="font-mono text-xs">{(sub.platform_code ?? "").trim()}</span>
                              ) : (sub.platform_vuln_id ?? "").trim() ? (
                                <span
                                  className="inline-flex items-center gap-1 text-muted-foreground text-xs"
                                  title={(sub.platform_vuln_id ?? "").trim()}
                                >
                                  <span className="max-w-[10rem] truncate font-mono">
                                    {(sub.platform_vuln_id ?? "").trim()}
                                  </span>
                                </span>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell className="tabular-nums">
                              {Number.isFinite(Number(sub.attempts)) ? Number(sub.attempts) : 0}
                            </TableCell>
                            <TableCell className="max-w-[22rem] min-w-[12rem] whitespace-normal">
                              {errorCode || errorMessage ? (
                                <div className="flex min-w-0 flex-col gap-0.5">
                                  {errorCode ? (
                                    <span className="break-all font-mono text-[11px] text-destructive">{errorCode}</span>
                                  ) : null}
                                  {errorMessage ? (
                                    <span
                                      className="line-clamp-2 break-words text-muted-foreground text-xs"
                                      title={errorMessage}
                                    >
                                      {errorMessage}
                                    </span>
                                  ) : null}
                                  {isVulnhubProjectAuthCode(errorCode) ? (
                                    <span className="break-words text-muted-foreground text-xs leading-relaxed">
                                      {t("error.vulnhubProjectAuthGuidance")}
                                    </span>
                                  ) : null}
                                </div>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell className="whitespace-nowrap text-xs tabular-nums">
                              {updatedAt || <span className="text-muted-foreground">{EMPTY_VALUE}</span>}
                            </TableCell>
                            <TableCell className="pr-4 lg:pr-6">
                              <Button type="button" size="sm" variant="ghost" onClick={() => openState(sub)}>
                                <EyeIcon className="size-3.5" aria-hidden="true" />
                                {t("vulnhubSync.column.viewState")}
                              </Button>
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        )}
      </Tabs>

      {lastLoadedAt ? (
        <p className="text-muted-foreground text-xs tabular-nums">
          {t("vulnhubSync.updatedAt", { time: formatTimestamp(lastLoadedAt, locale) })}
        </p>
      ) : null}

      <VulnhubFindingStateDialog
        open={stateTarget !== null}
        onOpenChange={(open) => {
          if (!open) setStateTarget(null);
        }}
        finding={stateTarget}
      />
    </div>
  );
}
