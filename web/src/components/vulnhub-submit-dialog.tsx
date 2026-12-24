"use client";
import * as React from "react";

import Link from "next/link";

import {
  CheckCircle2Icon,
  CircleAlertIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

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
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { ApiError, api } from "@/lib/api";
import type {
  Finding,
  VulnhubBulkItem,
  VulnhubBulkSubmitResult,
  VulnhubJob,
  VulnhubProject,
  VulnhubStatus,
  VulnhubSubmitResult,
} from "@/lib/types";
import { cn } from "@/lib/utils";

type SubmitMode = "sequential" | "bulk";

interface VulnhubMissingItem {
  key: string;
  label: string;
  hint: string;
}

interface VulnhubSubmitErrorInfo {
  message: string;
  code?: string;
  missing: VulnhubMissingItem[];
  warnings: string[];
  items: VulnhubBulkItem[];
  total?: number;
  sent?: number;
  skipped?: number;
  halted: boolean;
}

interface SequentialRow {
  id: number;
  finding: Finding;
  result?: VulnhubSubmitResult;
  error?: VulnhubSubmitErrorInfo;
}

interface VulnhubSubmitDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  findings: Finding[];
  onSubmitted?: () => void;
  initialProjectId?: string;
  /** Current task→project bindings from 峰巢同步 → 项目与任务. */
  taskProjects?: Record<string, string>;
  /** When true, the project is derived from the selected findings' tasks only. */
  requireTaskProject?: boolean;
}

type VulnhubJobResultRow = NonNullable<VulnhubJob["results"]>[number];

function readString(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function firstNonEmpty(...values: Array<string | undefined>): string {
  for (const value of values) {
    const text = (value ?? "").trim();
    if (text) return text;
  }
  return "";
}

function readNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string" && Boolean(item.trim()))
    : [];
}

function normalizeMissing(value: unknown): VulnhubMissingItem[] {
  if (!Array.isArray(value)) return [];
  const items: VulnhubMissingItem[] = [];
  for (const entry of value) {
    if (typeof entry === "string") {
      const text = entry.trim();
      if (text) items.push({ key: "", label: text, hint: "" });
      continue;
    }
    const record = asRecord(entry);
    const key = readString(record.key) || readString(record.field);
    const label = readString(record.label) || readString(record.field) || key;
    const hint = readString(record.hint) || readString(record.message);
    if (key || label || hint) items.push({ key, label, hint });
  }
  return items;
}

function asMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  if (typeof error === "string" && error.trim()) return error.trim();
  return fallback;
}

function toSubmitErrorInfo(error: unknown, fallbackMessage: string): VulnhubSubmitErrorInfo {
  const apiError = error instanceof ApiError ? error : null;
  const errorRecord = asRecord(error);
  const data = asRecord(apiError?.data ?? errorRecord.data);
  const code = readString(apiError?.code) || readString(errorRecord.code) || readString(data.code) || undefined;
  const message =
    readString(apiError?.message) ||
    (error instanceof Error ? readString(error.message) : "") ||
    readString(errorRecord.message) ||
    readString(error);
  return {
    message: message || fallbackMessage,
    code,
    missing: normalizeMissing(data.missing),
    warnings: stringList(data.warnings),
    items: Array.isArray(data.items) ? (data.items as VulnhubBulkItem[]) : [],
    total: readNumber(data.total),
    sent: readNumber(data.sent),
    skipped: readNumber(data.skipped),
    halted: data.halted === true || code === "ARTEX_KEY_REVOKED" || code === "VULNHUB_HALTED",
  };
}

function parseFindingId(value?: string): number | null {
  const raw = (value ?? "").trim();
  if (!raw) return null;
  const id = Number(raw);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

function findingDisplayName(finding: Finding): string {
  const name = (finding.name ?? "").trim();
  if (name) return name;
  const vulnclass = (finding.vulnclass ?? "").trim();
  if (vulnclass) return vulnclass;
  const id = finding.finding_id ?? finding.id;
  return id ? `#${id}` : "";
}

function projectOptionLabel(project: VulnhubProject): string {
  const name = (project.name ?? "").trim();
  const code = (project.code ?? "").trim();
  if (name && code && name !== code) return `${name} · ${code}`;
  return name || code || project.id;
}

function bulkItemStatusClass(status: string): string {
  switch (status) {
    case "queued":
      return "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
    case "skipped":
      return "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300";
    default:
      return "border-border bg-muted/40 text-muted-foreground";
  }
}

function MissingList({ items }: { items: VulnhubMissingItem[] }) {
  const { t } = useLiveTranslation();
  if (items.length === 0) return null;
  return (
    <div className="mt-1.5 space-y-1 text-xs">
      <p className="font-medium">{t("vulnhubAction.submit.missing")}</p>
      <ul className="list-disc space-y-0.5 pl-4">
        {items.map((item, index) => (
          <li key={`${item.key}-${index}`} className="break-words">
            <span>{item.label || item.key || t("vulnhubAction.submit.missingItemFallback")}</span>
            {item.key && item.key !== item.label ? (
              <code className="ml-1 rounded bg-muted px-1 py-0.5 font-mono text-[11px]">{item.key}</code>
            ) : null}
            {item.hint ? <span className="block text-muted-foreground">{item.hint}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function WarningsList({ warnings }: { warnings: string[] }) {
  const { t } = useLiveTranslation();
  if (warnings.length === 0) return null;
  return (
    <div className="mt-1.5 space-y-1 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-2 text-amber-900 text-xs dark:text-amber-100">
      <p className="flex items-center gap-1.5 font-medium">
        <TriangleAlertIcon className="size-3.5" aria-hidden="true" />
        {t("vulnhubAction.submit.warnings")}
      </p>
      <ul className="list-disc space-y-0.5 pl-4">
        {warnings.map((warning, index) => (
          <li key={index} className="break-words">
            {warning}
          </li>
        ))}
      </ul>
    </div>
  );
}

function BulkCounts({ total, sent, skipped }: { total?: number; sent?: number; skipped?: number }) {
  const { t } = useLiveTranslation();
  const cells = [
    total === undefined ? null : { label: t("vulnhubAction.bulk.total"), value: total },
    sent === undefined ? null : { label: t("vulnhubAction.bulk.sent"), value: sent },
    skipped === undefined ? null : { label: t("vulnhubAction.bulk.skipped"), value: skipped },
  ].filter((cell): cell is { label: string; value: number } => cell !== null);
  if (cells.length === 0) return null;
  return (
    <dl className="grid grid-cols-3 gap-2 rounded-md border bg-muted/20 px-3 py-2">
      {cells.map((cell) => (
        <div key={cell.label} className="min-w-0">
          <dt className="text-[11px] text-muted-foreground">{cell.label}</dt>
          <dd className="font-medium text-sm tabular-nums">{cell.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function BulkItemsList({ items }: { items: VulnhubBulkItem[] }) {
  const { t } = useLiveTranslation();
  if (items.length === 0) {
    return (
      <p className="rounded-md border border-dashed px-2.5 py-3 text-center text-muted-foreground text-xs">
        {t("vulnhubAction.bulk.itemsEmpty")}
      </p>
    );
  }
  return (
    <ul className="max-h-56 space-y-1.5 overflow-y-auto">
      {items.map((item, index) => {
        const order = typeof item.index === "number" ? item.index : index;
        const rawStatus = (item.status ?? "").trim();
        const status = rawStatus.toLowerCase();
        const statusLabel =
          status === "queued"
            ? t("vulnhubAction.bulk.itemStatusQueued")
            : status === "skipped"
              ? t("vulnhubAction.bulk.itemStatusSkipped")
              : rawStatus;
        const kindLabel =
          item.kind === "finding"
            ? t("vulnhubAction.bulk.itemKindFinding")
            : item.kind === "vuln"
              ? t("vulnhubAction.bulk.itemKindVuln")
              : (item.kind ?? "");
        const title =
          (item.title ?? "").trim() ||
          (item.external_id ?? "").trim() ||
          t("vulnhubAction.bulk.itemFallback", { index: order + 1 });
        return (
          <li
            key={`${item.finding_id ?? item.external_id ?? "item"}-${index}`}
            className="rounded-md border bg-muted/20 p-2 text-xs"
          >
            <div className="flex flex-wrap items-center gap-x-1.5 gap-y-1">
              <span className="min-w-0 flex-1 truncate font-medium" title={title}>
                {title}
              </span>
              {item.finding_id ? <code className="font-mono text-muted-foreground">#{item.finding_id}</code> : null}
              {kindLabel ? (
                <Badge variant="outline" className="font-normal text-[10px]">
                  {kindLabel}
                </Badge>
              ) : null}
              {statusLabel ? (
                <Badge variant="outline" className={cn("font-normal text-[10px]", bulkItemStatusClass(status))}>
                  {statusLabel}
                </Badge>
              ) : null}
            </div>
            {item.code || item.message ? (
              <p className="mt-1 break-all text-muted-foreground">
                {item.code ? <code className="mr-1.5 font-mono">{item.code}</code> : null}
                {item.message ?? ""}
              </p>
            ) : null}
            <MissingList items={normalizeMissing(item.missing)} />
            <WarningsList warnings={stringList(item.warnings)} />
          </li>
        );
      })}
    </ul>
  );
}

function JobResultsList({ results }: { results: VulnhubJobResultRow[] }) {
  const { t } = useLiveTranslation();
  return (
    <div className="mt-1.5 space-y-1">
      <p className="font-medium">{t("vulnhubAction.bulk.jobResultsTitle", { count: results.length })}</p>
      <ul className="max-h-40 space-y-1 overflow-y-auto">
        {results.map((result, index) => (
          <li
            key={`${result.externalId ?? result.id ?? "row"}-${index}`}
            className="flex flex-wrap items-center gap-x-2 gap-y-0.5 rounded border bg-background/60 px-2 py-1"
          >
            <span className="min-w-0 break-all">
              {result.externalId ||
                result.id ||
                t("vulnhubAction.bulk.jobResultFallback", { index: (result.index ?? index) + 1 })}
            </span>
            {result.code ? <code className="font-mono text-[11px] text-muted-foreground">{result.code}</code> : null}
            {result.dedup ? <span className="text-muted-foreground">{result.dedup}</span> : null}
            {result.error ? <span className="break-all text-destructive">{result.error}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function SubmitErrorAlert({ title, error }: { title: string; error: VulnhubSubmitErrorInfo }) {
  const { t } = useLiveTranslation();
  return (
    <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
      <CircleAlertIcon />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription className="space-y-2">
        <p className="break-all">{error.message}</p>
        {error.code ? (
          <p className="font-mono text-[11px]">{t("vulnhubAction.error.code", { code: error.code })}</p>
        ) : null}
        <MissingList items={error.missing} />
        <WarningsList warnings={error.warnings} />
        <BulkCounts total={error.total} sent={error.sent} skipped={error.skipped} />
        {error.items.length > 0 ? <BulkItemsList items={error.items} /> : null}
        {error.halted ? (
          <div className="space-y-2 rounded-md border border-destructive/30 bg-background/60 p-2.5 text-foreground">
            <p className="flex items-center gap-1.5 font-medium text-destructive">
              <ShieldAlertIcon className="size-3.5" aria-hidden="true" />
              {t("vulnhubAction.submit.haltTitle")}
            </p>
            <p className="text-xs leading-relaxed">{t("vulnhubAction.submit.haltHint")}</p>
            <Button type="button" asChild size="sm" variant="outline">
              <Link href="/system/settings#vulnhub">{t("vulnhubAction.action.settingsLink")}</Link>
            </Button>
          </div>
        ) : null}
      </AlertDescription>
    </Alert>
  );
}

function SingleSuccessCard({ result }: { result: VulnhubSubmitResult }) {
  const { t } = useLiveTranslation();
  const empty = t("vulnhubAction.action.none");
  const platformCode = (result.platform_code ?? result.submission?.platform_code ?? "").trim();
  const platformVulnId = (result.platform_vuln_id ?? result.submission?.platform_vuln_id ?? "").trim();
  const verification = (result.verification ?? result.submission?.verification ?? "").trim();
  const dedup = (result.dedup ?? "").trim();
  const warnings = stringList(result.warnings);
  return (
    <Alert className="border-emerald-500/40 bg-emerald-500/5 [&>svg]:text-emerald-600 dark:[&>svg]:text-emerald-300">
      <CheckCircle2Icon />
      <AlertTitle className="text-emerald-700 dark:text-emerald-300">
        {t("vulnhubAction.submit.successTitle")}
      </AlertTitle>
      <AlertDescription className="space-y-2">
        <dl className="grid gap-x-3 gap-y-1.5 text-foreground text-xs sm:grid-cols-[auto_minmax(0,1fr)]">
          <dt className="text-muted-foreground">{t("vulnhubAction.submit.platformCode")}</dt>
          <dd className="break-all font-mono">{platformCode || empty}</dd>
          <dt className="text-muted-foreground">{t("vulnhubAction.submit.platformVulnId")}</dt>
          <dd className="break-all font-mono">{platformVulnId || empty}</dd>
          <dt className="text-muted-foreground">{t("vulnhubAction.submit.idempotentLabel")}</dt>
          <dd>
            {result.idempotent ? t("vulnhubAction.submit.idempotentYes") : t("vulnhubAction.submit.idempotentNo")}
          </dd>
          {verification ? (
            <>
              <dt className="text-muted-foreground">{t("vulnhubAction.submit.verification")}</dt>
              <dd className="break-all">{verification}</dd>
            </>
          ) : null}
          {dedup ? (
            <>
              <dt className="text-muted-foreground">{t("vulnhubAction.submit.dedup")}</dt>
              <dd className="break-all font-mono">{dedup}</dd>
            </>
          ) : null}
        </dl>
        <WarningsList warnings={warnings} />
      </AlertDescription>
    </Alert>
  );
}

// Submits one finding, a sequential batch, or an async bulk job to VulnHub.
// Receipts and per-finding errors stay visible inside the dialog after each run.
export function VulnhubSubmitDialog({
  open,
  onOpenChange,
  findings,
  onSubmitted,
  initialProjectId,
  taskProjects,
  requireTaskProject = false,
}: VulnhubSubmitDialogProps) {
  const { t, liveT } = useLiveTranslation();
  const fieldId = React.useId();

  const [projects, setProjects] = React.useState<VulnhubProject[]>([]);
  const [status, setStatus] = React.useState<VulnhubStatus | null>(null);
  const [projectsError, setProjectsError] = React.useState<unknown>(null);
  const [statusError, setStatusError] = React.useState<unknown>(null);
  const [loading, setLoading] = React.useState(open);
  const [projectId, setProjectId] = React.useState("");
  const [mode, setMode] = React.useState<SubmitMode>("sequential");
  const [submitting, setSubmitting] = React.useState(false);
  const [singleResult, setSingleResult] = React.useState<VulnhubSubmitResult | null>(null);
  const [singleError, setSingleError] = React.useState<VulnhubSubmitErrorInfo | null>(null);
  const [sequentialRows, setSequentialRows] = React.useState<SequentialRow[]>([]);
  const [bulkResult, setBulkResult] = React.useState<VulnhubBulkSubmitResult | null>(null);
  const [bulkJob, setBulkJob] = React.useState<VulnhubJob | null>(null);
  const [bulkError, setBulkError] = React.useState<VulnhubSubmitErrorInfo | null>(null);
  const [bulkRefreshError, setBulkRefreshError] = React.useState<string | null>(null);
  const [bulkProjectId, setBulkProjectId] = React.useState("");
  const [refreshingJob, setRefreshingJob] = React.useState(false);
  const runRef = React.useRef(0);

  const findingsFingerprint = React.useMemo(
    () => findings.map((finding) => `${finding.finding_id ?? ""}:${finding.id ?? ""}`).join("|"),
    [findings],
  );
  const single = findings.length === 1;
  const multiple = findings.length > 1;
  const targets = React.useMemo(() => {
    const seen = new Set<number>();
    const list: Array<{ id: number; finding: Finding }> = [];
    for (const finding of findings) {
      const id = parseFindingId(finding.finding_id);
      if (id === null || seen.has(id)) continue;
      seen.add(id);
      list.push({ id, finding });
    }
    return list;
  }, [findings]);
  const numericIds = React.useMemo(() => targets.map((target) => target.id), [targets]);
  const missingIdCount = React.useMemo(
    () => findings.filter((finding) => parseFindingId(finding.finding_id) === null).length,
    [findings],
  );
  const singleTarget = single ? targets[0] : undefined;

  // Task ↔ project binding: every selected finding must belong to a task with
  // exactly one bound project, and one submission can only target one project.
  const taskProjectResolution = React.useMemo(() => {
    if (!requireTaskProject) return { projectId: "", issue: "" as "" | "unbound" | "mixed" };
    if (targets.length === 0) return { projectId: "", issue: "unbound" as const };
    let shared = "";
    for (const target of targets) {
      const taskId = target.finding.task_id;
      if (taskId === undefined || taskId === null) return { projectId: "", issue: "unbound" as const };
      const project = (taskProjects?.[String(taskId)] ?? "").trim();
      if (!project) return { projectId: "", issue: "unbound" as const };
      if (!shared) shared = project;
      else if (shared !== project) return { projectId: "", issue: "mixed" as const };
    }
    return { projectId: shared, issue: "" as "" | "unbound" | "mixed" };
  }, [requireTaskProject, targets, taskProjects]);

  // Default selection: task binding when required; otherwise caller override,
  // then the configured default project / only available project.
  React.useEffect(() => {
    void findingsFingerprint;
    if (!open) {
      runRef.current += 1;
      return;
    }
    const run = ++runRef.current;
    let cancelled = false;
    setProjects([]);
    setStatus(null);
    setProjectsError(null);
    setStatusError(null);
    setLoading(true);
    setProjectId("");
    setMode("sequential");
    setSubmitting(false);
    setSingleResult(null);
    setSingleError(null);
    setSequentialRows([]);
    setBulkResult(null);
    setBulkJob(null);
    setBulkError(null);
    setBulkRefreshError(null);
    setBulkProjectId("");
    setRefreshingJob(false);
    void (async () => {
      const [projectsRes, statusRes, syncRes] = await Promise.allSettled([
        api.vulnhubProjects(),
        api.vulnhubStatus(),
        api.vulnhubProjectSync(),
      ]);
      if (cancelled || runRef.current !== run) return;
      const loadedProjects = projectsRes.status === "fulfilled" ? projectsRes.value.items : [];
      const loadedStatus = statusRes.status === "fulfilled" ? statusRes.value : null;
      if (projectsRes.status === "fulfilled") {
        setProjects(loadedProjects);
        setProjectsError(null);
      } else {
        setProjectsError(projectsRes.reason);
      }
      if (statusRes.status === "fulfilled") {
        setStatus(loadedStatus);
        setStatusError(null);
      } else {
        setStatusError(statusRes.reason);
      }
      const preferred = requireTaskProject
        ? taskProjectResolution.projectId
        : (initialProjectId ?? "").trim() || (loadedStatus?.default_project_id ?? "").trim();
      if (preferred) {
        setProjectId(preferred);
      } else if (!requireTaskProject && loadedProjects.length === 1) {
        setProjectId(loadedProjects[0].id);
      } else if (!requireTaskProject && loadedStatus?.project_ids?.length === 1 && loadedStatus.project_ids[0]) {
        setProjectId(loadedStatus.project_ids[0]);
      }
      // Submission behavior is per project. Defaults: auto-submit on, bulk
      // submit on, timeout 30s (the old global bulk_async switch is ignored).
      const syncRules = syncRes.status === "fulfilled" ? syncRes.value : null;
      const rule = syncRules
        ? (syncRules.rules[preferred] ?? syncRules.defaults)
        : { auto_submit: true, bulk_async: true, timeout_seconds: 30 };
      setMode(rule.bulk_async ? "bulk" : "sequential");
      setLoading(false);
    })();
    return () => {
      cancelled = true;
    };
  }, [findingsFingerprint, initialProjectId, open, requireTaskProject, taskProjectResolution.projectId]);

  const fallbackProjectIds = React.useMemo(() => {
    const ids: string[] = [];
    const add = (value?: string) => {
      const id = (value ?? "").trim();
      if (id && !ids.includes(id)) ids.push(id);
    };
    add(initialProjectId);
    add(taskProjectResolution.projectId);
    if (!requireTaskProject) add(status?.default_project_id);
    return ids;
  }, [initialProjectId, requireTaskProject, status?.default_project_id, taskProjectResolution.projectId]);

  const projectOptions = React.useMemo(() => {
    const items: Array<{ id: string; label: string; fallback: boolean }> = projects.map((project) => ({
      id: project.id,
      label: projectOptionLabel(project),
      fallback: false,
    }));
    for (const id of fallbackProjectIds) {
      if (!items.some((item) => item.id === id)) items.push({ id, label: "", fallback: true });
    }
    return items;
  }, [fallbackProjectIds, projects]);

  // The dialog loads the platform's current authorized projects. A task
  // binding may point at a project whose key authorization was revoked: keep
  // the binding, but pause pushing until authorization is restored.
  const taskProjectRevoked =
    requireTaskProject &&
    !loading &&
    !projectsError &&
    Boolean(taskProjectResolution.projectId) &&
    !projects.some((project) => project.id === taskProjectResolution.projectId);
  const taskProjectBlocked =
    requireTaskProject && (taskProjectResolution.issue !== "" || taskProjectRevoked);
  const canSubmit =
    !loading &&
    !submitting &&
    Boolean(projectId) &&
    !taskProjectBlocked &&
    targets.length > 0 &&
    findings.length > 0;
  const sequentialOk = sequentialRows.filter((row) => row.result).length;
  const sequentialFailed = sequentialRows.filter((row) => row.error).length;
  const bulkJobId = firstNonEmpty(bulkJob?.jobId, bulkResult?.jobId, bulkResult?.job_id, bulkResult?.job?.jobId);
  const bulkJobStatus = firstNonEmpty(bulkJob?.status, bulkResult?.status);
  const bulkBatchKey = firstNonEmpty(bulkResult?.batch_key, bulkResult?.job?.batchKey);
  const bulkJobResults = bulkJob?.results ?? [];

  function clearRunResults() {
    setSingleResult(null);
    setSingleError(null);
    setSequentialRows([]);
    setBulkResult(null);
    setBulkJob(null);
    setBulkError(null);
    setBulkRefreshError(null);
    setRefreshingJob(false);
  }

  function changeMode(next: SubmitMode) {
    if (submitting || loading) return;
    setMode(next);
    clearRunResults();
  }

  function handleOpenChange(next: boolean) {
    if (!next && submitting) return;
    onOpenChange(next);
  }

  async function submitSingle() {
    if (submitting || loading || !projectId || !singleTarget) return;
    const run = runRef.current;
    setSubmitting(true);
    setSingleResult(null);
    setSingleError(null);
    let succeeded = false;
    try {
      const result = await api.submitFindingToVulnhub(singleTarget.id, projectId);
      if (runRef.current !== run) return;
      setSingleResult(result);
      succeeded = true;
      toast.success(liveT("vulnhubAction.submit.successToast"));
    } catch (error) {
      if (runRef.current !== run) return;
      const info = toSubmitErrorInfo(error, liveT("vulnhubAction.error.unknown"));
      setSingleError(info);
      toast.error(liveT("vulnhubAction.submit.errorToast", { message: info.message }));
    } finally {
      if (runRef.current === run) setSubmitting(false);
    }
    if (succeeded && runRef.current === run) onSubmitted?.();
  }

  async function submitSequential() {
    if (submitting || loading || !projectId || targets.length === 0) return;
    const run = runRef.current;
    setSubmitting(true);
    setSingleResult(null);
    setSingleError(null);
    setSequentialRows([]);
    setBulkResult(null);
    setBulkJob(null);
    setBulkError(null);
    setBulkRefreshError(null);
    const rows: SequentialRow[] = [];
    let okCount = 0;
    let failedCount = 0;
    try {
      for (const target of targets) {
        if (runRef.current !== run) break;
        try {
          const result = await api.submitFindingToVulnhub(target.id, projectId);
          if (runRef.current !== run) break;
          rows.push({ id: target.id, finding: target.finding, result });
          okCount += 1;
        } catch (error) {
          if (runRef.current !== run) break;
          rows.push({
            id: target.id,
            finding: target.finding,
            error: toSubmitErrorInfo(error, liveT("vulnhubAction.error.unknown")),
          });
          failedCount += 1;
        }
        setSequentialRows([...rows]);
      }
    } finally {
      if (runRef.current === run) setSubmitting(false);
    }
    if (runRef.current !== run) return;
    if (okCount > 0) onSubmitted?.();
    if (okCount > 0 && failedCount === 0) {
      toast.success(liveT("vulnhubAction.submit.resultOkToast", { count: okCount }));
    } else if (okCount > 0) {
      toast.warning(liveT("vulnhubAction.submit.resultPartialToast", { ok: okCount, failed: failedCount }));
    } else if (failedCount > 0) {
      toast.error(liveT("vulnhubAction.submit.resultAllFailedToast", { failed: failedCount }));
    }
  }

  async function submitBulk() {
    if (submitting || loading || !projectId || numericIds.length === 0) return;
    const run = runRef.current;
    const targetProjectId = projectId;
    setSubmitting(true);
    setSingleResult(null);
    setSingleError(null);
    setSequentialRows([]);
    setBulkResult(null);
    setBulkJob(null);
    setBulkError(null);
    setBulkRefreshError(null);
    setBulkProjectId(targetProjectId);
    let succeeded = false;
    try {
      const result = await api.bulkVulnhubSubmit({ projectId: targetProjectId, findingIds: numericIds });
      if (runRef.current !== run) return;
      setBulkResult(result);
      setBulkJob(result.job ?? null);
      succeeded = true;
      toast.success(liveT("vulnhubAction.bulk.jobStartedToast"));
    } catch (error) {
      if (runRef.current !== run) return;
      const info = toSubmitErrorInfo(error, liveT("vulnhubAction.error.unknown"));
      setBulkError(info);
      toast.error(liveT("vulnhubAction.bulk.errorToast", { message: info.message }));
    } finally {
      if (runRef.current === run) setSubmitting(false);
    }
    if (succeeded && runRef.current === run) onSubmitted?.();
  }

  async function refreshBulkJob() {
    if (refreshingJob || submitting) return;
    const jobId = firstNonEmpty(bulkJob?.jobId, bulkResult?.jobId, bulkResult?.job_id, bulkResult?.job?.jobId);
    if (!jobId) {
      setBulkRefreshError(liveT("vulnhubAction.bulk.noJobId"));
      return;
    }
    const run = runRef.current;
    setRefreshingJob(true);
    setBulkRefreshError(null);
    try {
      const result = await api.vulnhubJob(jobId, bulkProjectId || projectId || undefined);
      if (runRef.current !== run) return;
      const nextJob: VulnhubJob = result.job ?? {
        jobId: result.jobId ?? result.job_id ?? jobId,
        status: result.status,
      };
      setBulkJob(nextJob);
      toast.success(liveT("vulnhubAction.bulk.jobRefreshedToast"));
    } catch (error) {
      if (runRef.current !== run) return;
      const message = toSubmitErrorInfo(error, liveT("vulnhubAction.error.unknown")).message;
      setBulkRefreshError(liveT("vulnhubAction.bulk.refreshJobFailed", { message }));
    } finally {
      if (runRef.current === run) setRefreshingJob(false);
    }
  }

  function handleSubmit() {
    if (!canSubmit) return;
    if (single) {
      void submitSingle();
      return;
    }
    if (mode === "bulk") {
      void submitBulk();
      return;
    }
    void submitSequential();
  }

  const submitButtonLabel = submitting
    ? t("vulnhubAction.submit.submitting")
    : single
      ? t("vulnhubAction.submit.action")
      : mode === "bulk"
        ? t("vulnhubAction.submit.actionBulk")
        : t("vulnhubAction.submit.actionSequential");

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent
        className="sm:max-w-lg"
        showCloseButton={!submitting}
        aria-busy={submitting || loading || undefined}
      >
        <DialogHeader>
          <DialogTitle>{t("vulnhubAction.submit.title")}</DialogTitle>
          <DialogDescription>
            {single
              ? t("vulnhubAction.submit.descriptionSingle")
              : t("vulnhubAction.submit.descriptionMultiple", { count: findings.length })}
          </DialogDescription>
        </DialogHeader>

        <FieldGroup className="gap-4">
          {loading ? (
            <p className="flex items-center gap-2 text-muted-foreground text-xs" role="status">
              <Spinner className="size-3.5" />
              {t("vulnhubAction.submit.loading")}
            </p>
          ) : null}

          {status && !status.configured ? (
            <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
              <CircleAlertIcon />
              <AlertDescription className="space-y-2">
                <p>{t("vulnhubAction.submit.unconfigured")}</p>
                <Button type="button" size="sm" variant="outline" asChild>
                  <Link href="/system/settings#vulnhub">{t("vulnhubAction.action.settingsLink")}</Link>
                </Button>
              </AlertDescription>
            </Alert>
          ) : null}

          {projectsError ? (
            <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
              <CircleAlertIcon />
              <AlertTitle>{t("vulnhubAction.submit.projectLoadFailedTitle")}</AlertTitle>
              <AlertDescription className="space-y-1.5">
                <p className="break-all">
                  {t("vulnhubAction.submit.projectLoadFailed", {
                    message: asMessage(projectsError, t("vulnhubAction.error.unknown")),
                  })}
                </p>
                {projectOptions.length > 0 ? <p>{t("vulnhubAction.submit.projectFallbackHint")}</p> : null}
              </AlertDescription>
            </Alert>
          ) : null}

          {statusError ? (
            <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 [&>svg]:text-amber-600 dark:text-amber-100 dark:[&>svg]:text-amber-300">
              <TriangleAlertIcon />
              <AlertDescription className="text-amber-900/80 dark:text-amber-100/80">
                {t("vulnhubAction.submit.statusLoadFailed", {
                  message: asMessage(statusError, t("vulnhubAction.error.unknown")),
                })}
              </AlertDescription>
            </Alert>
          ) : null}

          {!loading && !projectsError && projectOptions.length === 0 && !(status && !status.configured) ? (
            <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 [&>svg]:text-amber-600 dark:text-amber-100 dark:[&>svg]:text-amber-300">
              <TriangleAlertIcon />
              <AlertDescription className="text-amber-900/80 dark:text-amber-100/80">
                {t("vulnhubAction.submit.noProjects")}
              </AlertDescription>
            </Alert>
          ) : null}

          {!loading && findings.length > 0 && targets.length === 0 ? (
            <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
              <CircleAlertIcon />
              <AlertDescription>{t("vulnhubAction.submit.noNumericIds")}</AlertDescription>
            </Alert>
          ) : null}

          {!loading && targets.length > 0 && missingIdCount > 0 ? (
            <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 [&>svg]:text-amber-600 dark:text-amber-100 dark:[&>svg]:text-amber-300">
              <TriangleAlertIcon />
              <AlertDescription className="text-amber-900/80 dark:text-amber-100/80">
                {t("vulnhubAction.submit.nonNumericSkipped", { count: missingIdCount })}
              </AlertDescription>
            </Alert>
          ) : null}

          <Field>
            <FieldLabel>{t("vulnhubAction.submit.findingsTitle", { count: findings.length })}</FieldLabel>
            <ul className="max-h-36 space-y-1 overflow-y-auto rounded-md border bg-muted/20 px-2.5 py-2 text-sm">
              {findings.map((finding, index) => {
                const label = findingDisplayName(finding);
                return (
                  <li key={finding.finding_id ?? `${finding.id}:${index}`} className="flex min-w-0 items-center gap-2">
                    <span className="min-w-0 flex-1 truncate" title={label}>
                      {label}
                    </span>
                    {finding.finding_id && label !== `#${finding.finding_id}` ? (
                      <code className="shrink-0 font-mono text-[11px] text-muted-foreground">
                        #{finding.finding_id}
                      </code>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          </Field>

          <Field>
            <FieldLabel htmlFor={`${fieldId}-project`}>
              {requireTaskProject
                ? t("vulnhubAction.submit.taskProjectLabel")
                : t("vulnhubAction.submit.projectLabel")}
            </FieldLabel>
            <Select
              value={projectId}
              onValueChange={setProjectId}
              disabled={loading || submitting || requireTaskProject}
            >
              <SelectTrigger
                id={`${fieldId}-project`}
                className="w-full"
                aria-required="true"
                aria-invalid={!loading && !projectId && projectOptions.length > 0 ? true : undefined}
              >
                <SelectValue placeholder={t("vulnhubAction.submit.projectPlaceholder")} />
              </SelectTrigger>
              <SelectContent>
                {projectOptions.map((option) => (
                  <SelectItem key={option.id} value={option.id}>
                    {option.fallback
                      ? t("vulnhubAction.submit.projectFallbackOption", { id: option.id })
                      : option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {requireTaskProject ? (
              taskProjectBlocked ? (
                <Alert variant="destructive" className="border-destructive/40 bg-destructive/5 px-2.5 py-2">
                  <TriangleAlertIcon className="size-4" />
                  <AlertDescription className="space-y-1 text-xs leading-relaxed">
                    <p>
                      {taskProjectResolution.issue === "mixed"
                        ? t("vulnhubAction.submit.taskProjectMixed")
                        : taskProjectResolution.issue === "unbound"
                          ? t("vulnhubAction.submit.taskProjectUnbound")
                          : t("vulnhubAction.submit.taskProjectRevoked")}
                    </p>
                    <Link
                      href="/function/vulnhub#projects"
                      className="inline-flex items-center gap-1 font-medium underline underline-offset-2"
                    >
                      {taskProjectRevoked
                        ? t("vulnhubAction.submit.taskProjectReviewAction")
                        : t("vulnhubAction.submit.taskProjectBindAction")}
                    </Link>
                  </AlertDescription>
                </Alert>
              ) : (
                <FieldDescription>{t("vulnhubAction.submit.taskProjectHint")}</FieldDescription>
              )
            ) : !loading && !projectId && projectOptions.length > 0 ? (
              <FieldDescription>{t("vulnhubAction.submit.projectRequired")}</FieldDescription>
            ) : null}
          </Field>

          {multiple ? (
            <Field>
              <FieldLabel>{t("vulnhubAction.submit.modeLabel")}</FieldLabel>
              <RadioGroup
                value={mode}
                onValueChange={(value) => changeMode(value as SubmitMode)}
                disabled={loading || submitting}
              >
                <label
                  htmlFor={`${fieldId}-mode-sequential`}
                  className={cn(
                    "flex cursor-pointer items-start gap-2 rounded-md border p-2.5 text-sm",
                    mode === "sequential" ? "border-primary/50 bg-primary/5" : "border-border",
                    (loading || submitting) && "cursor-not-allowed opacity-60",
                  )}
                >
                  <RadioGroupItem id={`${fieldId}-mode-sequential`} value="sequential" className="mt-0.5" />
                  <span className="min-w-0">
                    <span className="block font-medium">{t("vulnhubAction.submit.modeSequential")}</span>
                    <span className="block text-muted-foreground text-xs">
                      {t("vulnhubAction.submit.modeSequentialHint")}
                    </span>
                  </span>
                </label>
                <label
                  htmlFor={`${fieldId}-mode-bulk`}
                  className={cn(
                    "flex cursor-pointer items-start gap-2 rounded-md border p-2.5 text-sm",
                    mode === "bulk" ? "border-primary/50 bg-primary/5" : "border-border",
                    (loading || submitting) && "cursor-not-allowed opacity-60",
                  )}
                >
                  <RadioGroupItem id={`${fieldId}-mode-bulk`} value="bulk" className="mt-0.5" />
                  <span className="min-w-0">
                    <span className="block font-medium">{t("vulnhubAction.submit.modeBulk")}</span>
                    <span className="block text-muted-foreground text-xs">
                      {t("vulnhubAction.submit.modeBulkHint")}
                    </span>
                  </span>
                </label>
              </RadioGroup>
              {mode === "bulk" ? (
                <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 [&>svg]:text-amber-600 dark:text-amber-100 dark:[&>svg]:text-amber-300">
                  <TriangleAlertIcon />
                  <AlertDescription className="text-amber-900/80 dark:text-amber-100/80">
                    {t("vulnhubAction.submit.bulkNotRecorded")}
                  </AlertDescription>
                </Alert>
              ) : null}
            </Field>
          ) : null}

          {single ? (
            <>
              {singleError ? (
                <SubmitErrorAlert title={t("vulnhubAction.submit.errorTitle")} error={singleError} />
              ) : null}
              {singleResult ? <SingleSuccessCard result={singleResult} /> : null}
            </>
          ) : (
            <>
              {sequentialRows.length > 0 || (submitting && mode === "sequential") ? (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-sm">{t("vulnhubAction.submit.resultsTitle")}</span>
                    {submitting && mode === "sequential" ? (
                      <span className="flex items-center gap-1.5 text-muted-foreground text-xs">
                        <Spinner className="size-3.5" />
                        {t("vulnhubAction.submit.progress", {
                          done: sequentialRows.length,
                          total: targets.length,
                        })}
                      </span>
                    ) : sequentialRows.length > 0 ? (
                      <span className="text-muted-foreground text-xs">
                        {t("vulnhubAction.submit.resultsSummary", {
                          ok: sequentialOk,
                          failed: sequentialFailed,
                        })}
                      </span>
                    ) : null}
                  </div>
                  <ul className="max-h-64 space-y-2 overflow-y-auto">
                    {sequentialRows.map((row) => {
                      const platformCode = (
                        row.result?.platform_code ??
                        row.result?.submission?.platform_code ??
                        ""
                      ).trim();
                      const platformVulnId = (
                        row.result?.platform_vuln_id ??
                        row.result?.submission?.platform_vuln_id ??
                        ""
                      ).trim();
                      return (
                        <li key={row.id} className="rounded-md border p-2.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className="min-w-0 flex-1 truncate font-medium text-sm"
                              title={findingDisplayName(row.finding)}
                            >
                              {findingDisplayName(row.finding)}
                            </span>
                            <code className="font-mono text-[11px] text-muted-foreground">#{row.id}</code>
                            {row.result ? (
                              <Badge
                                variant="outline"
                                className="border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                              >
                                {t("vulnhubAction.submit.resultOk")}
                              </Badge>
                            ) : (
                              <Badge variant="destructive">{t("vulnhubAction.submit.resultFailed")}</Badge>
                            )}
                          </div>
                          {row.result ? (
                            <div className="mt-1.5 space-y-1 text-xs">
                              <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-muted-foreground">
                                {platformCode ? (
                                  <span>
                                    {t("vulnhubAction.submit.platformCode")}:
                                    <code className="ml-1 font-mono text-foreground">{platformCode}</code>
                                  </span>
                                ) : null}
                                {platformVulnId ? (
                                  <span>
                                    {t("vulnhubAction.submit.platformVulnId")}:
                                    <code className="ml-1 font-mono text-foreground">{platformVulnId}</code>
                                  </span>
                                ) : null}
                                {row.result.idempotent ? <span>{t("vulnhubAction.submit.idempotentYes")}</span> : null}
                              </div>
                              <WarningsList warnings={stringList(row.result.warnings)} />
                            </div>
                          ) : row.error ? (
                            <div className="mt-1.5">
                              <SubmitErrorAlert title={t("vulnhubAction.submit.errorTitle")} error={row.error} />
                            </div>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ) : null}

              {mode === "bulk" && (bulkResult || bulkError || submitting) ? (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium text-sm">{t("vulnhubAction.bulk.title")}</span>
                    {bulkResult ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => void refreshBulkJob()}
                        disabled={refreshingJob || submitting}
                      >
                        <RefreshCwIcon className={cn(refreshingJob && "animate-spin")} />
                        {refreshingJob ? t("vulnhubAction.bulk.refreshingJob") : t("vulnhubAction.bulk.refreshJob")}
                      </Button>
                    ) : null}
                  </div>
                  {submitting && !bulkResult && !bulkError ? (
                    <p className="flex items-center gap-2 text-muted-foreground text-xs" role="status">
                      <Spinner className="size-3.5" />
                      {t("vulnhubAction.submit.submitting")}
                    </p>
                  ) : null}
                  {bulkError ? <SubmitErrorAlert title={t("vulnhubAction.bulk.errorTitle")} error={bulkError} /> : null}
                  {bulkResult ? (
                    <>
                      <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 rounded-md border bg-muted/20 px-3 py-2 text-xs">
                        <div className="min-w-0">
                          <dt className="text-muted-foreground">{t("vulnhubAction.bulk.jobId")}</dt>
                          <dd className="break-all font-mono">{bulkJobId || t("vulnhubAction.action.none")}</dd>
                        </div>
                        <div className="min-w-0">
                          <dt className="text-muted-foreground">{t("vulnhubAction.bulk.status")}</dt>
                          <dd className="break-all font-medium">{bulkJobStatus || t("vulnhubAction.action.none")}</dd>
                        </div>
                        {bulkBatchKey ? (
                          <div className="min-w-0 sm:col-span-2">
                            <dt className="text-muted-foreground">{t("vulnhubAction.bulk.batchKey")}</dt>
                            <dd className="break-all font-mono">{bulkBatchKey}</dd>
                          </div>
                        ) : null}
                      </dl>
                      <BulkCounts total={bulkResult.total} sent={bulkResult.sent} skipped={bulkResult.skipped} />
                      <WarningsList warnings={stringList(bulkResult.warnings)} />
                      <div className="space-y-1.5">
                        <p className="text-xs font-medium">
                          {t("vulnhubAction.bulk.itemsTitle", { count: bulkResult.items?.length ?? 0 })}
                        </p>
                        <BulkItemsList items={bulkResult.items ?? []} />
                      </div>
                      {bulkJob ? (
                        <div className="space-y-1 text-xs">
                          {bulkJob.stage ? (
                            <p>
                              {t("vulnhubAction.bulk.stage")}: {bulkJob.stage}
                            </p>
                          ) : null}
                          {typeof bulkJob.received === "number" ? (
                            <p>
                              {t("vulnhubAction.bulk.received")}: {bulkJob.received}
                            </p>
                          ) : null}
                          {bulkJob.error ? (
                            <p className="break-all text-destructive">
                              {t("vulnhubAction.bulk.jobError", { message: bulkJob.error })}
                            </p>
                          ) : null}
                          {bulkJobResults.length > 0 ? <JobResultsList results={bulkJobResults} /> : null}
                        </div>
                      ) : null}
                      {bulkRefreshError ? (
                        <p role="alert" className="break-all text-destructive text-xs">
                          {bulkRefreshError}
                        </p>
                      ) : null}
                      {!bulkJobId && !bulkRefreshError ? (
                        <p className="text-muted-foreground text-xs">{t("vulnhubAction.bulk.noJobId")}</p>
                      ) : null}
                    </>
                  ) : null}
                </div>
              ) : null}
            </>
          )}
        </FieldGroup>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => handleOpenChange(false)} disabled={submitting}>
            {t("vulnhubAction.action.close")}
          </Button>
          <Button type="button" onClick={handleSubmit} disabled={!canSubmit}>
            {submitting ? <Spinner data-icon="inline-start" /> : <SendIcon data-icon="inline-start" />}
            {submitButtonLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
