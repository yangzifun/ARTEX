"use client";

import * as React from "react";

import {
  CircleAlertIcon,
  FileTextIcon,
  ImageIcon,
  PaperclipIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
} from "lucide-react";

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
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { VulnhubProject, VulnhubVulnDetailResult, VulnhubVulnSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

import { FlowStateBadge, SeverityBadge, VulnStatusBadge } from "./vulnhub-badges";

interface VulnDetailDialogProps {
  target: VulnhubVulnSummary;
  projects?: VulnhubProject[];
  onClose: () => void;
}

const EMPTY_VALUE = "—";

/** Fields rendered explicitly in the overview; everything else lands in the collapsible raw section. */
const KNOWN_VULN_KEYS = new Set([
  "id",
  "code",
  "title",
  "severity",
  "status",
  "flowState",
  "vulnType",
  "location",
  "externalId",
  "project",
  "projectId",
  "dedup",
  "idempotent",
]);

function textValue(value: unknown): string {
  if (typeof value === "string") return value.trim();
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return "";
}

function recordOf(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function numberOf(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return null;
}

/** Human-readable byte size; units are locale-neutral symbols. */
function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}

function EmptyValue() {
  return <span className="text-muted-foreground">{EMPTY_VALUE}</span>;
}

function DetailField({ label, children, className }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("min-w-0 space-y-1", className)}>
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="break-words text-sm">{children}</dd>
    </div>
  );
}

function DetailLoading({ label }: { label: string }) {
  return (
    <div className="flex min-h-36 items-center justify-center gap-2 text-muted-foreground text-sm" role="status">
      <Spinner />
      <span>{label}</span>
    </div>
  );
}

export function VulnDetailDialog({ target, projects = [], onClose }: VulnDetailDialogProps) {
  const { t } = useLiveTranslation();
  const vulnId = target.id;

  const [detail, setDetail] = React.useState<VulnhubVulnDetailResult | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(true);
  const [detailError, setDetailError] = React.useState<unknown>(null);
  const [detailReload, setDetailReload] = React.useState(0);

  const [evidenceItems, setEvidenceItems] = React.useState<Array<Record<string, unknown>>>([]);
  const [evidenceTotal, setEvidenceTotal] = React.useState(0);
  const [evidenceLoading, setEvidenceLoading] = React.useState(true);
  const [evidenceError, setEvidenceError] = React.useState<unknown>(null);
  const [evidenceReload, setEvidenceReload] = React.useState(0);

  // Detail and evidence are independent requests: one failing must not hide the other.
  React.useEffect(() => {
    void detailReload; // Retry trigger.
    if (!vulnId) {
      setDetailLoading(false);
      return;
    }
    let alive = true;
    setDetailLoading(true);
    setDetailError(null);
    api
      .vulnhubVuln(vulnId)
      .then((result) => {
        if (!alive) return;
        setDetail(result);
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setDetailError(error);
      })
      .finally(() => {
        if (alive) setDetailLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [vulnId, detailReload]);

  React.useEffect(() => {
    void evidenceReload; // Retry trigger.
    if (!vulnId) {
      setEvidenceLoading(false);
      return;
    }
    let alive = true;
    setEvidenceLoading(true);
    setEvidenceError(null);
    api
      .vulnhubVulnEvidences(vulnId)
      .then((result) => {
        if (!alive) return;
        const items = Array.isArray(result?.items) ? result.items : [];
        setEvidenceItems(items);
        const total = Number(result?.total);
        setEvidenceTotal(Number.isFinite(total) ? total : items.length);
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setEvidenceError(error);
      })
      .finally(() => {
        if (alive) setEvidenceLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [vulnId, evidenceReload]);

  const detailVuln = detail?.vuln;
  const headerVuln = detailVuln ?? target;

  const code = textValue(headerVuln.code) || vulnId;
  const title = textValue(headerVuln.title);
  const severity = textValue(headerVuln.severity);
  const status = textValue(headerVuln.status);
  const flowState = textValue(headerVuln.flowState);
  const vulnType = textValue(headerVuln.vulnType);
  const location = textValue(headerVuln.location);
  const externalId = textValue(headerVuln.externalId);
  const dedup = textValue(headerVuln.dedup);
  const idempotent = typeof headerVuln.idempotent === "boolean" ? headerVuln.idempotent : null;

  const project = recordOf(detailVuln?.project);
  const projectIdValue =
    textValue(project?.id) ||
    textValue(detailVuln?.projectId) ||
    textValue(detail?.project_id) ||
    textValue(target.projectId);
  const knownProject = projectIdValue ? projects.find((item) => item.id === projectIdValue) : undefined;
  const projectName = textValue(project?.name) || textValue(knownProject?.name);
  const projectCode = textValue(project?.code) || textValue(knownProject?.code);
  const projectVerified = typeof detail?.project_verified === "boolean" ? detail.project_verified : null;

  const dialogTitle = [code, title].filter(Boolean).join(" · ") || t("vulnhubPage.detail.title");

  const extraEntries = React.useMemo<Array<[string, unknown]>>(() => {
    if (!detailVuln) return [];
    return Object.entries(detailVuln).filter(([key, value]) => {
      if (KNOWN_VULN_KEYS.has(key)) return false;
      if (value === null || value === undefined || value === "") return false;
      if (Array.isArray(value) && value.length === 0) return false;
      if (typeof value === "object" && !Array.isArray(value) && Object.keys(value as object).length === 0) {
        return false;
      }
      return true;
    });
  }, [detailVuln]);

  const evidenceCount = evidenceItems.length;
  const showEvidenceTotal = !evidenceLoading && !evidenceError && evidenceCount > 0;

  return (
    <Dialog
      open
      onOpenChange={(nextOpen) => {
        if (!nextOpen) onClose();
      }}
    >
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="pr-8 text-base leading-snug break-words">{dialogTitle}</DialogTitle>
          <DialogDescription className="sr-only">{t("vulnhubPage.detail.description")}</DialogDescription>
          <div className="flex flex-wrap items-center gap-2 pt-1">
            {severity ? <SeverityBadge value={severity} /> : null}
            {status ? <VulnStatusBadge value={status} /> : null}
            {flowState ? <FlowStateBadge value={flowState} /> : null}
          </div>
        </DialogHeader>

        {detailLoading && !detail ? (
          <DetailLoading label={t("vulnhubPage.detail.loading")} />
        ) : detailError ? (
          <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
            <CircleAlertIcon />
            <AlertTitle>{t("vulnhubPage.detail.loadFailedTitle")}</AlertTitle>
            <AlertDescription className="space-y-2">
              <p className="break-all">
                {t("vulnhubPage.detail.loadFailedDescription", { message: localizedError(detailError, t) })}
              </p>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setDetailReload((count) => count + 1)}
                disabled={detailLoading}
              >
                <RefreshCwIcon />
                {t("vulnhubPage.actions.retry")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : detail ? (
          <section className="space-y-3">
            <h3 className="font-medium text-sm">{t("vulnhubPage.detail.section.overview")}</h3>
            <dl className="grid gap-x-6 gap-y-3 rounded-lg border bg-muted/20 p-3 sm:grid-cols-2">
              <DetailField label={t("vulnhubPage.detail.field.code")}>
                {code ? <span className="break-all font-mono text-xs">{code}</span> : <EmptyValue />}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.title")} className="sm:col-span-2">
                {title || <EmptyValue />}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.severity")}>
                <SeverityBadge value={severity} />
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.status")}>
                <VulnStatusBadge value={status} />
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.flowState")}>
                <FlowStateBadge value={flowState} />
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.vulnType")}>{vulnType || <EmptyValue />}</DetailField>
              <DetailField label={t("vulnhubPage.detail.field.location")} className="sm:col-span-2">
                {location ? <span className="break-all font-mono text-xs">{location}</span> : <EmptyValue />}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.externalId")}>
                {externalId ? <span className="break-all font-mono text-xs">{externalId}</span> : <EmptyValue />}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.projectName")}>
                {projectName || <EmptyValue />}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.projectCode")}>
                {projectCode ? <span className="font-mono text-xs">{projectCode}</span> : <EmptyValue />}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.projectId")}>
                {projectIdValue ? (
                  <span className="break-all font-mono text-xs">{projectIdValue}</span>
                ) : (
                  <EmptyValue />
                )}
              </DetailField>
              <DetailField label={t("vulnhubPage.detail.field.projectVerified")}>
                {projectVerified === null ? (
                  <EmptyValue />
                ) : (
                  <Badge
                    variant="outline"
                    className={cn(
                      "font-normal",
                      projectVerified
                        ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                        : "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
                    )}
                  >
                    {projectVerified ? t("vulnhubPage.common.yes") : t("vulnhubPage.common.no")}
                  </Badge>
                )}
              </DetailField>
              {dedup ? (
                <DetailField label={t("vulnhubPage.detail.field.dedup")}>
                  <span className="break-all font-mono text-xs">{dedup}</span>
                </DetailField>
              ) : null}
              {idempotent !== null ? (
                <DetailField label={t("vulnhubPage.detail.field.idempotent")}>
                  {idempotent ? t("vulnhubPage.common.yes") : t("vulnhubPage.common.no")}
                </DetailField>
              ) : null}
              <DetailField label={t("vulnhubPage.detail.field.vulnId")} className="sm:col-span-2">
                <span className="break-all font-mono text-xs">{vulnId}</span>
              </DetailField>
            </dl>
            {projectVerified === false ? (
              <p className="flex items-start gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-amber-700 text-xs leading-relaxed dark:text-amber-300">
                <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                <span>{t("vulnhubPage.detail.projectUnverifiedHint")}</span>
              </p>
            ) : null}
            {extraEntries.length > 0 ? (
              <details className="rounded-lg border bg-muted/20 px-3 py-2 text-xs">
                <summary className="cursor-pointer font-medium text-sm">
                  {t("vulnhubPage.detail.extraFields", { count: extraEntries.length })}
                </summary>
                <p className="mt-1 text-muted-foreground text-xs">{t("vulnhubPage.detail.extraFieldsHint")}</p>
                <pre className="mt-2 max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md bg-muted/50 p-2 font-mono text-[11px] leading-relaxed">
                  {JSON.stringify(Object.fromEntries(extraEntries), null, 2)}
                </pre>
              </details>
            ) : null}
          </section>
        ) : null}

        <section className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="flex items-center gap-1.5 font-medium text-sm">
              <PaperclipIcon className="size-4 text-muted-foreground" aria-hidden="true" />
              {t("vulnhubPage.detail.section.evidence")}
            </h3>
            {showEvidenceTotal ? (
              <Badge variant="secondary" className="font-normal text-[11px]">
                {t("vulnhubPage.evidence.total", { total: Math.max(evidenceTotal, evidenceCount) })}
              </Badge>
            ) : null}
          </div>

          {evidenceLoading ? (
            <DetailLoading label={t("vulnhubPage.evidence.loading")} />
          ) : evidenceError ? (
            <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
              <CircleAlertIcon />
              <AlertTitle>{t("vulnhubPage.evidence.loadFailedTitle")}</AlertTitle>
              <AlertDescription className="space-y-2">
                <p className="break-all">
                  {t("vulnhubPage.evidence.loadFailedDescription", { message: localizedError(evidenceError, t) })}
                </p>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setEvidenceReload((count) => count + 1)}
                  disabled={evidenceLoading}
                >
                  <RefreshCwIcon />
                  {t("vulnhubPage.actions.retry")}
                </Button>
              </AlertDescription>
            </Alert>
          ) : evidenceItems.length === 0 ? (
            <div className="rounded-lg border border-dashed bg-muted/20 px-3 py-6 text-center">
              <p className="font-medium text-sm">{t("vulnhubPage.evidence.emptyTitle")}</p>
              <p className="mt-1 text-muted-foreground text-xs leading-relaxed">
                {t("vulnhubPage.evidence.emptyDescription")}
              </p>
            </div>
          ) : (
            <ul className="space-y-2">
              {evidenceItems.map((item, index) => {
                const row = recordOf(item) ?? {};
                const filename = textValue(row.filename) || t("vulnhubPage.evidence.unknownFilename");
                const kindRaw = textValue(row.kind);
                const kindKey = kindRaw.toLowerCase();
                const kindLabel =
                  kindKey === "screenshot"
                    ? t("vulnhubPage.evidence.kind.screenshot")
                    : kindKey === "http"
                      ? t("vulnhubPage.evidence.kind.http")
                      : kindKey === "file"
                        ? t("vulnhubPage.evidence.kind.file")
                        : kindRaw;
                const sizeValue = numberOf(row.size);
                const caption = textValue(row.caption);
                const evidenceId = textValue(row.id);
                const EvidenceIcon = kindKey === "screenshot" ? ImageIcon : FileTextIcon;
                return (
                  <li
                    key={evidenceId || `${filename}-${index}`}
                    className="flex min-w-0 flex-col gap-2 rounded-lg border bg-muted/20 px-3 py-2.5"
                  >
                    <div className="flex min-w-0 flex-wrap items-start justify-between gap-2">
                      <div className="flex min-w-0 items-start gap-2">
                        <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md border bg-background text-muted-foreground">
                          <EvidenceIcon className="size-3.5" aria-hidden="true" />
                        </span>
                        <div className="min-w-0 space-y-0.5">
                          <p className="break-all font-medium text-sm leading-snug">{filename}</p>
                          {caption ? (
                            <p className="whitespace-pre-wrap break-words text-muted-foreground text-xs leading-relaxed">
                              {caption}
                            </p>
                          ) : null}
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        {kindLabel ? (
                          <Badge variant="outline" className="font-normal text-[11px]">
                            {kindLabel}
                          </Badge>
                        ) : null}
                        {sizeValue !== null ? (
                          <span className="text-muted-foreground text-xs tabular-nums">
                            {formatFileSize(sizeValue)}
                          </span>
                        ) : null}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <DialogFooter>
          <Button type="button" variant="outline" size="sm" onClick={onClose}>
            {t("vulnhubPage.actions.close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
