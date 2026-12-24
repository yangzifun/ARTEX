"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowUpRightIcon,
  BugIcon,
  CircleAlertIcon,
  EyeIcon,
  HistoryIcon,
  InfoIcon,
  PlugZapIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SearchIcon,
  Settings2Icon,
  TriangleAlertIcon,
} from "lucide-react";

import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { VulnhubProject, VulnhubStatus, VulnhubSubmission, VulnhubVulnSummary } from "@/lib/types";
import { cn } from "@/lib/utils";

import { VulnDetailDialog } from "./_components/vuln-detail-dialog";
import {
  FlowStateBadge,
  SEVERITY_VALUES,
  SeverityBadge,
  SubmissionStateBadge,
  VerificationBadge,
  VULN_FLOW_STATE_VALUES,
  VULN_STATUS_VALUES,
  VulnStatusBadge,
} from "./_components/vulnhub-badges";

type TabKey = "remote" | "submissions";

const REMOTE_TAB: TabKey = "remote";
const SUBMISSIONS_TAB: TabKey = "submissions";
const ALL_VALUE = "all";
/** Radix Select cannot use an empty string as an item value. */
const SERVER_DEFAULT_PROJECT = "__server_default_project__";
const DEFAULT_PAGE_SIZE = 20;
const PAGE_SIZE_OPTIONS = [10, 20, 50];
/** Backend caps the submissions list; match the limit used by the page. */
const SUBMISSION_LIMIT = 200;
const EMPTY_VALUE = "—";

/** Go zero times (0001-01-01T00:00:00Z) are serialized for unset timestamps. */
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

function ListSkeleton({ label, rows = 6 }: { label: string; rows?: number }) {
  return (
    <div className="flex flex-col gap-3 px-4 py-4 lg:px-6" aria-busy="true">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, index) => (
        <div key={index} className="flex items-center gap-3">
          <Skeleton className="h-4 w-16 shrink-0" />
          <Skeleton className="h-4 min-w-0 flex-1" />
          <Skeleton className="hidden h-5 w-16 shrink-0 sm:block" />
          <Skeleton className="hidden h-5 w-24 shrink-0 md:block" />
          <Skeleton className="h-5 w-14 shrink-0" />
        </div>
      ))}
    </div>
  );
}

export default function VulnhubPage() {
  const { t, locale } = useLiveTranslation();

  const [tab, setTab] = React.useState<TabKey>(REMOTE_TAB);

  // ---- connection status + authorized projects (loaded on mount / header refresh) ----
  const [status, setStatus] = React.useState<VulnhubStatus | null>(null);
  const [statusLoaded, setStatusLoaded] = React.useState(false);
  const [statusLoading, setStatusLoading] = React.useState(true);
  const [statusError, setStatusError] = React.useState<unknown>(null);
  const [projects, setProjects] = React.useState<VulnhubProject[]>([]);
  const [projectsLoaded, setProjectsLoaded] = React.useState(false);
  const [projectsLoading, setProjectsLoading] = React.useState(true);
  const [projectsError, setProjectsError] = React.useState<unknown>(null);
  const [metaSettled, setMetaSettled] = React.useState(false);
  const [metaTick, setMetaTick] = React.useState(0);
  const projectTouchedRef = React.useRef(false);

  // ---- remote vulnerability list ----
  const [projectId, setProjectId] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(DEFAULT_PAGE_SIZE);
  const [searchText, setSearchText] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [severity, setSeverity] = React.useState(ALL_VALUE);
  const [statusFilter, setStatusFilter] = React.useState(ALL_VALUE);
  const [flowState, setFlowState] = React.useState(ALL_VALUE);
  const [vulnItems, setVulnItems] = React.useState<VulnhubVulnSummary[]>([]);
  const [vulnTotal, setVulnTotal] = React.useState(0);
  const [vulnLoaded, setVulnLoaded] = React.useState(false);
  const [vulnLoading, setVulnLoading] = React.useState(false);
  const [vulnError, setVulnError] = React.useState<unknown>(null);
  const [vulnReloadTick, setVulnReloadTick] = React.useState(0);
  const [detailTarget, setDetailTarget] = React.useState<VulnhubVulnSummary | null>(null);

  // ---- local submission records ----
  const [submissions, setSubmissions] = React.useState<VulnhubSubmission[]>([]);
  const [submissionsTotal, setSubmissionsTotal] = React.useState(0);
  const [submissionsLoaded, setSubmissionsLoaded] = React.useState(false);
  const [submissionsLoading, setSubmissionsLoading] = React.useState(false);
  const [submissionsError, setSubmissionsError] = React.useState<unknown>(null);
  const [submissionsReloadTick, setSubmissionsReloadTick] = React.useState(0);

  React.useEffect(() => {
    void metaTick; // Manual refresh trigger.
    let alive = true;
    setStatusLoading(true);
    setProjectsLoading(true);
    setStatusError(null);
    setProjectsError(null);
    void (async () => {
      const [statusResult, projectsResult] = await Promise.allSettled([api.vulnhubStatus(), api.vulnhubProjects()]);
      if (!alive) return;

      if (statusResult.status === "fulfilled") {
        const nextStatus = statusResult.value;
        setStatus(nextStatus);
        setStatusLoaded(true);
        setStatusError(null);
        if (!projectTouchedRef.current) {
          setProjectId((nextStatus?.default_project_id ?? "").trim());
        }
      } else {
        setStatus(null);
        setStatusLoaded(false);
        setStatusError(statusResult.reason);
      }
      setStatusLoading(false);

      if (projectsResult.status === "fulfilled") {
        const items = Array.isArray(projectsResult.value?.items) ? projectsResult.value.items : [];
        setProjects(items);
        setProjectsLoaded(true);
        setProjectsError(null);
      } else {
        setProjectsError(projectsResult.reason);
      }
      setProjectsLoading(false);
      setMetaSettled(true);
    })();

    return () => {
      alive = false;
    };
  }, [metaTick]);

  const notConfigured = metaSettled && statusLoaded && !status?.configured;
  const remoteDisabled = notConfigured;
  const defaultProjectId = (status?.default_project_id ?? "").trim();

  const projectOptions = React.useMemo<VulnhubProject[]>(() => {
    const list: VulnhubProject[] = [];
    const seen = new Set<string>();
    for (const project of projects) {
      const id = (project.id ?? "").trim();
      if (!id || seen.has(id)) continue;
      seen.add(id);
      list.push(project);
    }
    // A default project may be configured before its project metadata is available;
    // keep it selectable so the list still queries the project the server defaults to.
    if (defaultProjectId && !seen.has(defaultProjectId)) {
      list.unshift({ id: defaultProjectId, code: "", name: "", status: "" });
    }
    return list;
  }, [defaultProjectId, projects]);

  // If the authorized-project list changed and the selected project disappeared,
  // fall back to the server default instead of querying an unauthorized project.
  React.useEffect(() => {
    if (!projectsLoaded) return;
    if (projectId && !projectOptions.some((project) => project.id === projectId)) {
      setProjectId("");
      setPage(1);
    }
  }, [projectId, projectOptions, projectsLoaded]);

  React.useEffect(() => {
    void vulnReloadTick; // Manual refresh trigger.
    if (tab !== REMOTE_TAB) return;
    if (!metaSettled) return;
    if (remoteDisabled) {
      setVulnItems([]);
      setVulnTotal(0);
      setVulnLoaded(false);
      setVulnLoading(false);
      setVulnError(null);
      return;
    }

    let alive = true;
    setVulnLoading(true);
    setVulnError(null);
    api
      .vulnhubVulns({
        projectId: projectId || undefined,
        page,
        pageSize,
        q: query || undefined,
        severity: severity === ALL_VALUE ? undefined : severity,
        status: statusFilter === ALL_VALUE ? undefined : statusFilter,
        flowState: flowState === ALL_VALUE ? undefined : flowState,
      })
      .then((result) => {
        if (!alive) return;
        const items = Array.isArray(result?.items) ? result.items : [];
        const total = Number.isFinite(Number(result?.total)) ? Number(result.total) : items.length;
        const lastPage = Math.max(1, Math.ceil(total / pageSize));
        if (page > lastPage) {
          // The dataset shrank (e.g. another operator resolved vulnerabilities):
          // jump back to the last valid page instead of showing a misleading empty state.
          setVulnTotal(total);
          setVulnLoaded(false);
          setPage(lastPage);
          return;
        }
        setVulnItems(items);
        setVulnTotal(total);
        setVulnLoaded(true);
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setVulnError(error);
      })
      .finally(() => {
        if (alive) setVulnLoading(false);
      });

    return () => {
      alive = false;
    };
  }, [
    tab,
    metaSettled,
    remoteDisabled,
    projectId,
    page,
    pageSize,
    query,
    severity,
    statusFilter,
    flowState,
    vulnReloadTick,
  ]);

  React.useEffect(() => {
    void submissionsReloadTick; // Manual refresh trigger.
    if (tab !== SUBMISSIONS_TAB) return;
    let alive = true;
    setSubmissionsLoading(true);
    setSubmissionsError(null);
    api
      .vulnhubSubmissions({ limit: SUBMISSION_LIMIT })
      .then((result) => {
        if (!alive) return;
        const items = Array.isArray(result?.items) ? result.items : [];
        setSubmissions(items);
        const total = Number(result?.total);
        setSubmissionsTotal(Number.isFinite(total) ? total : items.length);
        setSubmissionsLoaded(true);
      })
      .catch((error: unknown) => {
        if (!alive) return;
        setSubmissionsError(error);
      })
      .finally(() => {
        if (alive) setSubmissionsLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [tab, submissionsReloadTick]);

  const refreshing = statusLoading || projectsLoading || (tab === REMOTE_TAB ? vulnLoading : submissionsLoading);

  const refreshAll = React.useCallback(() => {
    setMetaTick((count) => count + 1);
    if (tab === REMOTE_TAB) {
      setVulnReloadTick((count) => count + 1);
    } else {
      setSubmissionsReloadTick((count) => count + 1);
    }
  }, [tab]);

  const hasAppliedFilters =
    query !== "" || severity !== ALL_VALUE || statusFilter !== ALL_VALUE || flowState !== ALL_VALUE;
  const hasAnyFilterInput = hasAppliedFilters || searchText.trim() !== "";

  const projectSelectValue = projectId || SERVER_DEFAULT_PROJECT;

  function handleProjectChange(value: string) {
    projectTouchedRef.current = true;
    setProjectId(value === SERVER_DEFAULT_PROJECT ? "" : value);
    setPage(1);
  }

  function submitSearch(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setQuery(searchText.trim());
    setPage(1);
    // Re-run even when the trimmed query did not change (explicit "Search" = refresh).
    setVulnReloadTick((count) => count + 1);
  }

  function resetFilters() {
    setSearchText("");
    setQuery("");
    setSeverity(ALL_VALUE);
    setStatusFilter(ALL_VALUE);
    setFlowState(ALL_VALUE);
    setPage(1);
  }

  function handleSeverityChange(value: string) {
    setSeverity(value);
    setPage(1);
  }

  function handleStatusFilterChange(value: string) {
    setStatusFilter(value);
    setPage(1);
  }

  function handleFlowStateChange(value: string) {
    setFlowState(value);
    setPage(1);
  }

  function handlePageSizeChange(nextSize: number) {
    setPageSize(nextSize);
    setPage(1);
  }

  function openDetail(vuln: VulnhubVulnSummary) {
    if ((vuln.id ?? "").trim()) setDetailTarget(vuln);
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight">{t("vulnhubPage.title")}</h1>
          <p className="mt-1 max-w-3xl text-muted-foreground text-sm">{t("vulnhubPage.description")}</p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={refreshAll}
            disabled={refreshing}
            aria-busy={refreshing || undefined}
          >
            <RefreshCwIcon className={cn(refreshing && "animate-spin")} aria-hidden="true" />
            {refreshing ? t("vulnhubPage.refreshing") : t("vulnhubPage.refresh")}
          </Button>
        </div>
      </div>

      {notConfigured ? (
        <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
          <PlugZapIcon />
          <AlertTitle>{t("vulnhubPage.status.unconfiguredTitle")}</AlertTitle>
          <AlertDescription className="space-y-2 text-amber-900/80 dark:text-amber-100/80">
            <p>{t("vulnhubPage.status.unconfiguredDescription")}</p>
            <Link
              href="/system/settings#vulnhub"
              className="inline-flex items-center gap-1 font-medium text-amber-900 dark:text-amber-100"
            >
              <Settings2Icon className="size-3.5" aria-hidden="true" />
              {t("vulnhubPage.actions.openSettings")}
            </Link>
          </AlertDescription>
        </Alert>
      ) : statusError ? (
        <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
          <CircleAlertIcon />
          <AlertTitle>{t("vulnhubPage.status.loadFailedTitle")}</AlertTitle>
          <AlertDescription className="space-y-2">
            <p className="break-all">
              {t("vulnhubPage.status.loadFailedDescription", { message: localizedError(statusError, t) })}
            </p>
            <div className="flex flex-wrap items-center gap-3">
              <Button type="button" variant="outline" size="sm" onClick={refreshAll} disabled={refreshing}>
                <RefreshCwIcon className={cn(refreshing && "animate-spin")} aria-hidden="true" />
                {t("vulnhubPage.actions.retry")}
              </Button>
              <Link href="/system/settings#vulnhub" className="inline-flex items-center gap-1 font-medium">
                <Settings2Icon className="size-3.5" aria-hidden="true" />
                {t("vulnhubPage.actions.openSettings")}
              </Link>
            </div>
          </AlertDescription>
        </Alert>
      ) : null}

      <Tabs value={tab} onValueChange={(value) => setTab(value as TabKey)} className="gap-4">
        <TabsList>
          <TabsTrigger value={REMOTE_TAB}>
            <BugIcon aria-hidden="true" />
            {t("vulnhubPage.tabs.remote")}
          </TabsTrigger>
          <TabsTrigger value={SUBMISSIONS_TAB}>
            <HistoryIcon aria-hidden="true" />
            {t("vulnhubPage.tabs.submissions")}
          </TabsTrigger>
        </TabsList>

        {tab === REMOTE_TAB ? (
          remoteDisabled ? (
            <Card className="gap-0 overflow-hidden py-0">
              <CardContent className="px-0">
                <EmptyState
                  icon={PlugZapIcon}
                  title={t("vulnhubPage.remote.notConfiguredTitle")}
                  description={t("vulnhubPage.remote.notConfiguredDescription")}
                  action={
                    <Button asChild size="sm" variant="outline">
                      <Link href="/system/settings#vulnhub">
                        <Settings2Icon aria-hidden="true" />
                        {t("vulnhubPage.actions.openSettings")}
                      </Link>
                    </Button>
                  }
                />
              </CardContent>
            </Card>
          ) : (
            <Card className="gap-0 overflow-hidden py-0">
              <CardContent className="px-0">
                <div className="flex flex-col gap-3 border-b px-4 py-3 lg:px-6">
                  <div className="flex flex-wrap items-center gap-2">
                    <form onSubmit={submitSearch} className="flex w-full min-w-0 items-center gap-1.5 sm:w-auto">
                      <InputGroup className="min-w-0 flex-1 sm:w-64 sm:flex-none">
                        <InputGroupAddon>
                          <SearchIcon aria-hidden="true" />
                        </InputGroupAddon>
                        <InputGroupInput
                          type="search"
                          value={searchText}
                          onChange={(event) => setSearchText(event.target.value)}
                          placeholder={t("vulnhubPage.filters.searchPlaceholder")}
                          aria-label={t("vulnhubPage.filters.searchAria")}
                          maxLength={500}
                        />
                      </InputGroup>
                      <Button type="submit" size="sm" variant="secondary" className="shrink-0">
                        <SearchIcon aria-hidden="true" />
                        {t("vulnhubPage.actions.search")}
                      </Button>
                    </form>

                    <Select value={projectSelectValue} onValueChange={handleProjectChange}>
                      <SelectTrigger size="sm" className="w-full sm:w-60" aria-label={t("vulnhubPage.filters.project")}>
                        <SelectValue placeholder={t("vulnhubPage.filters.projectPlaceholder")} />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={SERVER_DEFAULT_PROJECT}>
                          {t("vulnhubPage.filters.projectDefault")}
                        </SelectItem>
                        {projectOptions.map((project) => {
                          const name = (project.name ?? "").trim();
                          const code = (project.code ?? "").trim();
                          const label =
                            name && code && name !== code
                              ? `${name} · ${code}`
                              : name ||
                                code ||
                                (project.id === defaultProjectId
                                  ? t("vulnhubPage.filters.projectFallback", { id: project.id })
                                  : project.id);
                          return (
                            <SelectItem key={project.id} value={project.id}>
                              {label}
                            </SelectItem>
                          );
                        })}
                      </SelectContent>
                    </Select>

                    <Select value={severity} onValueChange={handleSeverityChange}>
                      <SelectTrigger
                        size="sm"
                        className="w-full sm:w-36"
                        aria-label={t("vulnhubPage.filters.severity")}
                      >
                        <SelectValue placeholder={t("vulnhubPage.filters.allSeverities")} />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={ALL_VALUE}>{t("vulnhubPage.filters.allSeverities")}</SelectItem>
                        {SEVERITY_VALUES.map((value) => (
                          <SelectItem key={value} value={value}>
                            {t(`vulnhubPage.severity.${value}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>

                    <Select value={statusFilter} onValueChange={handleStatusFilterChange}>
                      <SelectTrigger size="sm" className="w-full sm:w-36" aria-label={t("vulnhubPage.filters.status")}>
                        <SelectValue placeholder={t("vulnhubPage.filters.allStatuses")} />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={ALL_VALUE}>{t("vulnhubPage.filters.allStatuses")}</SelectItem>
                        {VULN_STATUS_VALUES.map((value) => (
                          <SelectItem key={value} value={value}>
                            {t(`vulnhubPage.vulnStatus.${value}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>

                    <Select value={flowState} onValueChange={handleFlowStateChange}>
                      <SelectTrigger
                        size="sm"
                        className="w-full sm:w-40"
                        aria-label={t("vulnhubPage.filters.flowState")}
                      >
                        <SelectValue placeholder={t("vulnhubPage.filters.allFlowStates")} />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={ALL_VALUE}>{t("vulnhubPage.filters.allFlowStates")}</SelectItem>
                        {VULN_FLOW_STATE_VALUES.map((value) => (
                          <SelectItem key={value} value={value}>
                            {t(`vulnhubPage.flowState.${value}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>

                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={resetFilters}
                      disabled={!hasAnyFilterInput}
                      className="shrink-0"
                    >
                      <RotateCcwIcon aria-hidden="true" />
                      {t("vulnhubPage.actions.resetFilters")}
                    </Button>

                    <div className="ml-auto flex shrink-0 items-center gap-2 text-muted-foreground text-xs tabular-nums">
                      {vulnLoading ? <Spinner className="size-3.5" /> : null}
                      {vulnLoaded ? <span>{t("vulnhubPage.remote.total", { total: vulnTotal })}</span> : null}
                    </div>
                  </div>

                  {projectsError ? (
                    <p
                      className="flex items-start gap-1.5 text-amber-600 text-xs dark:text-amber-400"
                      title={localizedError(projectsError, t)}
                    >
                      <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                      <span className="break-all">{t("vulnhubPage.filters.projectsLoadFailed")}</span>
                    </p>
                  ) : null}

                  <p className="flex items-start gap-1.5 text-muted-foreground text-xs leading-relaxed">
                    <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                    <span>{t("vulnhubPage.remote.note")}</span>
                  </p>
                </div>

                {vulnError ? (
                  <div className="px-4 pt-4 lg:px-6">
                    <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                      <CircleAlertIcon />
                      <AlertTitle>{t("vulnhubPage.remote.loadFailedTitle")}</AlertTitle>
                      <AlertDescription className="space-y-2">
                        <p className="break-all">
                          {t("vulnhubPage.remote.loadFailedDescription", {
                            message: localizedError(vulnError, t),
                          })}
                        </p>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setVulnReloadTick((count) => count + 1)}
                          disabled={vulnLoading}
                        >
                          {vulnLoading ? <Spinner /> : <RefreshCwIcon />}
                          {t("vulnhubPage.actions.retry")}
                        </Button>
                      </AlertDescription>
                    </Alert>
                  </div>
                ) : null}

                {!vulnLoaded ? (
                  vulnError ? null : (
                    <ListSkeleton label={t("vulnhubPage.remote.loading")} />
                  )
                ) : vulnError && vulnItems.length === 0 ? null : vulnItems.length === 0 ? (
                  <EmptyState
                    icon={BugIcon}
                    title={
                      hasAppliedFilters
                        ? t("vulnhubPage.remote.emptyFilteredTitle")
                        : t("vulnhubPage.remote.emptyTitle")
                    }
                    description={
                      hasAppliedFilters
                        ? t("vulnhubPage.remote.emptyFilteredDescription")
                        : t("vulnhubPage.remote.emptyDescription")
                    }
                    action={
                      hasAppliedFilters ? (
                        <Button type="button" size="sm" variant="outline" onClick={resetFilters}>
                          <RotateCcwIcon aria-hidden="true" />
                          {t("vulnhubPage.actions.resetFilters")}
                        </Button>
                      ) : undefined
                    }
                  />
                ) : (
                  <>
                    <Table className="min-w-[900px]">
                      <TableHeader>
                        <TableRow>
                          <TableHead className="pl-4 lg:pl-6">{t("vulnhubPage.table.code")}</TableHead>
                          <TableHead>{t("vulnhubPage.table.title")}</TableHead>
                          <TableHead>{t("vulnhubPage.table.severity")}</TableHead>
                          <TableHead>{t("vulnhubPage.table.status")}</TableHead>
                          <TableHead>{t("vulnhubPage.table.flowState")}</TableHead>
                          <TableHead>{t("vulnhubPage.table.externalId")}</TableHead>
                          <TableHead className="pr-4 text-right lg:pr-6">{t("vulnhubPage.table.actions")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {vulnItems.map((vuln, index) => {
                          const rowId = (vuln.id ?? "").trim();
                          const codeText = (vuln.code ?? "").trim() || rowId || EMPTY_VALUE;
                          const titleText = (vuln.title ?? "").trim() || t("vulnhubPage.remote.untitled");
                          const externalText = (vuln.externalId ?? "").trim();
                          return (
                            <TableRow
                              key={rowId || `${codeText}-${index}`}
                              tabIndex={rowId ? 0 : undefined}
                              className={cn(rowId && "cursor-pointer")}
                              onClick={() => {
                                if (rowId) openDetail(vuln);
                              }}
                              onKeyDown={(event) => {
                                if (!rowId || event.target !== event.currentTarget) return;
                                if (event.key === "Enter" || event.key === " ") {
                                  event.preventDefault();
                                  openDetail(vuln);
                                }
                              }}
                            >
                              <TableCell className="pl-4 lg:pl-6">
                                <span className="font-mono text-xs" title={codeText}>
                                  {codeText}
                                </span>
                              </TableCell>
                              <TableCell className="max-w-[26rem]">
                                <span
                                  className="block max-w-[16rem] truncate font-medium lg:max-w-[22rem] xl:max-w-[28rem]"
                                  title={titleText}
                                >
                                  {titleText}
                                </span>
                              </TableCell>
                              <TableCell>
                                <SeverityBadge value={vuln.severity} />
                              </TableCell>
                              <TableCell>
                                <VulnStatusBadge value={vuln.status} />
                              </TableCell>
                              <TableCell>
                                <FlowStateBadge value={vuln.flowState} />
                              </TableCell>
                              <TableCell>
                                {externalText ? (
                                  <span
                                    className="block max-w-[10rem] truncate font-mono text-muted-foreground text-xs"
                                    title={externalText}
                                  >
                                    {externalText}
                                  </span>
                                ) : (
                                  <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                                )}
                              </TableCell>
                              <TableCell className="pr-4 text-right lg:pr-6">
                                <Button
                                  type="button"
                                  size="xs"
                                  variant="outline"
                                  disabled={!rowId}
                                  aria-label={t("vulnhubPage.table.viewVuln", { code: codeText })}
                                  onClick={(event) => {
                                    event.stopPropagation();
                                    if (rowId) openDetail(vuln);
                                  }}
                                >
                                  <EyeIcon aria-hidden="true" />
                                  {t("vulnhubPage.actions.view")}
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        })}
                      </TableBody>
                    </Table>
                    <TablePagination
                      page={page}
                      pageSize={pageSize}
                      total={vulnTotal}
                      onPageChange={setPage}
                      onPageSizeChange={handlePageSizeChange}
                      pageSizeOptions={PAGE_SIZE_OPTIONS}
                    />
                  </>
                )}
              </CardContent>
            </Card>
          )
        ) : (
          <Card className="gap-0 overflow-hidden py-0">
            <CardContent className="px-0">
              <div className="flex flex-wrap items-start justify-between gap-2 border-b px-4 py-3 lg:px-6">
                <div className="min-w-0">
                  <p className="font-medium text-sm">{t("vulnhubPage.submissions.title")}</p>
                  <p className="mt-0.5 text-muted-foreground text-xs leading-relaxed">
                    {t("vulnhubPage.submissions.note")}
                  </p>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  {submissionsLoading ? <Spinner className="size-3.5" /> : null}
                  {submissionsLoaded ? (
                    <span className="text-muted-foreground text-xs tabular-nums">
                      {t("vulnhubPage.submissions.total", { total: submissionsTotal })}
                    </span>
                  ) : null}
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={() => setSubmissionsReloadTick((count) => count + 1)}
                    disabled={submissionsLoading}
                  >
                    <RefreshCwIcon className={cn(submissionsLoading && "animate-spin")} aria-hidden="true" />
                    {t("vulnhubPage.submissions.refresh")}
                  </Button>
                </div>
              </div>

              {submissionsError ? (
                <div className="px-4 pt-4 lg:px-6">
                  <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                    <CircleAlertIcon />
                    <AlertTitle>{t("vulnhubPage.submissions.loadFailedTitle")}</AlertTitle>
                    <AlertDescription className="space-y-2">
                      <p className="break-all">
                        {t("vulnhubPage.submissions.loadFailedDescription", {
                          message: localizedError(submissionsError, t),
                        })}
                      </p>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setSubmissionsReloadTick((count) => count + 1)}
                        disabled={submissionsLoading}
                      >
                        <RefreshCwIcon />
                        {t("vulnhubPage.actions.retry")}
                      </Button>
                    </AlertDescription>
                  </Alert>
                </div>
              ) : null}

              {!submissionsLoaded ? (
                submissionsError ? null : (
                  <ListSkeleton label={t("vulnhubPage.submissions.loading")} rows={5} />
                )
              ) : submissionsError && submissions.length === 0 ? null : submissions.length === 0 ? (
                <EmptyState
                  icon={HistoryIcon}
                  title={t("vulnhubPage.submissions.emptyTitle")}
                  description={t("vulnhubPage.submissions.emptyDescription")}
                  action={
                    <Button asChild size="sm" variant="outline">
                      <Link href="/function/findings">
                        <ArrowUpRightIcon aria-hidden="true" />
                        {t("vulnhubPage.actions.openFindings")}
                      </Link>
                    </Button>
                  }
                />
              ) : (
                <>
                  {submissionsTotal > submissions.length ? (
                    <p className="border-b bg-muted/20 px-4 py-2 text-muted-foreground text-xs lg:px-6">
                      {t("vulnhubPage.submissions.showing", {
                        shown: submissions.length,
                        total: submissionsTotal,
                      })}
                    </p>
                  ) : null}
                  <Table className="min-w-[1040px]">
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-4 lg:pl-6">{t("vulnhubPage.submissions.column.finding")}</TableHead>
                        <TableHead>{t("vulnhubPage.submissions.column.state")}</TableHead>
                        <TableHead>{t("vulnhubPage.submissions.column.platform")}</TableHead>
                        <TableHead>{t("vulnhubPage.submissions.column.verification")}</TableHead>
                        <TableHead>{t("vulnhubPage.submissions.column.attempts")}</TableHead>
                        <TableHead>{t("vulnhubPage.submissions.column.lastError")}</TableHead>
                        <TableHead className="pr-4 lg:pr-6">{t("vulnhubPage.submissions.column.updatedAt")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {submissions.map((submission) => {
                        const findingId = Number(submission.finding_id);
                        const hasFinding = Number.isFinite(findingId) && findingId > 0;
                        const findingName = (submission.finding_name ?? "").trim();
                        const findingLabel = findingName || (hasFinding ? `#${submission.finding_id}` : EMPTY_VALUE);
                        const platformCode = (submission.platform_code ?? "").trim();
                        const platformVulnId = (submission.platform_vuln_id ?? "").trim();
                        const lastErrorCode = (submission.last_error_code ?? "").trim();
                        const lastError = (submission.last_error ?? "").trim();
                        const attempts = Number.isFinite(Number(submission.attempts)) ? Number(submission.attempts) : 0;
                        const updatedAt = formatTimestamp(submission.updated_at ?? submission.created_at, locale);
                        return (
                          <TableRow key={submission.id}>
                            <TableCell className="max-w-[18rem] pl-4 lg:pl-6">
                              {hasFinding ? (
                                <Link
                                  href={`/function/findings/detail?id=${encodeURIComponent(String(submission.finding_id))}`}
                                  className="inline-flex max-w-full items-center gap-1 font-medium text-primary hover:underline"
                                  title={findingLabel}
                                >
                                  <span className="block max-w-[14rem] truncate">{findingLabel}</span>
                                  <ArrowUpRightIcon className="size-3 shrink-0" aria-hidden="true" />
                                </Link>
                              ) : (
                                <span className="text-muted-foreground">{findingLabel}</span>
                              )}
                            </TableCell>
                            <TableCell>
                              <SubmissionStateBadge value={submission.state} />
                            </TableCell>
                            <TableCell>
                              {platformCode || platformVulnId ? (
                                <div className="flex max-w-[14rem] flex-col gap-0.5">
                                  {platformCode ? (
                                    <span className="truncate font-mono text-xs" title={platformCode}>
                                      {platformCode}
                                    </span>
                                  ) : null}
                                  {platformVulnId ? (
                                    <span
                                      className="truncate font-mono text-[11px] text-muted-foreground"
                                      title={platformVulnId}
                                    >
                                      {platformVulnId}
                                    </span>
                                  ) : null}
                                </div>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell>
                              <VerificationBadge value={submission.verification} />
                            </TableCell>
                            <TableCell className="tabular-nums">{attempts}</TableCell>
                            <TableCell className="max-w-[22rem] min-w-[12rem] whitespace-normal">
                              {lastErrorCode || lastError ? (
                                <div className="flex min-w-0 flex-col gap-0.5">
                                  {lastErrorCode ? (
                                    <span className="break-all font-mono text-[11px] text-destructive">
                                      {lastErrorCode}
                                    </span>
                                  ) : null}
                                  {lastError ? (
                                    <span
                                      className="line-clamp-2 break-words text-muted-foreground text-xs"
                                      title={lastError}
                                    >
                                      {lastError}
                                    </span>
                                  ) : null}
                                </div>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                            <TableCell className="pr-4 lg:pr-6">
                              {updatedAt ? (
                                <span className="whitespace-nowrap text-xs tabular-nums">{updatedAt}</span>
                              ) : (
                                <span className="text-muted-foreground">{EMPTY_VALUE}</span>
                              )}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                </>
              )}
            </CardContent>
          </Card>
        )}
      </Tabs>

      {detailTarget ? (
        <VulnDetailDialog
          key={detailTarget.id}
          target={detailTarget}
          projects={projects}
          onClose={() => setDetailTarget(null)}
        />
      ) : null}
    </div>
  );
}
