"use client";

import * as React from "react";

import Link from "next/link";

import type { TFunction } from "i18next";
import {
  CableIcon,
  CheckCircle2Icon,
  CircleAlertIcon,
  Clock3Icon,
  InfoIcon,
  LayersIcon,
  ListChecksIcon,
  Loader2Icon,
  PlugZapIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type {
  Task,
  VulnhubProject,
  VulnhubProjectList,
  VulnhubSettings,
  VulnhubSettingsUpdate,
  VulnhubTaskProjects,
} from "@/lib/types";
import { cn } from "@/lib/utils";

/** Radix Select cannot use an empty string as an item value. */
const DEFAULT_PROJECT_NONE = "__none__";
/** Sentinel for "use the default project" in the per-task select. */
const TASK_PROJECT_DEFAULT = "__default__";

const MIN_TIMEOUT_SECONDS = 1;
const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_TIMEOUT_SECONDS = 30;

/** How long to wait for the service to come back after a requested restart. */
const RESTART_TIMEOUT_MS = 60_000;
/** Poll interval while the service restarts. */
const RESTART_POLL_MS = 2_000;
/** Even if the service already answers, wait this long so a delayed exit cannot fool us. */
const RESTART_MIN_QUIET_MS = 6_000;

type BusyAction = "save" | "restart" | null;

interface PolicyFormState {
  projectIds: string[];
  defaultProjectId: string;
  autoSubmit: boolean;
  blockNewInRetest: boolean;
  bulkAsync: boolean;
  scopeGuard: boolean;
  timeoutSeconds: string;
}

const EMPTY_FORM: PolicyFormState = {
  projectIds: [],
  defaultProjectId: "",
  autoSubmit: false,
  blockNewInRetest: true,
  bulkAsync: false,
  scopeGuard: false,
  timeoutSeconds: String(DEFAULT_TIMEOUT_SECONDS),
};

const PHASE_KEYS: Record<string, string> = {
  not_started: "vulnhubProjectsPanel.phase.notStarted",
  first_test: "vulnhubProjectsPanel.phase.firstTest",
  retest: "vulnhubProjectsPanel.phase.retest",
  delivered: "vulnhubProjectsPanel.phase.delivered",
  in_progress: "vulnhubProjectsPanel.phase.inProgress",
  active: "vulnhubProjectsPanel.phase.active",
  completed: "vulnhubProjectsPanel.phase.completed",
  paused: "vulnhubProjectsPanel.phase.paused",
  archived: "vulnhubProjectsPanel.phase.archived",
  testing: "vulnhubProjectsPanel.phase.testing",
  pending: "vulnhubProjectsPanel.phase.pending",
  draft: "vulnhubProjectsPanel.phase.draft",
  closed: "vulnhubProjectsPanel.phase.closed",
};

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function formFromSettings(settings: VulnhubSettings): PolicyFormState {
  const ids = Array.isArray(settings.project_ids) ? settings.project_ids : [];
  const projectIds = Array.from(
    new Set(ids.map((id) => (typeof id === "string" ? id.trim() : "")).filter((id) => id !== "")),
  );
  const rawDefault = (settings.default_project_id || "").trim();
  const defaultProjectId = rawDefault !== "" && projectIds.includes(rawDefault) ? rawDefault : "";
  const timeout = Number(settings.timeout_seconds);
  return {
    projectIds,
    defaultProjectId,
    autoSubmit: Boolean(settings.auto_submit),
    blockNewInRetest: settings.block_new_in_retest !== false,
    bulkAsync: Boolean(settings.bulk_async),
    scopeGuard: Boolean(settings.scope_guard),
    timeoutSeconds: String(Number.isFinite(timeout) && timeout > 0 ? timeout : DEFAULT_TIMEOUT_SECONDS),
  };
}

function sameForm(a: PolicyFormState, b: PolicyFormState): boolean {
  const aProjects = new Set(a.projectIds);
  const bProjects = new Set(b.projectIds);
  return (
    a.autoSubmit === b.autoSubmit &&
    a.blockNewInRetest === b.blockNewInRetest &&
    a.bulkAsync === b.bulkAsync &&
    a.scopeGuard === b.scopeGuard &&
    a.timeoutSeconds.trim() === b.timeoutSeconds.trim() &&
    a.defaultProjectId === b.defaultProjectId &&
    aProjects.size === bProjects.size &&
    [...aProjects].every((id) => bProjects.has(id))
  );
}

/**
 * Only the project authorization and submission policy are sent here. The
 * connection settings live on the separate VulnHub integration card and must
 * not be overwritten by a stale panel state.
 */
function buildPayload(form: PolicyFormState, restart: boolean): VulnhubSettingsUpdate {
  return {
    project_ids: [...form.projectIds],
    default_project_id: form.defaultProjectId,
    auto_submit: form.autoSubmit,
    block_new_in_retest: form.blockNewInRetest,
    bulk_async: form.bulkAsync,
    scope_guard: form.scopeGuard,
    timeout_seconds: Number(form.timeoutSeconds.trim()),
    restart,
  };
}

function phaseLabel(raw: string, translate: TFunction): string {
  const value = raw.trim();
  if (!value) return "";
  const normalized = value.toLowerCase().replace(/[\s-]+/g, "_");
  const key = PHASE_KEYS[normalized];
  return key ? translate(key) : value;
}

function projectOptionLabel(project: VulnhubProject): string {
  const name = (project.name || "").trim();
  const code = (project.code || "").trim();
  if (name && code && name !== code) return `${name} · ${code}`;
  return name || code || project.id;
}

function taskDisplayName(task: Task): string {
  const name = (task.name ?? "").trim();
  if (name) return name;
  const description = (task.description || "").replace(/\s+/g, " ").trim();
  if (description) return description;
  return `#${task.id}`;
}

function formatTimestamp(value: number, locale: string): string {
  if (!Number.isFinite(value)) return "";
  try {
    return new Date(value).toLocaleString(locale === "en" ? "en-US" : "zh-CN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return new Date(value).toISOString();
  }
}

/**
 * localizedError plus the structured details the VulnHub settings API returns
 * on validation failures (field / missing) and the API error code.
 */
function errorDetail(error: unknown, translate: TFunction): string {
  const message = localizedError(error, translate);
  const root = typeof error === "object" && error !== null ? (error as { code?: unknown; data?: unknown }) : null;
  const data =
    root && typeof root.data === "object" && root.data !== null ? (root.data as Record<string, unknown>) : {};
  const details =
    typeof data.details === "object" && data.details !== null ? (data.details as Record<string, unknown>) : {};

  let code = "";
  if (typeof root?.code === "string") code = root.code.trim();
  if (code === "" && typeof data.code === "string") code = data.code.trim();

  let field = "";
  if (typeof details.field === "string") field = details.field.trim();
  if (field === "" && typeof data.field === "string") field = data.field.trim();

  let missingSource: unknown[] = [];
  if (Array.isArray(data.missing)) missingSource = data.missing;
  else if (Array.isArray(details.missing)) missingSource = details.missing;
  const missing = missingSource
    .filter((item): item is string => typeof item === "string" && item.trim() !== "")
    .map((item) => item.trim());

  const parts = [message];
  if (field !== "") parts.push(translate("vulnhubProjectsPanel.error.field", { field }));
  if (missing.length > 0) parts.push(translate("vulnhubProjectsPanel.error.missing", { fields: missing.join(", ") }));
  if (code !== "") parts.push(translate("vulnhubProjectsPanel.error.code", { code }));
  return parts.join(" · ");
}

function SectionHeading({
  id,
  icon: Icon,
  title,
  description,
}: {
  id?: string;
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
}) {
  return (
    <div className="flex items-start gap-2.5">
      <span
        className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted/60 text-muted-foreground"
        aria-hidden="true"
      >
        <Icon className="size-3.5" />
      </span>
      <div className="min-w-0 space-y-0.5">
        <h3 id={id} className="font-medium text-sm leading-snug">
          {title}
        </h3>
        <p className="text-muted-foreground text-xs leading-relaxed">{description}</p>
      </div>
    </div>
  );
}

function SettingRow({
  htmlFor,
  title,
  badge,
  description,
  descriptionId,
  error,
  errorId,
  control,
}: {
  htmlFor?: string;
  title: React.ReactNode;
  badge?: React.ReactNode;
  description?: React.ReactNode;
  descriptionId?: string;
  error?: string;
  errorId?: string;
  control: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-2 py-3.5 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          {htmlFor ? (
            <Label htmlFor={htmlFor} className="cursor-pointer font-medium text-sm leading-snug">
              {title}
            </Label>
          ) : (
            <span className="font-medium text-sm leading-snug">{title}</span>
          )}
          {badge}
        </div>
        {description ? (
          <p id={descriptionId} className="text-muted-foreground text-xs leading-relaxed">
            {description}
          </p>
        ) : null}
        {error ? (
          <p id={errorId} role="alert" className="text-destructive text-xs leading-relaxed">
            {error}
          </p>
        ) : null}
      </div>
      <div className="shrink-0 sm:pt-0.5">{control}</div>
    </div>
  );
}

/**
 * VulnHub Sync → Projects & tasks.
 *
 * Owns project authorization, the default submission policy and the per-task
 * sync project mapping (multiple tasks may share the same project). The
 * connection card keeps the URL / service key only; this panel never sends
 * those fields. Policy edits stay local until Save; a task mapping is saved as
 * soon as its select changes.
 */
export function VulnhubProjectsPanel({
  id = "projects",
  className,
}: {
  /** Anchor target used by the VulnHub settings link; pass an empty string to disable. */
  id?: string;
  className?: string;
} = {}) {
  const { t, liveT, locale } = useLiveTranslation();

  const [settings, setSettings] = React.useState<VulnhubSettings | null>(null);
  const [form, setForm] = React.useState<PolicyFormState>(EMPTY_FORM);
  const [loading, setLoading] = React.useState(true);
  const [loaded, setLoaded] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [loadError, setLoadError] = React.useState<unknown>(null);
  const [lastLoadedAt, setLastLoadedAt] = React.useState<number | null>(null);

  const [projects, setProjects] = React.useState<VulnhubProject[]>([]);
  const [projectsLoaded, setProjectsLoaded] = React.useState(false);
  const [projectsLoading, setProjectsLoading] = React.useState(false);
  const [projectsError, setProjectsError] = React.useState<unknown>(null);

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [tasksLoaded, setTasksLoaded] = React.useState(false);
  const [tasksLoading, setTasksLoading] = React.useState(false);
  const [tasksError, setTasksError] = React.useState<unknown>(null);

  const [taskProjects, setTaskProjects] = React.useState<Record<string, string>>({});
  const [taskProjectsLoaded, setTaskProjectsLoaded] = React.useState(false);
  const [taskProjectsLoading, setTaskProjectsLoading] = React.useState(false);
  const [taskProjectsError, setTaskProjectsError] = React.useState<unknown>(null);

  /** Optimistic values shown while a row's mapping PUT is in flight. */
  const [taskDrafts, setTaskDrafts] = React.useState<Record<string, string>>({});
  const [savingTasks, setSavingTasks] = React.useState<Record<string, boolean>>({});

  const [saving, setSaving] = React.useState<BusyAction>(null);
  const [restarting, setRestarting] = React.useState(false);
  const [restartRequired, setRestartRequired] = React.useState(false);
  const [restartWarning, setRestartWarning] = React.useState(false);
  const [formError, setFormError] = React.useState<string | null>(null);

  const aliveRef = React.useRef(true);
  const loadSeqRef = React.useRef(0);

  const configured = Boolean(settings?.configured);
  const busy = saving !== null || restarting;
  const anyTaskSaving = Object.keys(savingTasks).length > 0;
  const sectionLoading = projectsLoading || tasksLoading || taskProjectsLoading;
  const canRefresh =
    !loading && !refreshing && !busy && !anyTaskSaving && !sectionLoading && (loaded || loadError !== null);
  const canEditPolicy = loaded && configured && !busy && !refreshing && !loading && !sectionLoading && !anyTaskSaving;
  const canEditTask = loaded && configured && !busy && !refreshing && !loading && !sectionLoading;

  const savedForm = React.useMemo(() => (settings ? formFromSettings(settings) : null), [settings]);
  const dirty = savedForm !== null && !sameForm(form, savedForm);

  const projectById = React.useMemo(() => new Map(projects.map((project) => [project.id, project])), [projects]);
  const authorizedProjectIds = React.useMemo(
    () =>
      Array.from(
        new Set(
          (settings?.project_ids ?? [])
            .map((projectId) => (typeof projectId === "string" ? projectId.trim() : ""))
            .filter((projectId) => projectId !== ""),
        ),
      ),
    [settings],
  );
  const orphanProjectIds = React.useMemo(
    () => form.projectIds.filter((projectId) => !projectById.has(projectId)),
    [form.projectIds, projectById],
  );
  const scopeDirty = React.useMemo(() => {
    if (!savedForm) return false;
    const current = new Set(form.projectIds);
    const saved = new Set(savedForm.projectIds);
    return current.size !== saved.size || [...current].some((projectId) => !saved.has(projectId));
  }, [form.projectIds, savedForm]);

  const projectLabelForId = React.useCallback(
    (projectId: string): string => {
      const project = projectById.get(projectId);
      return project ? projectOptionLabel(project) : projectId;
    },
    [projectById],
  );

  const timeoutText = form.timeoutSeconds.trim();
  const timeoutNumber = Number(timeoutText);
  const timeoutInvalid =
    !/^\d+$/.test(timeoutText) ||
    !Number.isSafeInteger(timeoutNumber) ||
    timeoutNumber < MIN_TIMEOUT_SECONDS ||
    timeoutNumber > MAX_TIMEOUT_SECONDS;
  const defaultProjectInvalid = form.defaultProjectId !== "" && !form.projectIds.includes(form.defaultProjectId);
  const formProblem = React.useMemo(() => {
    if (!settings) return null;
    if (!settings.configured) return t("vulnhubProjectsPanel.validation.unconfigured");
    if (defaultProjectInvalid) return t("vulnhubProjectsPanel.validation.defaultProject");
    if (timeoutInvalid) return t("vulnhubProjectsPanel.validation.timeout");
    return null;
  }, [settings, defaultProjectInvalid, timeoutInvalid, t]);

  const allListedSelected = projects.length > 0 && projects.every((project) => form.projectIds.includes(project.id));
  const showProjectCount = projects.length > 0 || (orphanProjectIds.length > 0 && !projectsLoading);
  const showOrphanProjects = orphanProjectIds.length > 0 && (projects.length > 0 || !projectsLoading);
  const configError = (settings?.config_error ?? "").trim();
  const taskInitialLoading = (tasksLoading && !tasksLoaded) || (taskProjectsLoading && !taskProjectsLoaded);

  const applySettings = React.useCallback((next: VulnhubSettings) => {
    setSettings(next);
    setForm(formFromSettings(next));
  }, []);

  const applySectionResults = React.useCallback(
    (
      projectsResult: PromiseSettledResult<VulnhubProjectList>,
      tasksResult: PromiseSettledResult<{ tasks: Task[] }>,
      mapResult: PromiseSettledResult<VulnhubTaskProjects>,
    ) => {
      if (projectsResult.status === "fulfilled") {
        setProjects(Array.isArray(projectsResult.value.items) ? projectsResult.value.items : []);
        setProjectsLoaded(true);
        setProjectsError(null);
      } else {
        setProjectsError(projectsResult.reason);
      }
      if (tasksResult.status === "fulfilled") {
        setTasks(Array.isArray(tasksResult.value.tasks) ? tasksResult.value.tasks : []);
        setTasksLoaded(true);
        setTasksError(null);
      } else {
        setTasksError(tasksResult.reason);
      }
      if (mapResult.status === "fulfilled") {
        setTaskProjects(mapResult.value.task_projects ?? {});
        setTaskProjectsLoaded(true);
        setTaskProjectsError(null);
      } else {
        setTaskProjectsError(mapResult.reason);
      }
    },
    [],
  );

  const loadAll = React.useCallback(
    async (mode: "initial" | "refresh" = "refresh") => {
      const seq = ++loadSeqRef.current;
      if (mode === "initial") setLoading(true);
      else setRefreshing(true);
      setLoadError(null);
      setProjectsLoading(true);
      setProjectsError(null);
      setTasksLoading(true);
      setTasksError(null);
      setTaskProjectsLoading(true);
      setTaskProjectsError(null);
      try {
        const [settingsResult, projectsResult, tasksResult, mapResult] = await Promise.allSettled([
          api.vulnhubSettings(),
          api.vulnhubProjects(),
          api.tasks(),
          api.vulnhubTaskProjects(),
        ]);
        if (!aliveRef.current || seq !== loadSeqRef.current) return;
        if (settingsResult.status === "fulfilled" && settingsResult.value) {
          applySettings(settingsResult.value);
          setLoaded(true);
          setLoadError(null);
          setRestartRequired(false);
          setRestartWarning(false);
          setFormError(null);
          setTaskDrafts({});
        } else {
          setSettings(null);
          setForm(EMPTY_FORM);
          setLoaded(false);
          setLoadError(
            settingsResult.status === "rejected" ? settingsResult.reason : "vulnhubProjectsPanel.emptySettings",
          );
        }
        applySectionResults(projectsResult, tasksResult, mapResult);
        setLastLoadedAt(Date.now());
      } finally {
        if (aliveRef.current && seq === loadSeqRef.current) {
          setLoading(false);
          setRefreshing(false);
          setProjectsLoading(false);
          setTasksLoading(false);
          setTaskProjectsLoading(false);
        }
      }
    },
    [applySectionResults, applySettings],
  );

  /** Refresh everything except settings after a policy save or a restart. */
  const refreshNonSettings = React.useCallback(async () => {
    const seq = ++loadSeqRef.current;
    setProjectsLoading(true);
    setProjectsError(null);
    setTasksLoading(true);
    setTasksError(null);
    setTaskProjectsLoading(true);
    setTaskProjectsError(null);
    try {
      const [projectsResult, tasksResult, mapResult] = await Promise.allSettled([
        api.vulnhubProjects(),
        api.tasks(),
        api.vulnhubTaskProjects(),
      ]);
      if (!aliveRef.current || seq !== loadSeqRef.current) return;
      applySectionResults(projectsResult, tasksResult, mapResult);
      setLastLoadedAt(Date.now());
    } finally {
      if (aliveRef.current && seq === loadSeqRef.current) {
        setProjectsLoading(false);
        setTasksLoading(false);
        setTaskProjectsLoading(false);
      }
    }
  }, [applySectionResults]);

  const loadProjects = React.useCallback(async () => {
    setProjectsLoading(true);
    setProjectsError(null);
    try {
      const result = await api.vulnhubProjects();
      if (!aliveRef.current) return;
      setProjects(Array.isArray(result.items) ? result.items : []);
      setProjectsLoaded(true);
      setProjectsError(null);
      setLastLoadedAt(Date.now());
    } catch (error) {
      if (aliveRef.current) setProjectsError(error);
    } finally {
      if (aliveRef.current) setProjectsLoading(false);
    }
  }, []);

  const loadTaskSection = React.useCallback(async () => {
    setTasksLoading(true);
    setTasksError(null);
    setTaskProjectsLoading(true);
    setTaskProjectsError(null);
    try {
      const [tasksResult, mapResult] = await Promise.allSettled([api.tasks(), api.vulnhubTaskProjects()]);
      if (!aliveRef.current) return;
      if (tasksResult.status === "fulfilled") {
        setTasks(Array.isArray(tasksResult.value.tasks) ? tasksResult.value.tasks : []);
        setTasksLoaded(true);
        setTasksError(null);
      } else {
        setTasksError(tasksResult.reason);
      }
      if (mapResult.status === "fulfilled") {
        setTaskProjects(mapResult.value.task_projects ?? {});
        setTaskProjectsLoaded(true);
        setTaskProjectsError(null);
      } else {
        setTaskProjectsError(mapResult.reason);
      }
      setLastLoadedAt(Date.now());
    } finally {
      if (aliveRef.current) {
        setTasksLoading(false);
        setTaskProjectsLoading(false);
      }
    }
  }, []);

  React.useEffect(() => {
    aliveRef.current = true;
    void loadAll("initial");
    return () => {
      aliveRef.current = false;
    };
  }, [loadAll]);

  /**
   * Poll /health and the settings endpoint every 2 seconds (up to 60s) after a
   * restart request. A successful response must be preceded by a failure, or
   * the quiet period must have elapsed, so a delayed exit is not mistaken for
   * a completed restart.
   */
  const waitForRestart = React.useCallback(async () => {
    setRestarting(true);
    setRestartWarning(false);
    const startedAt = Date.now();
    const deadline = startedAt + RESTART_TIMEOUT_MS;
    let sawDown = false;
    while (Date.now() < deadline) {
      await sleep(RESTART_POLL_MS);
      if (!aliveRef.current) return;
      try {
        const health = await api.health();
        if (!health?.ok) {
          sawDown = true;
          continue;
        }
        const next = await api.vulnhubSettings();
        if (!next) continue;
        if (!sawDown && Date.now() - startedAt < RESTART_MIN_QUIET_MS) continue;
        if (!aliveRef.current) return;
        applySettings(next);
        setLoaded(true);
        setLoadError(null);
        setRestartRequired(false);
        setRestartWarning(false);
        setFormError(null);
        setTaskDrafts({});
        await refreshNonSettings();
        if (!aliveRef.current) return;
        setRestarting(false);
        toast.success(liveT("vulnhubProjectsPanel.restartDone"));
        return;
      } catch {
        sawDown = true;
      }
    }
    if (!aliveRef.current) return;
    setRestarting(false);
    setRestartWarning(true);
    toast.error(liveT("vulnhubProjectsPanel.restartTimeout"));
  }, [applySettings, liveT, refreshNonSettings]);

  const refreshAll = () => {
    void loadAll(loaded ? "refresh" : "initial");
  };

  const updateForm = (patch: Partial<PolicyFormState>) => {
    setForm((prev) => ({ ...prev, ...patch }));
    setFormError(null);
  };

  const toggleProject = (projectId: string, checked: boolean) => {
    setForm((prev) => {
      let nextIds: string[];
      if (checked) {
        nextIds = prev.projectIds.includes(projectId) ? prev.projectIds : [...prev.projectIds, projectId];
      } else {
        nextIds = prev.projectIds.filter((item) => item !== projectId);
      }
      return {
        ...prev,
        projectIds: nextIds,
        // A default project must stay inside the selected set; clear it when deselected.
        defaultProjectId:
          prev.defaultProjectId !== "" && nextIds.includes(prev.defaultProjectId) ? prev.defaultProjectId : "",
      };
    });
    setFormError(null);
  };

  const selectAllProjects = () => {
    setForm((prev) => {
      const merged = [...prev.projectIds];
      for (const project of projects) {
        if (project.id && !merged.includes(project.id)) merged.push(project.id);
      }
      return { ...prev, projectIds: merged };
    });
    setFormError(null);
  };

  const clearAllProjects = () => {
    setForm((prev) => ({ ...prev, projectIds: [], defaultProjectId: "" }));
    setFormError(null);
  };

  const handleDefaultProjectChange = (value: string) => {
    setForm((prev) => ({
      ...prev,
      defaultProjectId: value !== DEFAULT_PROJECT_NONE && prev.projectIds.includes(value) ? value : "",
    }));
    setFormError(null);
  };

  const submit = async (restart: boolean) => {
    if (!settings || saving !== null || restarting || refreshing || sectionLoading || anyTaskSaving) return;
    if (formProblem) {
      setFormError(formProblem);
      toast.error(formProblem);
      return;
    }
    setFormError(null);
    setSaving(restart ? "restart" : "save");
    setRestartWarning(false);
    try {
      const result = await api.saveVulnhubSettings(buildPayload(form, restart));
      if (!aliveRef.current) return;
      const nextSettings = result.settings ?? (await api.vulnhubSettings());
      if (!aliveRef.current) return;
      applySettings(nextSettings);
      setLoaded(true);
      setLoadError(null);
      setTaskDrafts({});
      setRestartRequired((prev) => prev || Boolean(result.restart_required));
      if (restart && result.restart_requested !== false) {
        setSaving(null);
        await waitForRestart();
        return;
      }
      await refreshNonSettings();
      if (!aliveRef.current) return;
      if (restart) {
        toast.success(liveT("vulnhubProjectsPanel.savedNoRestart"));
      } else if (result.restart_required) {
        toast.success(liveT("vulnhubProjectsPanel.savedRestartRequired"));
      } else {
        toast.success(liveT("vulnhubProjectsPanel.saveSuccess"));
      }
    } catch (error) {
      if (!aliveRef.current) return;
      const failure = liveT("vulnhubProjectsPanel.saveFailed", { message: errorDetail(error, liveT) });
      setFormError(failure);
      toast.error(failure);
    } finally {
      if (aliveRef.current) setSaving(null);
    }
  };

  const changeTaskProject = async (task: Task, requestedProjectId: string) => {
    if (!settings || busy || refreshing || sectionLoading) return;
    const taskId = String(task.id);
    if (savingTasks[taskId]) return;
    const taskLabel = taskDisplayName(task);
    const stored = taskProjects[taskId] ?? "";
    const draft = taskDrafts[taskId];
    const currentRaw = draft ?? stored;
    const currentEffective = authorizedProjectIds.includes(currentRaw) ? currentRaw : "";
    const nextProjectId = requestedProjectId.trim();
    if (nextProjectId === currentEffective) return;
    if (nextProjectId !== "" && !authorizedProjectIds.includes(nextProjectId)) return;

    setTaskDrafts((prev) => ({ ...prev, [taskId]: nextProjectId }));
    setSavingTasks((prev) => ({ ...prev, [taskId]: true }));
    try {
      const result = await api.saveVulnhubTaskProject(taskId, nextProjectId);
      if (!aliveRef.current) return;
      setTaskProjects(result.task_projects ?? {});
      setTaskProjectsLoaded(true);
      setTaskProjectsError(null);
      if (nextProjectId !== "") {
        toast.success(
          liveT("vulnhubProjectsPanel.tasks.saved", {
            task: taskLabel,
            project: projectLabelForId(nextProjectId),
          }),
        );
      } else {
        toast.success(liveT("vulnhubProjectsPanel.tasks.cleared", { task: taskLabel }));
      }
    } catch (error) {
      if (!aliveRef.current) return;
      toast.error(
        liveT("vulnhubProjectsPanel.tasks.saveFailed", {
          task: taskLabel,
          message: errorDetail(error, liveT),
        }),
      );
    } finally {
      if (aliveRef.current) {
        setSavingTasks((prev) => {
          const next = { ...prev };
          delete next[taskId];
          return next;
        });
        setTaskDrafts((prev) => {
          const next = { ...prev };
          delete next[taskId];
          return next;
        });
      }
    }
  };

  let saveRestartLabel = t("vulnhubProjectsPanel.saveAndRestart");
  if (saving === "restart") saveRestartLabel = t("vulnhubProjectsPanel.savingAndRestarting");
  else if (restarting) saveRestartLabel = t("vulnhubProjectsPanel.restartingButton");
  const saveRestartBusy = saving === "restart" || restarting;

  return (
    <Card
      id={id === "" ? undefined : id}
      role="region"
      aria-labelledby="vulnhub-projects-panel-heading"
      className={cn("scroll-mt-24", className)}
    >
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 items-start gap-3">
          <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg border bg-muted/60 text-foreground">
            <ListChecksIcon className="size-4" aria-hidden="true" />
          </div>
          <div className="min-w-0 flex-1 space-y-1">
            <CardTitle
              id="vulnhub-projects-panel-heading"
              className="flex flex-wrap items-center gap-2 text-base leading-snug"
            >
              <span>{t("vulnhubProjectsPanel.title")}</span>
              {loaded && settings ? (
                <Badge variant={configured ? "secondary" : "outline"} className="font-normal text-[10px]">
                  {configured
                    ? t("vulnhubProjectsPanel.badge.configured")
                    : t("vulnhubProjectsPanel.badge.unconfigured")}
                </Badge>
              ) : null}
            </CardTitle>
            <CardDescription className="leading-relaxed">{t("vulnhubProjectsPanel.description")}</CardDescription>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={refreshAll}
            disabled={!canRefresh}
            title={t("vulnhubProjectsPanel.refreshHint")}
            aria-busy={loading || refreshing || undefined}
          >
            <RefreshCwIcon className={cn("size-3.5", (loading || refreshing) && "animate-spin")} aria-hidden="true" />
            {refreshing ? t("vulnhubProjectsPanel.refreshing") : t("vulnhubProjectsPanel.refresh")}
          </Button>
        </div>
      </CardHeader>

      <CardContent className="space-y-6">
        {loading && !loaded ? (
          <div className="space-y-4" aria-busy="true">
            <p className="flex items-center gap-2 text-muted-foreground text-sm" role="status">
              <Loader2Icon className="size-4 animate-spin" aria-hidden="true" />
              {t("vulnhubProjectsPanel.loading")}
            </p>
            <Skeleton className="h-28 w-full rounded-xl" />
            <div className="space-y-2">
              <Skeleton className="h-4 w-36" />
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-2/3" />
            </div>
            <div className="space-y-2">
              <Skeleton className="h-4 w-28" />
              <div className="grid gap-2 sm:grid-cols-2">
                <Skeleton className="h-16 w-full rounded-lg" />
                <Skeleton className="h-16 w-full rounded-lg" />
              </div>
            </div>
          </div>
        ) : null}

        {loadError !== null && !loaded ? (
          <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
            <CircleAlertIcon />
            <AlertTitle>{t("vulnhubProjectsPanel.loadFailedTitle")}</AlertTitle>
            <AlertDescription className="space-y-2">
              <p className="break-all">
                {t("vulnhubProjectsPanel.loadFailed", { message: errorDetail(loadError, t) })}
              </p>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => void loadAll("initial")}
                disabled={loading}
              >
                <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} aria-hidden="true" />
                {t("vulnhubProjectsPanel.reload")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}

        {loaded && settings ? (
          <>
            {configError !== "" ? (
              <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                <CircleAlertIcon />
                <AlertTitle>{t("vulnhubProjectsPanel.configErrorTitle")}</AlertTitle>
                <AlertDescription className="space-y-2">
                  <p className="break-all">{t("vulnhubProjectsPanel.configErrorBody", { message: configError })}</p>
                  <Button asChild size="sm" variant="outline">
                    <Link href="/system/settings#vulnhub">
                      <PlugZapIcon className="size-3.5" aria-hidden="true" />
                      {t("vulnhubProjectsPanel.openConnectionSettings")}
                    </Link>
                  </Button>
                </AlertDescription>
              </Alert>
            ) : null}

            {!configured && configError === "" ? (
              <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
                <TriangleAlertIcon />
                <AlertTitle>{t("vulnhubProjectsPanel.unconfiguredTitle")}</AlertTitle>
                <AlertDescription className="space-y-2 text-amber-900/80 dark:text-amber-100/80">
                  <p>{t("vulnhubProjectsPanel.unconfiguredBody")}</p>
                  <Button asChild size="sm" variant="outline">
                    <Link href="/system/settings#vulnhub">
                      <PlugZapIcon className="size-3.5" aria-hidden="true" />
                      {t("vulnhubProjectsPanel.openConnectionSettings")}
                    </Link>
                  </Button>
                </AlertDescription>
              </Alert>
            ) : null}

            <form
              noValidate
              onSubmit={(event) => {
                event.preventDefault();
                void submit(false);
              }}
              className="space-y-5"
              aria-busy={busy || refreshing || anyTaskSaving || undefined}
            >
              {/* ---- Project authorization ---- */}
              <section className="space-y-3" aria-labelledby="vulnhub-projects-auth-heading">
                <SectionHeading
                  id="vulnhub-projects-auth-heading"
                  icon={CableIcon}
                  title={t("vulnhubProjectsPanel.projects.title")}
                  description={t("vulnhubProjectsPanel.projects.description")}
                />
                <p className="flex items-start gap-1.5 rounded-lg border border-dashed bg-muted/20 px-3 py-2 text-muted-foreground text-xs leading-relaxed">
                  <ListChecksIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                  <span>{t("vulnhubProjectsPanel.projects.note")}</span>
                </p>

                {!configured ? (
                  <p className="flex items-start gap-1.5 rounded-lg border bg-muted/20 px-3 py-2.5 text-muted-foreground text-xs leading-relaxed">
                    <PlugZapIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                    <span>{t("vulnhubProjectsPanel.projects.unconfigured")}</span>
                  </p>
                ) : null}

                {configured && projectsError ? (
                  <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                    <CircleAlertIcon />
                    <AlertTitle>{t("vulnhubProjectsPanel.projects.loadFailedTitle")}</AlertTitle>
                    <AlertDescription className="space-y-2">
                      <p className="break-all">
                        {t("vulnhubProjectsPanel.projects.loadFailed", {
                          message: errorDetail(projectsError, t),
                        })}
                      </p>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => void loadProjects()}
                        disabled={projectsLoading || busy || refreshing}
                      >
                        <RefreshCwIcon
                          className={cn("size-3.5", projectsLoading && "animate-spin")}
                          aria-hidden="true"
                        />
                        {t("vulnhubProjectsPanel.projects.reload")}
                      </Button>
                    </AlertDescription>
                  </Alert>
                ) : null}

                {configured && projectsLoading && projects.length === 0 ? (
                  <div className="space-y-2" aria-busy="true">
                    <p className="flex items-center gap-2 text-muted-foreground text-xs" role="status">
                      <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                      {t("vulnhubProjectsPanel.projects.loading")}
                    </p>
                    <Skeleton className="h-14 w-full rounded-lg" />
                    <Skeleton className="h-14 w-full rounded-lg" />
                  </div>
                ) : null}

                {showProjectCount ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-muted-foreground text-xs tabular-nums">
                      {t("vulnhubProjectsPanel.projects.selected", { count: form.projectIds.length })}
                    </span>
                    <div className="flex items-center gap-1.5">
                      <Button
                        type="button"
                        size="xs"
                        variant="outline"
                        onClick={selectAllProjects}
                        disabled={!canEditPolicy || allListedSelected}
                      >
                        {t("vulnhubProjectsPanel.projects.selectAll")}
                      </Button>
                      <Button
                        type="button"
                        size="xs"
                        variant="ghost"
                        onClick={clearAllProjects}
                        disabled={!canEditPolicy || form.projectIds.length === 0}
                      >
                        {t("vulnhubProjectsPanel.projects.clearAll")}
                      </Button>
                    </div>
                  </div>
                ) : null}

                {projects.length > 0 ? (
                  <fieldset
                    className="m-0 grid min-w-0 gap-2 border-0 p-0 sm:grid-cols-2"
                    aria-label={t("vulnhubProjectsPanel.projects.title")}
                  >
                    {projects.map((project) => {
                      const checked = form.projectIds.includes(project.id);
                      const phaseRaw = (project.phase || project.project_phase || "").trim();
                      const statusRaw = (project.status || "").trim();
                      const primaryState = phaseLabel(phaseRaw || statusRaw, t);
                      const secondaryState =
                        phaseRaw !== "" && statusRaw !== "" && statusRaw.toLowerCase() !== phaseRaw.toLowerCase()
                          ? phaseLabel(statusRaw, t)
                          : "";
                      const name = (project.name ?? "").trim();
                      const code = (project.code ?? "").trim();
                      const title = name || code || project.id;
                      const showCode = code !== "" && code !== title && code !== project.id;
                      return (
                        <label
                          key={project.id}
                          htmlFor={`vulnhub-project-${project.id}`}
                          className={cn(
                            "flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors",
                            checked ? "border-primary/50 bg-primary/5" : "border-border bg-card hover:bg-muted/40",
                            !canEditPolicy && "cursor-not-allowed opacity-60",
                          )}
                        >
                          <Checkbox
                            id={`vulnhub-project-${project.id}`}
                            className="mt-0.5"
                            checked={checked}
                            disabled={!canEditPolicy}
                            onCheckedChange={(value) => toggleProject(project.id, value === true)}
                          />
                          <span className="min-w-0 flex-1 space-y-1">
                            <span className="flex flex-wrap items-center gap-1.5">
                              <span className="break-all font-medium text-sm leading-snug">{title}</span>
                              {primaryState !== "" ? (
                                <Badge variant="secondary" className="font-normal text-[10px]">
                                  {primaryState}
                                </Badge>
                              ) : null}
                              {secondaryState !== "" ? (
                                <Badge variant="outline" className="font-normal text-[10px]">
                                  {secondaryState}
                                </Badge>
                              ) : null}
                            </span>
                            <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-muted-foreground text-xs">
                              {showCode ? <code className="font-mono">{code}</code> : null}
                              {showCode ? <span aria-hidden="true">·</span> : null}
                              <span className="truncate font-mono text-[11px]" title={project.id}>
                                {project.id}
                              </span>
                            </span>
                          </span>
                        </label>
                      );
                    })}
                  </fieldset>
                ) : null}

                {projects.length === 0 && configured && projectsLoaded && !projectsError && !projectsLoading ? (
                  <div className="flex flex-col items-center gap-1.5 rounded-lg border border-dashed bg-muted/20 px-4 py-6 text-center">
                    <ListChecksIcon className="size-5 text-muted-foreground/60" aria-hidden="true" />
                    <p className="font-medium text-sm">{t("vulnhubProjectsPanel.projects.empty")}</p>
                    <p className="max-w-md text-muted-foreground text-xs leading-relaxed">
                      {t("vulnhubProjectsPanel.projects.emptyHint")}
                    </p>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="mt-1"
                      onClick={() => void loadProjects()}
                      disabled={projectsLoading || busy || refreshing}
                    >
                      <RefreshCwIcon className={cn("size-3.5", projectsLoading && "animate-spin")} aria-hidden="true" />
                      {t("vulnhubProjectsPanel.projects.reload")}
                    </Button>
                  </div>
                ) : null}

                {showOrphanProjects ? (
                  <div className="space-y-1.5">
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      {projectsLoaded
                        ? t("vulnhubProjectsPanel.projects.fallbackDetail")
                        : t("vulnhubProjectsPanel.projects.fallback")}
                    </p>
                    <div className="space-y-1.5">
                      {orphanProjectIds.map((projectId) => (
                        <label
                          key={projectId}
                          htmlFor={`vulnhub-project-fallback-${projectId}`}
                          className={cn(
                            "flex items-center gap-2.5 rounded-lg border border-dashed bg-muted/20 px-3 py-2",
                            !canEditPolicy && "cursor-not-allowed opacity-60",
                          )}
                        >
                          <Checkbox
                            id={`vulnhub-project-fallback-${projectId}`}
                            checked={form.projectIds.includes(projectId)}
                            disabled={!canEditPolicy}
                            onCheckedChange={(value) => toggleProject(projectId, value === true)}
                          />
                          <span className="min-w-0 flex-1 truncate font-mono text-xs" title={projectId}>
                            {projectId}
                          </span>
                          <Badge variant="outline" className="shrink-0 font-normal text-[10px]">
                            {t("vulnhubProjectsPanel.projects.fallbackBadge")}
                          </Badge>
                        </label>
                      ))}
                    </div>
                  </div>
                ) : null}
              </section>

              <Separator />

              {/* ---- Default submission policy ---- */}
              <section className="space-y-3" aria-labelledby="vulnhub-projects-policy-heading">
                <SectionHeading
                  id="vulnhub-projects-policy-heading"
                  icon={ShieldCheckIcon}
                  title={t("vulnhubProjectsPanel.policy.title")}
                  description={t("vulnhubProjectsPanel.policy.description")}
                />

                <div className="divide-y">
                  <SettingRow
                    htmlFor="vulnhub-default-project"
                    title={t("vulnhubProjectsPanel.defaultProject.label")}
                    description={
                      form.projectIds.length === 0
                        ? t("vulnhubProjectsPanel.defaultProject.noProjects")
                        : t("vulnhubProjectsPanel.defaultProject.help")
                    }
                    descriptionId="vulnhub-default-project-help"
                    error={defaultProjectInvalid ? t("vulnhubProjectsPanel.validation.defaultProject") : undefined}
                    errorId="vulnhub-default-project-error"
                    control={
                      <Select
                        value={form.defaultProjectId || DEFAULT_PROJECT_NONE}
                        onValueChange={handleDefaultProjectChange}
                        disabled={!canEditPolicy || form.projectIds.length === 0}
                      >
                        <SelectTrigger
                          id="vulnhub-default-project"
                          className="w-full sm:w-72"
                          aria-label={t("vulnhubProjectsPanel.defaultProject.label")}
                          aria-describedby={
                            defaultProjectInvalid
                              ? "vulnhub-default-project-help vulnhub-default-project-error"
                              : "vulnhub-default-project-help"
                          }
                          aria-invalid={defaultProjectInvalid || undefined}
                        >
                          <SelectValue placeholder={t("vulnhubProjectsPanel.defaultProject.placeholder")} />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value={DEFAULT_PROJECT_NONE}>
                            {t("vulnhubProjectsPanel.defaultProject.none")}
                          </SelectItem>
                          {form.projectIds.map((projectId) => (
                            <SelectItem key={projectId} value={projectId}>
                              {projectLabelForId(projectId)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    }
                  />

                  <SettingRow
                    htmlFor="vulnhub-auto-submit"
                    title={t("vulnhubProjectsPanel.autoSubmit.label")}
                    description={t("vulnhubProjectsPanel.autoSubmit.help")}
                    descriptionId="vulnhub-auto-submit-help"
                    control={
                      <Switch
                        id="vulnhub-auto-submit"
                        checked={form.autoSubmit}
                        onCheckedChange={(checked) => updateForm({ autoSubmit: checked })}
                        disabled={!canEditPolicy}
                        aria-describedby="vulnhub-auto-submit-help"
                      />
                    }
                  />

                  <SettingRow
                    htmlFor="vulnhub-block-new"
                    title={t("vulnhubProjectsPanel.blockNewInRetest.label")}
                    description={t("vulnhubProjectsPanel.blockNewInRetest.help")}
                    descriptionId="vulnhub-block-new-help"
                    control={
                      <Switch
                        id="vulnhub-block-new"
                        checked={form.blockNewInRetest}
                        onCheckedChange={(checked) => updateForm({ blockNewInRetest: checked })}
                        disabled={!canEditPolicy}
                        aria-describedby="vulnhub-block-new-help"
                      />
                    }
                  />

                  <SettingRow
                    htmlFor="vulnhub-bulk-async"
                    title={t("vulnhubProjectsPanel.bulkAsync.label")}
                    description={t("vulnhubProjectsPanel.bulkAsync.help")}
                    descriptionId="vulnhub-bulk-async-help"
                    control={
                      <Switch
                        id="vulnhub-bulk-async"
                        checked={form.bulkAsync}
                        onCheckedChange={(checked) => updateForm({ bulkAsync: checked })}
                        disabled={!canEditPolicy}
                        aria-describedby="vulnhub-bulk-async-help"
                      />
                    }
                  />

                  <SettingRow
                    htmlFor="vulnhub-scope-guard"
                    title={t("vulnhubProjectsPanel.scopeGuard.label")}
                    badge={
                      <Badge variant="outline" className="font-normal text-[10px]">
                        {t("vulnhubProjectsPanel.restartBadge")}
                      </Badge>
                    }
                    description={t("vulnhubProjectsPanel.scopeGuard.help")}
                    descriptionId="vulnhub-scope-guard-help"
                    control={
                      <Switch
                        id="vulnhub-scope-guard"
                        checked={form.scopeGuard}
                        onCheckedChange={(checked) => updateForm({ scopeGuard: checked })}
                        disabled={!canEditPolicy}
                        aria-describedby="vulnhub-scope-guard-help"
                      />
                    }
                  />

                  <SettingRow
                    htmlFor="vulnhub-timeout"
                    title={t("vulnhubProjectsPanel.timeout.label")}
                    description={t("vulnhubProjectsPanel.timeout.help")}
                    descriptionId="vulnhub-timeout-help"
                    error={timeoutInvalid ? t("vulnhubProjectsPanel.validation.timeout") : undefined}
                    errorId="vulnhub-timeout-error"
                    control={
                      <div className="flex items-center gap-1.5">
                        <Input
                          id="vulnhub-timeout"
                          type="number"
                          inputMode="numeric"
                          min={MIN_TIMEOUT_SECONDS}
                          max={MAX_TIMEOUT_SECONDS}
                          step={1}
                          value={form.timeoutSeconds}
                          onChange={(event) => updateForm({ timeoutSeconds: event.target.value })}
                          disabled={!canEditPolicy}
                          aria-invalid={timeoutInvalid || undefined}
                          aria-describedby={
                            timeoutInvalid ? "vulnhub-timeout-help vulnhub-timeout-error" : "vulnhub-timeout-help"
                          }
                          className="w-24 text-right tabular-nums"
                        />
                        <span className="text-muted-foreground text-xs">{t("vulnhubProjectsPanel.timeout.unit")}</span>
                      </div>
                    }
                  />
                </div>

                {formError ? (
                  <p
                    role="alert"
                    className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2.5 text-destructive text-sm"
                  >
                    <CircleAlertIcon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                    <span className="min-w-0 break-all">{formError}</span>
                  </p>
                ) : null}

                {restarting ? (
                  <div
                    role="status"
                    aria-live="polite"
                    className="flex items-start gap-2.5 rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 text-sky-800 dark:text-sky-200"
                  >
                    <Loader2Icon className="mt-0.5 size-4 shrink-0 animate-spin" aria-hidden="true" />
                    <div className="min-w-0 space-y-0.5">
                      <p className="font-medium text-sm">{t("vulnhubProjectsPanel.restartingTitle")}</p>
                      <p className="text-xs leading-relaxed">{t("vulnhubProjectsPanel.restartingBody")}</p>
                    </div>
                  </div>
                ) : null}

                {!restarting && restartRequired ? (
                  <div className="flex flex-col gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 sm:flex-row sm:items-center sm:justify-between">
                    <div className="flex items-start gap-2.5 text-amber-900 dark:text-amber-100">
                      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                      <div className="min-w-0 space-y-0.5">
                        <p className="font-medium text-sm">{t("vulnhubProjectsPanel.restartRequiredTitle")}</p>
                        <p className="text-xs leading-relaxed">{t("vulnhubProjectsPanel.restartRequiredBody")}</p>
                      </div>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="shrink-0"
                      onClick={() => void submit(true)}
                      disabled={!canEditPolicy || formProblem !== null}
                    >
                      <RotateCcwIcon className="size-3.5" aria-hidden="true" />
                      {t("vulnhubProjectsPanel.restartNow")}
                    </Button>
                  </div>
                ) : null}

                {restartWarning ? (
                  <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                    <TriangleAlertIcon />
                    <AlertDescription>{t("vulnhubProjectsPanel.restartWarning")}</AlertDescription>
                  </Alert>
                ) : null}

                <div className="flex flex-col gap-3 border-t pt-4 sm:flex-row sm:items-center sm:justify-between">
                  <div className="flex flex-wrap items-center gap-2 text-xs" aria-live="polite">
                    {restarting ? (
                      <span className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-300">
                        <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                        {t("vulnhubProjectsPanel.restartingButton")}
                      </span>
                    ) : null}
                    {!restarting && restartRequired ? (
                      <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-300">
                        <Clock3Icon className="size-3.5" aria-hidden="true" />
                        {t("vulnhubProjectsPanel.savedNeedsRestart")}
                      </span>
                    ) : null}
                    {!restarting && !restartRequired && dirty ? (
                      <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-300">
                        <span className="size-1.5 rounded-full bg-amber-500" aria-hidden="true" />
                        {t("vulnhubProjectsPanel.unsaved")}
                      </span>
                    ) : null}
                    {!restarting && !restartRequired && !dirty ? (
                      <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                        <CheckCircle2Icon className="size-3.5" aria-hidden="true" />
                        {t("vulnhubProjectsPanel.allSaved")}
                      </span>
                    ) : null}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      onClick={() => void submit(true)}
                      disabled={!canEditPolicy || formProblem !== null}
                      title={t("vulnhubProjectsPanel.saveAndRestartHint")}
                    >
                      {saveRestartBusy ? (
                        <Loader2Icon className="size-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <RotateCcwIcon className="size-4" aria-hidden="true" />
                      )}
                      {saveRestartLabel}
                    </Button>
                    <Button type="submit" disabled={!canEditPolicy || !dirty || formProblem !== null}>
                      {saving === "save" ? (
                        <Loader2Icon className="size-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <SaveIcon className="size-4" aria-hidden="true" />
                      )}
                      {saving === "save" ? t("vulnhubProjectsPanel.saving") : t("vulnhubProjectsPanel.save")}
                    </Button>
                  </div>
                </div>
              </section>
            </form>

            <Separator />

            {/* ---- Per-task sync project ---- */}
            <section className="space-y-3" aria-labelledby="vulnhub-projects-tasks-heading">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <SectionHeading
                  id="vulnhub-projects-tasks-heading"
                  icon={LayersIcon}
                  title={t("vulnhubProjectsPanel.tasks.title")}
                  description={t("vulnhubProjectsPanel.tasks.description")}
                />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="shrink-0"
                  onClick={() => void loadTaskSection()}
                  disabled={loading || refreshing || busy || anyTaskSaving || tasksLoading || taskProjectsLoading}
                  title={t("vulnhubProjectsPanel.tasks.reload")}
                >
                  <RefreshCwIcon
                    className={cn("size-3.5", (tasksLoading || taskProjectsLoading) && "animate-spin")}
                    aria-hidden="true"
                  />
                  {tasksLoading || taskProjectsLoading
                    ? t("vulnhubProjectsPanel.tasks.refreshing")
                    : t("vulnhubProjectsPanel.tasks.reload")}
                </Button>
              </div>

              <p className="flex items-start gap-1.5 rounded-lg border border-dashed bg-muted/20 px-3 py-2 text-muted-foreground text-xs leading-relaxed">
                <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                <span>{t("vulnhubProjectsPanel.tasks.shareNote")}</span>
              </p>

              {scopeDirty && configured ? (
                <p className="flex items-start gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/5 px-3 py-2 text-sky-900 text-xs leading-relaxed dark:text-sky-100">
                  <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                  <span>{t("vulnhubProjectsPanel.tasks.unsavedScopeHint")}</span>
                </p>
              ) : null}

              {configured && authorizedProjectIds.length === 0 && !tasksLoading && !taskProjectsLoading ? (
                <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
                  <TriangleAlertIcon />
                  <AlertDescription className="text-amber-900/80 dark:text-amber-100/80">
                    {t("vulnhubProjectsPanel.tasks.noAuthorized")}
                  </AlertDescription>
                </Alert>
              ) : null}

              {tasksError ? (
                <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                  <CircleAlertIcon />
                  <AlertTitle>{t("vulnhubProjectsPanel.tasks.loadFailedTitle")}</AlertTitle>
                  <AlertDescription className="space-y-2">
                    <p className="break-all">
                      {t("vulnhubProjectsPanel.tasks.loadFailed", { message: errorDetail(tasksError, t) })}
                    </p>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void loadTaskSection()}
                      disabled={tasksLoading || taskProjectsLoading || busy || refreshing || anyTaskSaving}
                    >
                      <RefreshCwIcon className={cn("size-3.5", tasksLoading && "animate-spin")} aria-hidden="true" />
                      {t("vulnhubProjectsPanel.tasks.retry")}
                    </Button>
                  </AlertDescription>
                </Alert>
              ) : null}

              {taskProjectsError ? (
                <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                  <CircleAlertIcon />
                  <AlertTitle>{t("vulnhubProjectsPanel.tasks.mapLoadFailedTitle")}</AlertTitle>
                  <AlertDescription className="space-y-2">
                    <p className="break-all">
                      {t("vulnhubProjectsPanel.tasks.mapLoadFailed", {
                        message: errorDetail(taskProjectsError, t),
                      })}
                    </p>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => void loadTaskSection()}
                      disabled={tasksLoading || taskProjectsLoading || busy || refreshing || anyTaskSaving}
                    >
                      <RefreshCwIcon
                        className={cn("size-3.5", taskProjectsLoading && "animate-spin")}
                        aria-hidden="true"
                      />
                      {t("vulnhubProjectsPanel.tasks.retry")}
                    </Button>
                  </AlertDescription>
                </Alert>
              ) : null}

              {taskInitialLoading ? (
                <div className="space-y-2 rounded-xl border bg-muted/10 p-3" aria-busy="true">
                  <p className="flex items-center gap-2 text-muted-foreground text-xs" role="status">
                    <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                    {t("vulnhubProjectsPanel.tasks.loading")}
                  </p>
                  {["task-row-1", "task-row-2", "task-row-3"].map((key) => (
                    <div key={key} className="flex items-center gap-3 py-1.5">
                      <Skeleton className="h-4 w-1/3" />
                      <Skeleton className="ml-auto h-8 w-40 rounded-lg" />
                    </div>
                  ))}
                </div>
              ) : null}

              {!taskInitialLoading && tasks.length === 0 && tasksLoaded && !tasksError ? (
                <div className="flex flex-col items-center gap-1.5 rounded-xl border border-dashed bg-muted/20 px-4 py-8 text-center">
                  <LayersIcon className="size-5 text-muted-foreground/60" aria-hidden="true" />
                  <p className="font-medium text-sm">{t("vulnhubProjectsPanel.tasks.empty")}</p>
                  <p className="max-w-md text-muted-foreground text-xs leading-relaxed">
                    {t("vulnhubProjectsPanel.tasks.emptyHint")}
                  </p>
                </div>
              ) : null}

              {!taskInitialLoading && tasks.length > 0 ? (
                <div className="overflow-hidden rounded-xl border bg-card">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b bg-muted/20 px-3 py-2 text-muted-foreground text-xs sm:px-4">
                    <span className="tabular-nums">
                      {t("vulnhubProjectsPanel.tasks.count", { count: tasks.length })}
                    </span>
                    {anyTaskSaving ? (
                      <span
                        className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-300"
                        role="status"
                        aria-live="polite"
                      >
                        <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                        {t("vulnhubProjectsPanel.tasks.savingRow")}
                      </span>
                    ) : null}
                  </div>
                  <ul className="m-0 list-none divide-y p-0">
                    {tasks.map((task) => {
                      const taskId = String(task.id);
                      const label = taskDisplayName(task);
                      const stored = taskProjects[taskId] ?? "";
                      const draft = taskDrafts[taskId];
                      const raw = draft ?? stored;
                      const isStale = raw !== "" && !authorizedProjectIds.includes(raw);
                      const selected = raw !== "" && !isStale ? raw : TASK_PROJECT_DEFAULT;
                      const rowSaving = Boolean(savingTasks[taskId]);
                      const selectDisabled = !canEditTask || authorizedProjectIds.length === 0 || rowSaving;
                      return (
                        <li
                          key={task.id}
                          className="flex flex-col gap-3 px-3 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4 sm:px-4"
                        >
                          <div className="flex min-w-0 items-start gap-2.5">
                            <span
                              className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted/50 text-muted-foreground"
                              aria-hidden="true"
                            >
                              <LayersIcon className="size-3.5" />
                            </span>
                            <div className="min-w-0 space-y-1">
                              <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                                <span
                                  className="line-clamp-2 break-words font-medium text-sm leading-snug"
                                  title={label}
                                >
                                  {label}
                                </span>
                                <StatusBadge domain="task" value={task.status} stopReason={task.stop_reason} dot />
                              </div>
                              <p className="text-muted-foreground text-xs tabular-nums">
                                <span className="font-mono">#{task.id}</span>
                              </p>
                            </div>
                          </div>

                          <div className="flex min-w-0 flex-col gap-1.5 sm:shrink-0 sm:items-end">
                            <div className="flex items-center gap-2">
                              <Select
                                value={selected}
                                onValueChange={(value) => {
                                  const nextProjectId = value === TASK_PROJECT_DEFAULT ? "" : value;
                                  void changeTaskProject(task, nextProjectId);
                                }}
                                disabled={selectDisabled}
                              >
                                <SelectTrigger
                                  id={`vulnhub-task-project-${task.id}`}
                                  className="w-full sm:w-72"
                                  aria-label={t("vulnhubProjectsPanel.tasks.selectLabel", { task: label })}
                                  aria-busy={rowSaving || undefined}
                                >
                                  <SelectValue placeholder={t("vulnhubProjectsPanel.tasks.selectPlaceholder")} />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value={TASK_PROJECT_DEFAULT}>
                                    {t("vulnhubProjectsPanel.tasks.useDefault")}
                                  </SelectItem>
                                  {authorizedProjectIds.map((projectId) => (
                                    <SelectItem key={projectId} value={projectId}>
                                      {projectLabelForId(projectId)}
                                    </SelectItem>
                                  ))}
                                </SelectContent>
                              </Select>
                              {rowSaving ? (
                                <span
                                  className="inline-flex items-center text-muted-foreground"
                                  role="status"
                                  aria-live="polite"
                                >
                                  <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                                  <span className="sr-only">{t("vulnhubProjectsPanel.tasks.savingRow")}</span>
                                </span>
                              ) : null}
                            </div>
                            {isStale ? (
                              <p className="max-w-72 text-amber-700 text-xs leading-relaxed sm:text-right dark:text-amber-400">
                                {t("vulnhubProjectsPanel.tasks.staleHint")}
                              </p>
                            ) : null}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ) : null}
            </section>

            {lastLoadedAt !== null ? (
              <p className="text-muted-foreground text-xs tabular-nums">
                {t("vulnhubProjectsPanel.updatedAt", { time: formatTimestamp(lastLoadedAt, locale) })}
              </p>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}

export default VulnhubProjectsPanel;
