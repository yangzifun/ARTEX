"use client";

import * as React from "react";

import Link from "next/link";

import type { TFunction } from "i18next";
import {
  ArrowLeftIcon,
  CableIcon,
  CircleAlertIcon,
  FolderKanbanIcon,
  InfoIcon,
  LayersIcon,
  Link2Icon,
  ListChecksIcon,
  Loader2Icon,
  PencilIcon,
  PlugZapIcon,
  RefreshCwIcon,
  SaveIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
  UnlinkIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type { Task, VulnhubProject, VulnhubProjectSyncRule, VulnhubProjectSyncRules, VulnhubStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

const MIN_TIMEOUT_SECONDS = 1;
const MAX_TIMEOUT_SECONDS = 300;
const DEFAULT_RULE_FALLBACK: VulnhubProjectSyncRule = {
  auto_submit: true,
  bulk_async: true,
  timeout_seconds: 30,
};

const useIsomorphicLayoutEffect = typeof window !== "undefined" ? React.useLayoutEffect : React.useEffect;

type LoadMode = "initial" | "refresh";

interface RuleDraft {
  autoSubmit: boolean;
  bulkAsync: boolean;
  timeoutSeconds: string;
}

interface PendingBind {
  taskId: string;
  projectId: string;
}

interface BoardProjectNode {
  id: string;
  /** null means the project is bound by a task but is no longer in the authorized list. */
  project: VulnhubProject | null;
  revoked: boolean;
}

interface Connector {
  key: string;
  taskId: string;
  projectId: string;
  path: string;
  startX: number;
  startY: number;
  endX: number;
  endY: number;
  revoked: boolean;
}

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

function roundCoordinate(value: number): number {
  return Math.round(value * 100) / 100;
}

function normalizeTaskProjectMap(raw: Record<string, string> | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [taskId, projectId] of Object.entries(raw)) {
    const key = taskId.trim();
    const value = typeof projectId === "string" ? projectId.trim() : "";
    if (key !== "" && value !== "") out[key] = value;
  }
  return out;
}

function normalizeProjectSyncRule(
  raw: Partial<VulnhubProjectSyncRule> | null | undefined,
  fallback: VulnhubProjectSyncRule,
): VulnhubProjectSyncRule {
  const timeout = Number(raw?.timeout_seconds);
  return {
    auto_submit: typeof raw?.auto_submit === "boolean" ? raw.auto_submit : fallback.auto_submit,
    bulk_async: typeof raw?.bulk_async === "boolean" ? raw.bulk_async : fallback.bulk_async,
    timeout_seconds:
      Number.isInteger(timeout) && timeout >= MIN_TIMEOUT_SECONDS && timeout <= MAX_TIMEOUT_SECONDS
        ? timeout
        : fallback.timeout_seconds,
  };
}

function normalizeProjectSync(value: VulnhubProjectSyncRules | null | undefined): VulnhubProjectSyncRules {
  const defaults = normalizeProjectSyncRule(value?.defaults, DEFAULT_RULE_FALLBACK);
  const rules: Record<string, VulnhubProjectSyncRule> = {};
  const rawRules = value?.rules && typeof value.rules === "object" ? value.rules : {};
  for (const [projectId, rule] of Object.entries(rawRules)) {
    const key = projectId.trim();
    if (key === "") continue;
    rules[key] = normalizeProjectSyncRule(rule, defaults);
  }
  return { ok: value?.ok !== false, rules, defaults };
}

function resolveProjectRule(sync: VulnhubProjectSyncRules | null, projectId: string): VulnhubProjectSyncRule {
  const defaults = sync?.defaults ?? DEFAULT_RULE_FALLBACK;
  return normalizeProjectSyncRule(sync?.rules[projectId], defaults);
}

function draftFromRule(rule: VulnhubProjectSyncRule): RuleDraft {
  return {
    autoSubmit: rule.auto_submit,
    bulkAsync: rule.bulk_async,
    timeoutSeconds: String(rule.timeout_seconds),
  };
}

function sameRuleDraft(draft: RuleDraft, saved: VulnhubProjectSyncRule): boolean {
  return (
    draft.autoSubmit === saved.auto_submit &&
    draft.bulkAsync === saved.bulk_async &&
    draft.timeoutSeconds.trim() === String(saved.timeout_seconds)
  );
}

function parseTimeoutSeconds(value: string): number | null {
  const text = value.trim();
  if (!/^\d+$/.test(text)) return null;
  const seconds = Number(text);
  if (!Number.isSafeInteger(seconds) || seconds < MIN_TIMEOUT_SECONDS || seconds > MAX_TIMEOUT_SECONDS) {
    return null;
  }
  return seconds;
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
  const name = (task.name || "").trim();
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
 * localizedError plus the structured details the VulnHub API returns on
 * validation failures (field / missing) and the API error code.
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

function SectionErrorAlert({
  title,
  message,
  retryLabel,
  onRetry,
  retryDisabled,
  retryBusy,
}: {
  title: string;
  message: string;
  retryLabel: string;
  onRetry: () => void;
  retryDisabled?: boolean;
  retryBusy?: boolean;
}) {
  return (
    <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
      <CircleAlertIcon />
      <AlertTitle>{title}</AlertTitle>
      <AlertDescription className="space-y-2">
        <p className="break-all">{message}</p>
        <Button type="button" variant="outline" size="sm" onClick={onRetry} disabled={retryDisabled}>
          <RefreshCwIcon className={cn("size-3.5", retryBusy && "animate-spin")} aria-hidden="true" />
          {retryLabel}
        </Button>
      </AlertDescription>
    </Alert>
  );
}

function RuleSwitchRow({
  id,
  label,
  description,
  checked,
  disabled,
  onCheckedChange,
}: {
  id: string;
  label: string;
  description: string;
  checked: boolean;
  disabled: boolean;
  onCheckedChange: (checked: boolean) => void;
}) {
  return (
    <div className="flex items-start justify-between gap-3">
      <div className="min-w-0 space-y-0.5">
        <Label htmlFor={id} className="cursor-pointer font-medium text-xs leading-snug">
          {label}
        </Label>
        <p id={`${id}-help`} className="text-muted-foreground text-[11px] leading-relaxed">
          {description}
        </p>
      </div>
      <Switch
        id={id}
        checked={checked}
        onCheckedChange={onCheckedChange}
        disabled={disabled}
        aria-describedby={`${id}-help`}
      />
    </div>
  );
}

/**
 * VulnHub Sync → Sync rules.
 *
 * A two-column connection board: tasks on the left, projects on the right.
 * Select a task, then click a project (or drag the task onto it) to set its
 * one project binding. Projects are the currently authorized projects plus any
 * project still referenced by a saved binding but no longer authorized (shown
 * amber; sync paused, binding kept). Submission behavior is configured per
 * project; there is no global policy and no default-project fallback.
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

  const [status, setStatus] = React.useState<VulnhubStatus | null>(null);
  const [statusError, setStatusError] = React.useState<unknown>(null);

  const [projects, setProjects] = React.useState<VulnhubProject[]>([]);
  const [projectsLoaded, setProjectsLoaded] = React.useState(false);
  const [projectsError, setProjectsError] = React.useState<unknown>(null);

  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [tasksLoaded, setTasksLoaded] = React.useState(false);
  const [tasksError, setTasksError] = React.useState<unknown>(null);

  const [taskProjects, setTaskProjects] = React.useState<Record<string, string>>({});
  const [taskProjectsError, setTaskProjectsError] = React.useState<unknown>(null);

  const [projectSync, setProjectSync] = React.useState<VulnhubProjectSyncRules | null>(null);
  const [projectSyncLoaded, setProjectSyncLoaded] = React.useState(false);
  const [projectSyncError, setProjectSyncError] = React.useState<unknown>(null);

  const [ruleDrafts, setRuleDrafts] = React.useState<Record<string, RuleDraft>>({});
  const [ruleErrors, setRuleErrors] = React.useState<Record<string, string>>({});
  const [savingRule, setSavingRule] = React.useState<string | null>(null);
  const [editRuleProjectId, setEditRuleProjectId] = React.useState<string | null>(null);

  const [selectedTaskId, setSelectedTaskId] = React.useState<string | null>(null);
  const [pendingBind, setPendingBind] = React.useState<PendingBind | null>(null);
  const [draggingTaskId, setDraggingTaskId] = React.useState<string | null>(null);
  const [dragOverProjectId, setDragOverProjectId] = React.useState<string | null>(null);

  const [loading, setLoading] = React.useState(true);
  const [loaded, setLoaded] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [lastLoadedAt, setLastLoadedAt] = React.useState<number | null>(null);

  const [connectors, setConnectors] = React.useState<Connector[]>([]);
  const boardRef = React.useRef<HTMLDivElement>(null);
  const aliveRef = React.useRef(true);
  const loadSeqRef = React.useRef(0);

  const configured = statusError === null && status !== null ? Boolean(status.configured) : null;
  const pendingBinding = pendingBind !== null;
  const bindLocked = pendingBinding || savingRule !== null || refreshing || loading || !loaded;
  const ruleLocked = pendingBinding || savingRule !== null || refreshing || loading || !loaded;
  const canRefresh = !loading && !refreshing && savingRule === null && pendingBind === null;
  const allFailed = Boolean(statusError && projectsError && tasksError && taskProjectsError && projectSyncError);

  const projectNodes = React.useMemo<BoardProjectNode[]>(() => {
    const authorizedIds = new Set(projects.map((project) => project.id));
    const revokedIds = new Set<string>();
    if (projectsLoaded) {
      for (const projectId of Object.values(taskProjects)) {
        const value = projectId.trim();
        if (value !== "" && !authorizedIds.has(value)) revokedIds.add(value);
      }
    }
    const nodes: BoardProjectNode[] = projects.map((project) => ({
      id: project.id,
      project,
      revoked: false,
    }));
    for (const projectId of [...revokedIds].sort()) {
      nodes.push({ id: projectId, project: null, revoked: true });
    }
    return nodes;
  }, [projects, projectsLoaded, taskProjects]);

  const projectNodeById = React.useMemo(() => new Map(projectNodes.map((node) => [node.id, node])), [projectNodes]);
  const projectLabelById = React.useMemo(
    () => new Map(projectNodes.map((node) => [node.id, node.project ? projectOptionLabel(node.project) : node.id])),
    [projectNodes],
  );
  const projectLabelFor = React.useCallback(
    (projectId: string): string => projectLabelById.get(projectId) ?? projectId,
    [projectLabelById],
  );

  const effectiveTaskProjects = React.useMemo<Record<string, string>>(() => {
    if (!pendingBind) return taskProjects;
    return { ...taskProjects, [pendingBind.taskId]: pendingBind.projectId };
  }, [pendingBind, taskProjects]);

  const selectedTask = React.useMemo(
    () => (selectedTaskId === null ? null : (tasks.find((task) => String(task.id) === selectedTaskId) ?? null)),
    [selectedTaskId, tasks],
  );
  const selectedTaskKey = selectedTask ? String(selectedTask.id) : "";
  const selectedTaskLabel = selectedTask ? taskDisplayName(selectedTask) : "";
  const selectedTaskProjectId = selectedTaskKey !== "" ? (effectiveTaskProjects[selectedTaskKey] ?? "") : "";

  const loadAll = React.useCallback(async (mode: LoadMode = "refresh") => {
    const seq = ++loadSeqRef.current;
    if (mode === "initial") setLoading(true);
    else setRefreshing(true);
    setStatusError(null);
    setProjectsError(null);
    setTasksError(null);
    setTaskProjectsError(null);
    setProjectSyncError(null);
    try {
      const [statusResult, projectsResult, tasksResult, mapResult, syncResult] = await Promise.allSettled([
        api.vulnhubStatus(),
        api.vulnhubProjects(),
        api.tasks(),
        api.vulnhubTaskProjects(),
        api.vulnhubProjectSync(),
      ]);
      if (!aliveRef.current || seq !== loadSeqRef.current) return;

      if (statusResult.status === "fulfilled") {
        setStatus(statusResult.value);
        setStatusError(null);
      } else {
        setStatusError(statusResult.reason);
      }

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
        setTaskProjects(normalizeTaskProjectMap(mapResult.value.task_projects));
        setTaskProjectsError(null);
      } else {
        setTaskProjectsError(mapResult.reason);
      }

      if (syncResult.status === "fulfilled") {
        setProjectSync(normalizeProjectSync(syncResult.value));
        setProjectSyncLoaded(true);
        setProjectSyncError(null);
      } else {
        setProjectSyncError(syncResult.reason);
      }

      setRuleDrafts({});
      setRuleErrors({});
      setPendingBind(null);
      setDraggingTaskId(null);
      setDragOverProjectId(null);
      setLastLoadedAt(Date.now());
    } finally {
      if (aliveRef.current && seq === loadSeqRef.current) {
        setLoading(false);
        setRefreshing(false);
        setLoaded(true);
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

  React.useEffect(() => {
    if (selectedTaskId !== null && !tasks.some((task) => String(task.id) === selectedTaskId)) {
      setSelectedTaskId(null);
    }
  }, [selectedTaskId, tasks]);

  const refreshAll = () => {
    void loadAll("refresh");
  };

  const computeConnectors = React.useCallback(() => {
    const board = boardRef.current;
    if (!board) {
      setConnectors((prev) => (prev.length === 0 ? prev : []));
      return;
    }
    const boardRect = board.getBoundingClientRect();
    if (boardRect.width <= 0) return;

    const taskRects = new Map<string, DOMRect>();
    board.querySelectorAll<HTMLElement>("[data-sync-task-id]").forEach((element) => {
      const taskId = element.dataset.syncTaskId;
      if (taskId) taskRects.set(taskId, element.getBoundingClientRect());
    });
    const projectRects = new Map<string, DOMRect>();
    board.querySelectorAll<HTMLElement>("[data-sync-project-id]").forEach((element) => {
      const projectId = element.dataset.syncProjectId;
      if (projectId) projectRects.set(projectId, element.getBoundingClientRect());
    });
    const revokedById = new Map(projectNodes.map((node) => [node.id, node.revoked]));
    const taskIds = new Set(tasks.map((task) => String(task.id)));

    const next: Connector[] = [];
    for (const [taskId, rawProjectId] of Object.entries(effectiveTaskProjects)) {
      if (!taskIds.has(taskId)) continue;
      const projectId = rawProjectId.trim();
      if (projectId === "") continue;
      const taskRect = taskRects.get(taskId);
      const projectRect = projectRects.get(projectId);
      if (!taskRect || !projectRect) continue;
      // Connectors are drawn for the side-by-side desktop columns. When the
      // columns stack on narrow screens the task cards carry the same
      // relationship as text ("Connected to …"), so skip the crossing lines.
      if (projectRect.left < taskRect.right - 1) continue;

      const startX = roundCoordinate(taskRect.right - boardRect.left);
      const startY = roundCoordinate(taskRect.top - boardRect.top + taskRect.height / 2);
      const endX = roundCoordinate(projectRect.left - boardRect.left);
      const endY = roundCoordinate(projectRect.top - boardRect.top + projectRect.height / 2);
      const bend = Math.max(24, (endX - startX) / 2);
      const path = `M ${startX} ${startY} C ${roundCoordinate(startX + bend)} ${startY}, ${roundCoordinate(endX - bend)} ${endY}, ${endX} ${endY}`;
      next.push({
        key: `${taskId}->${projectId}`,
        taskId,
        projectId,
        path,
        startX,
        startY,
        endX,
        endY,
        revoked: revokedById.get(projectId) === true,
      });
    }
    setConnectors((prev) => (JSON.stringify(prev) === JSON.stringify(next) ? prev : next));
  }, [effectiveTaskProjects, projectNodes, tasks]);

  useIsomorphicLayoutEffect(() => {
    computeConnectors();
  }, [computeConnectors]);

  React.useEffect(() => {
    const board = boardRef.current;
    if (!board) return;
    const handleResize = () => computeConnectors();
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      observer = new ResizeObserver(handleResize);
      observer.observe(board);
      board.querySelectorAll("[data-sync-task-id], [data-sync-project-id]").forEach((node) => observer?.observe(node));
    }
    window.addEventListener("resize", handleResize);
    const frame = window.requestAnimationFrame(handleResize);
    return () => {
      window.cancelAnimationFrame(frame);
      window.removeEventListener("resize", handleResize);
      observer?.disconnect();
    };
  }, [computeConnectors]);

  const toggleTaskSelection = (taskId: string) => {
    if (bindLocked) return;
    setSelectedTaskId((prev) => (prev === taskId ? null : taskId));
  };

  const bindTaskToProject = async (taskId: string, projectId: string) => {
    if (bindLocked) return;
    const task = tasks.find((item) => String(item.id) === taskId);
    const node = projectNodeById.get(projectId);
    if (!task || !node || node.revoked) return;
    if ((taskProjects[taskId] ?? "") === projectId) return;

    const taskLabel = taskDisplayName(task);
    const projectLabel = projectLabelFor(projectId);
    setSelectedTaskId(taskId);
    setPendingBind({ taskId, projectId });
    try {
      const result = await api.saveVulnhubTaskProject(taskId, projectId);
      if (!aliveRef.current) return;
      setTaskProjects(normalizeTaskProjectMap(result.task_projects));
      setTaskProjectsError(null);
      toast.success(liveT("vulnhubProjectsPanel.tasks.bindSuccess", { task: taskLabel, project: projectLabel }));
    } catch (error) {
      if (!aliveRef.current) return;
      toast.error(
        liveT("vulnhubProjectsPanel.tasks.bindFailed", {
          task: taskLabel,
          project: projectLabel,
          message: errorDetail(error, liveT),
        }),
      );
    } finally {
      if (aliveRef.current) setPendingBind(null);
    }
  };

  const activateProject = (node: BoardProjectNode) => {
    if (bindLocked) return;
    if (!selectedTask) {
      toast.info(liveT("vulnhubProjectsPanel.selection.pickTaskFirst"));
      return;
    }
    if (node.revoked) {
      toast.info(liveT("vulnhubProjectsPanel.selection.revokedTarget"));
      return;
    }
    void bindTaskToProject(selectedTaskKey, node.id);
  };

  const handleProjectCardClick = (event: React.MouseEvent<HTMLLIElement>, node: BoardProjectNode) => {
    const target = event.target;
    if (target instanceof Element && target.closest("button, input, label, form")) return;
    activateProject(node);
  };

  const handleTaskDragStart = (event: React.DragEvent<HTMLButtonElement>, taskId: string) => {
    if (bindLocked) {
      event.preventDefault();
      return;
    }
    setSelectedTaskId(taskId);
    setDraggingTaskId(taskId);
    event.dataTransfer.effectAllowed = "link";
    event.dataTransfer.setData("text/plain", taskId);
  };

  const handleTaskDragEnd = () => {
    setDraggingTaskId(null);
    setDragOverProjectId(null);
  };

  const handleProjectDragOver = (event: React.DragEvent<HTMLLIElement>, node: BoardProjectNode) => {
    if (draggingTaskId === null) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = node.revoked ? "none" : "link";
    setDragOverProjectId(node.revoked ? null : node.id);
  };

  const handleProjectDragLeave = (event: React.DragEvent<HTMLLIElement>, node: BoardProjectNode) => {
    const next = event.relatedTarget;
    if (next instanceof Node && event.currentTarget.contains(next)) return;
    setDragOverProjectId((prev) => (prev === node.id ? null : prev));
  };

  const handleProjectDrop = (event: React.DragEvent<HTMLLIElement>, node: BoardProjectNode) => {
    if (draggingTaskId === null) return;
    event.preventDefault();
    const taskId = draggingTaskId;
    setDraggingTaskId(null);
    setDragOverProjectId(null);
    if (node.revoked) {
      toast.info(liveT("vulnhubProjectsPanel.selection.revokedTarget"));
      return;
    }
    void bindTaskToProject(taskId, node.id);
  };

  const updateRuleDraft = (projectId: string, patch: Partial<RuleDraft>) => {
    const fallback = draftFromRule(resolveProjectRule(projectSync, projectId));
    setRuleDrafts((prev) => ({
      ...prev,
      [projectId]: { ...(prev[projectId] ?? fallback), ...patch },
    }));
    setRuleErrors((prev) => {
      if (!(projectId in prev)) return prev;
      const next = { ...prev };
      delete next[projectId];
      return next;
    });
  };

  const saveProjectRule = async (projectId: string) => {
    if (ruleLocked) return false;
    const draft = ruleDrafts[projectId];
    if (!draft) return false;
    const timeoutSeconds = parseTimeoutSeconds(draft.timeoutSeconds);
    if (timeoutSeconds === null) return false;
    const saved = resolveProjectRule(projectSync, projectId);
    if (sameRuleDraft(draft, saved)) return false;

    const projectLabel = projectLabelFor(projectId);
    const rule: VulnhubProjectSyncRule = {
      auto_submit: draft.autoSubmit,
      bulk_async: draft.bulkAsync,
      timeout_seconds: timeoutSeconds,
    };
    setSavingRule(projectId);
    setRuleErrors((prev) => {
      if (!(projectId in prev)) return prev;
      const next = { ...prev };
      delete next[projectId];
      return next;
    });
    try {
      const result = await api.saveVulnhubProjectSync(projectId, rule);
      if (!aliveRef.current) return;
      const next = normalizeProjectSync(result);
      setProjectSync({
        ok: next.ok,
        rules: { ...(projectSync?.rules ?? {}), ...next.rules, [projectId]: next.rules[projectId] ?? rule },
        defaults: next.defaults,
      });
      setProjectSyncLoaded(true);
      setProjectSyncError(null);
      setRuleDrafts((prev) => {
        if (!(projectId in prev)) return prev;
        const updated = { ...prev };
        delete updated[projectId];
        return updated;
      });
      toast.success(liveT("vulnhubProjectsPanel.rules.saved", { project: projectLabel }));
      return true;
    } catch (error) {
      if (!aliveRef.current) return false;
      // Roll back the draft to the last saved rule; the error stays on the card.
      setRuleDrafts((prev) => {
        if (!(projectId in prev)) return prev;
        const updated = { ...prev };
        delete updated[projectId];
        return updated;
      });
      const failure = liveT("vulnhubProjectsPanel.rules.saveFailed", {
        project: projectLabel,
        message: errorDetail(error, liveT),
      });
      setRuleErrors((prev) => ({ ...prev, [projectId]: failure }));
      toast.error(failure);
      return false;
    } finally {
      if (aliveRef.current) setSavingRule(null);
    }
  };

  const editingNode = editRuleProjectId ? projectNodeById.get(editRuleProjectId) : undefined;
  if (editRuleProjectId !== null) {
    const editingProjectId = editRuleProjectId;
    const editingProject = editingNode?.project;
    const editingTitle = editingNode
      ? editingNode.revoked
        ? editingNode.id
        : (editingProject?.name || "").trim() || (editingProject?.code || "").trim() || editingNode.id
      : editingProjectId;
    const editingCode = (editingProject?.code || "").trim();
    const editingRevoked = Boolean(editingNode?.revoked);
    const editingPhase = editingNode && !editingNode.revoked
      ? phaseLabel((editingProject?.phase || editingProject?.project_phase || editingProject?.status || "").trim(), t)
      : "";
    const editingSavedRule = resolveProjectRule(projectSync, editingProjectId);
    const editingDraft = ruleDrafts[editingProjectId] ?? draftFromRule(editingSavedRule);
    const editingTimeout = parseTimeoutSeconds(editingDraft.timeoutSeconds);
    const editingTimeoutInvalid = editingTimeout === null;
    const editingDirty =
      ruleDrafts[editingProjectId] !== undefined && !sameRuleDraft(editingDraft, editingSavedRule);
    const editingSaving = savingRule === editingProjectId;
    const editingInputsDisabled = savingRule !== null || refreshing || loading || editingRevoked;
    const editingSaveDisabled =
      ruleLocked || editingRevoked || ruleDrafts[editingProjectId] === undefined || !editingDirty || editingTimeoutInvalid;
    const editingError = ruleErrors[editingProjectId];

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
              <PencilIcon className="size-4" aria-hidden="true" />
            </div>
            <div className="min-w-0 flex-1 space-y-1">
              <CardTitle id="vulnhub-projects-panel-heading" className="text-base leading-snug">
                {t("vulnhubProjectsPanel.edit.title")}
              </CardTitle>
              <CardDescription className="leading-relaxed">
                {t("vulnhubProjectsPanel.edit.description", { project: editingTitle })}
              </CardDescription>
            </div>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setEditRuleProjectId(null)}
            disabled={editingSaving}
          >
            <ArrowLeftIcon className="size-3.5" aria-hidden="true" />
            {t("vulnhubProjectsPanel.edit.back")}
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {!editingNode ? (
            <Alert>
              <CircleAlertIcon />
              <AlertDescription>{t("vulnhubProjectsPanel.edit.notFound")}</AlertDescription>
            </Alert>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/20 px-3 py-2.5">
                <span className="break-all font-medium text-sm">{editingTitle}</span>
                {editingPhase !== "" ? (
                  <Badge variant="secondary" className="font-normal text-[10px]">
                    {editingPhase}
                  </Badge>
                ) : null}
                {editingCode !== "" ? (
                  <code className="font-mono text-xs text-muted-foreground">{editingCode}</code>
                ) : null}
                <code className="font-mono text-[11px] text-muted-foreground">{editingNode.id}</code>
                {editingRevoked ? (
                  <Badge
                    variant="outline"
                    className="border-amber-500/50 bg-amber-500/10 font-normal text-[10px] text-amber-700 dark:text-amber-300"
                  >
                    {t("vulnhubProjectsPanel.projects.revokedBadge")}
                  </Badge>
                ) : null}
              </div>

              {editingRevoked ? (
                <p className="flex items-start gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-amber-900 text-xs leading-relaxed dark:text-amber-100">
                  <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                  <span>{t("vulnhubProjectsPanel.projects.revokedNote")}</span>
                </p>
              ) : null}

              <form
                noValidate
                onSubmit={(event) => {
                  event.preventDefault();
                  void (async () => {
                    const ok = await saveProjectRule(editingProjectId);
                    if (ok) setEditRuleProjectId(null);
                  })();
                }}
                className="space-y-4 rounded-lg border bg-muted/20 p-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="font-medium text-sm">{t("vulnhubProjectsPanel.rules.title")}</p>
                  {editingDirty ? (
                    <span className="inline-flex items-center gap-1 text-amber-700 text-[11px] dark:text-amber-300">
                      <span className="size-1.5 rounded-full bg-amber-500" aria-hidden="true" />
                      {t("vulnhubProjectsPanel.rules.unsaved")}
                    </span>
                  ) : null}
                </div>

                <RuleSwitchRow
                  id={`vulnhub-rule-auto-${editingProjectId}`}
                  label={t("vulnhubProjectsPanel.rules.autoSubmit.label")}
                  description={t("vulnhubProjectsPanel.rules.autoSubmit.help")}
                  checked={editingDraft.autoSubmit}
                  disabled={editingInputsDisabled}
                  onCheckedChange={(checked) => updateRuleDraft(editingProjectId, { autoSubmit: checked })}
                />

                <RuleSwitchRow
                  id={`vulnhub-rule-bulk-${editingProjectId}`}
                  label={t("vulnhubProjectsPanel.rules.bulkAsync.label")}
                  description={t("vulnhubProjectsPanel.rules.bulkAsync.help")}
                  checked={editingDraft.bulkAsync}
                  disabled={editingInputsDisabled}
                  onCheckedChange={(checked) => updateRuleDraft(editingProjectId, { bulkAsync: checked })}
                />

                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-end justify-between gap-2">
                    <div className="min-w-0 space-y-1">
                      <Label
                        htmlFor={`vulnhub-rule-timeout-${editingProjectId}`}
                        className="font-medium text-xs leading-snug"
                      >
                        {t("vulnhubProjectsPanel.rules.timeout.label")}
                      </Label>
                      <div className="flex items-center gap-1.5">
                        <Input
                          id={`vulnhub-rule-timeout-${editingProjectId}`}
                          type="number"
                          inputMode="numeric"
                          min={MIN_TIMEOUT_SECONDS}
                          max={MAX_TIMEOUT_SECONDS}
                          step={1}
                          value={editingDraft.timeoutSeconds}
                          onChange={(event) =>
                            updateRuleDraft(editingProjectId, { timeoutSeconds: event.target.value })
                          }
                          disabled={editingInputsDisabled}
                          aria-invalid={editingTimeoutInvalid || undefined}
                          aria-describedby={
                            editingTimeoutInvalid
                              ? `vulnhub-rule-timeout-help-${editingProjectId} vulnhub-rule-timeout-error-${editingProjectId}`
                              : `vulnhub-rule-timeout-help-${editingProjectId}`
                          }
                          className="h-8 w-24 text-right tabular-nums"
                        />
                        <span className="text-muted-foreground text-xs">
                          {t("vulnhubProjectsPanel.rules.timeout.unit")}
                        </span>
                      </div>
                    </div>
                    <Button type="submit" size="sm" variant="outline" disabled={editingSaveDisabled} className="shrink-0">
                      {editingSaving ? (
                        <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <SaveIcon className="size-3.5" aria-hidden="true" />
                      )}
                      {editingSaving
                        ? t("vulnhubProjectsPanel.rules.saving")
                        : t("vulnhubProjectsPanel.rules.save")}
                    </Button>
                  </div>
                  <p
                    id={`vulnhub-rule-timeout-help-${editingProjectId}`}
                    className="text-muted-foreground text-[11px] leading-relaxed"
                  >
                    {t("vulnhubProjectsPanel.rules.timeout.help")}
                  </p>
                  {editingTimeoutInvalid ? (
                    <p
                      id={`vulnhub-rule-timeout-error-${editingProjectId}`}
                      role="alert"
                      className="text-destructive text-xs leading-relaxed"
                    >
                      {t("vulnhubProjectsPanel.validation.timeout")}
                    </p>
                  ) : null}
                </div>

                {editingError ? (
                  <p
                    role="alert"
                    className="break-words rounded-md border border-destructive/30 bg-destructive/5 px-2 py-1.5 text-destructive text-xs leading-relaxed"
                  >
                    {editingError}
                  </p>
                ) : null}
              </form>

              <p className="text-muted-foreground text-xs leading-relaxed">
                {t("vulnhubProjectsPanel.rules.defaultsHint")}
              </p>
              <p className="rounded-md border bg-muted/20 px-3 py-2 text-muted-foreground text-xs leading-relaxed">
                {t("vulnhubProjectsPanel.rules.autoRetryHint")}
              </p>
            </>
          )}
        </CardContent>
      </Card>
    );
  }

  const retryLabel = t("vulnhubProjectsPanel.retry");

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
            <CardTitle id="vulnhub-projects-panel-heading" className="text-base leading-snug">
              {t("vulnhubProjectsPanel.title")}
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

      <CardContent className="space-y-4">
        {loading && !loaded ? (
          <div className="space-y-4" aria-busy="true">
            <p className="flex items-center gap-2 text-muted-foreground text-sm" role="status">
              <Loader2Icon className="size-4 animate-spin" aria-hidden="true" />
              {t("vulnhubProjectsPanel.loading")}
            </p>
            <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:gap-x-16">
              <div className="space-y-2.5">
                <Skeleton className="h-5 w-24" />
                <Skeleton className="h-24 w-full rounded-xl" />
                <Skeleton className="h-24 w-full rounded-xl" />
              </div>
              <div className="space-y-2.5">
                <Skeleton className="h-5 w-24" />
                <Skeleton className="h-48 w-full rounded-xl" />
              </div>
            </div>
          </div>
        ) : null}

        {loaded && allFailed ? (
          <SectionErrorAlert
            title={t("vulnhubProjectsPanel.loadFailedTitle")}
            message={t("vulnhubProjectsPanel.loadFailed", {
              message: errorDetail(statusError ?? projectsError, t),
            })}
            retryLabel={t("vulnhubProjectsPanel.reload")}
            onRetry={refreshAll}
            retryDisabled={!canRefresh}
            retryBusy={refreshing}
          />
        ) : null}

        {loaded && !allFailed ? (
          <>
            <div className="space-y-2 empty:hidden">
              {statusError !== null ? (
                <SectionErrorAlert
                  title={t("vulnhubProjectsPanel.status.loadFailedTitle")}
                  message={t("vulnhubProjectsPanel.status.loadFailed", {
                    message: errorDetail(statusError, t),
                  })}
                  retryLabel={retryLabel}
                  onRetry={refreshAll}
                  retryDisabled={!canRefresh}
                  retryBusy={refreshing}
                />
              ) : null}

              {configured === false ? (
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

              {projectsError !== null && configured !== false ? (
                <SectionErrorAlert
                  title={t("vulnhubProjectsPanel.projects.loadFailedTitle")}
                  message={t("vulnhubProjectsPanel.projects.loadFailed", {
                    message: errorDetail(projectsError, t),
                  })}
                  retryLabel={retryLabel}
                  onRetry={refreshAll}
                  retryDisabled={!canRefresh}
                  retryBusy={refreshing}
                />
              ) : null}

              {projectSyncError !== null ? (
                <SectionErrorAlert
                  title={t("vulnhubProjectsPanel.rules.loadFailedTitle")}
                  message={t("vulnhubProjectsPanel.rules.loadFailed", {
                    message: errorDetail(projectSyncError, t),
                  })}
                  retryLabel={retryLabel}
                  onRetry={refreshAll}
                  retryDisabled={!canRefresh}
                  retryBusy={refreshing}
                />
              ) : null}

              {tasksError !== null ? (
                <SectionErrorAlert
                  title={t("vulnhubProjectsPanel.tasks.loadFailedTitle")}
                  message={t("vulnhubProjectsPanel.tasks.loadFailed", {
                    message: errorDetail(tasksError, t),
                  })}
                  retryLabel={retryLabel}
                  onRetry={refreshAll}
                  retryDisabled={!canRefresh}
                  retryBusy={refreshing}
                />
              ) : null}

              {taskProjectsError !== null ? (
                <SectionErrorAlert
                  title={t("vulnhubProjectsPanel.tasks.mapLoadFailedTitle")}
                  message={t("vulnhubProjectsPanel.tasks.mapLoadFailed", {
                    message: errorDetail(taskProjectsError, t),
                  })}
                  retryLabel={retryLabel}
                  onRetry={refreshAll}
                  retryDisabled={!canRefresh}
                  retryBusy={refreshing}
                />
              ) : null}
            </div>

            <div
              className={cn(
                "flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs leading-relaxed",
                selectedTask
                  ? "border-primary/40 bg-primary/5 text-foreground"
                  : "border-dashed bg-muted/20 text-muted-foreground",
              )}
              aria-live="polite"
            >
              <p className="flex min-w-0 items-start gap-2">
                <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                <span className="min-w-0">
                  {selectedTask
                    ? t("vulnhubProjectsPanel.selection.selected", { task: selectedTaskLabel })
                    : t("vulnhubProjectsPanel.selection.none")}
                </span>
              </p>
              {selectedTask ? (
                <Button
                  type="button"
                  size="xs"
                  variant="outline"
                  className="shrink-0"
                  onClick={() => setSelectedTaskId(null)}
                >
                  {t("vulnhubProjectsPanel.selection.cancel")}
                </Button>
              ) : null}
            </div>

            <div ref={boardRef} className="relative">
              <svg
                aria-hidden="true"
                data-sync-connectors
                className="pointer-events-none absolute inset-0 z-10 h-full w-full overflow-visible"
              >
                {connectors.map((connector) => {
                  const color = connector.revoked ? "var(--color-amber-500, #f59e0b)" : "var(--primary, #3b82f6)";
                  return (
                    <g
                      key={connector.key}
                      data-task-id={connector.taskId}
                      data-project-id={connector.projectId}
                      data-revoked={connector.revoked ? "true" : undefined}
                    >
                      <path
                        d={connector.path}
                        fill="none"
                        style={{ stroke: color }}
                        strokeWidth={7}
                        strokeOpacity={0.08}
                        strokeLinecap="round"
                      />
                      <path
                        d={connector.path}
                        fill="none"
                        style={{ stroke: color }}
                        strokeWidth={2.25}
                        strokeLinecap="round"
                        strokeOpacity={connector.revoked ? 0.95 : 0.8}
                        strokeDasharray={connector.revoked ? "6 5" : undefined}
                      />
                      <circle cx={connector.startX} cy={connector.startY} r={3} style={{ fill: color }} />
                      <circle cx={connector.endX} cy={connector.endY} r={3.5} style={{ fill: color }} />
                    </g>
                  );
                })}
              </svg>

              <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] lg:gap-x-16 xl:gap-x-20">
                {/* ---- Tasks column ---- */}
                <section className="min-w-0 space-y-3" aria-labelledby="vulnhub-sync-tasks-heading">
                  <h3
                    id="vulnhub-sync-tasks-heading"
                    className="flex items-center gap-2 font-medium text-sm leading-snug"
                  >
                    <span
                      className="flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted/60 text-muted-foreground"
                      aria-hidden="true"
                    >
                      <LayersIcon className="size-3.5" />
                    </span>
                    <span>{t("vulnhubProjectsPanel.tasks.columnTitle")}</span>
                    <Badge variant="secondary" className="font-normal text-[11px] tabular-nums">
                      {tasks.length}
                    </Badge>
                  </h3>

                  {tasks.length === 0 && tasksLoaded && tasksError === null ? (
                    <div className="flex flex-col items-center gap-1.5 rounded-xl border border-dashed bg-muted/20 px-4 py-10 text-center">
                      <LayersIcon className="size-5 text-muted-foreground/60" aria-hidden="true" />
                      <p className="font-medium text-sm">{t("vulnhubProjectsPanel.tasks.empty")}</p>
                      <p className="max-w-sm text-muted-foreground text-xs leading-relaxed">
                        {t("vulnhubProjectsPanel.tasks.emptyHint")}
                      </p>
                    </div>
                  ) : null}

                  {tasks.length > 0 ? (
                    <ul className="m-0 grid list-none gap-2.5 p-0">
                      {tasks.map((task) => {
                        const taskId = String(task.id);
                        const label = taskDisplayName(task);
                        const projectId = effectiveTaskProjects[taskId] ?? "";
                        const bound = projectId !== "";
                        const boundNode = bound ? projectNodeById.get(projectId) : undefined;
                        const boundRevoked = boundNode?.revoked === true;
                        const boundLabel = bound ? projectLabelFor(projectId) : "";
                        const isSelected = selectedTaskId === taskId;
                        const isBinding = pendingBind?.taskId === taskId;
                        return (
                          <li key={task.id}>
                            <button
                              type="button"
                              data-sync-task-id={taskId}
                              aria-pressed={isSelected}
                              aria-busy={isBinding || undefined}
                              disabled={bindLocked}
                              draggable={!bindLocked}
                              onClick={() => toggleTaskSelection(taskId)}
                              onDragStart={(event) => handleTaskDragStart(event, taskId)}
                              onDragEnd={handleTaskDragEnd}
                              title={t("vulnhubProjectsPanel.tasks.dragTitle")}
                              className={cn(
                                "group flex w-full items-start rounded-xl border bg-card p-3 text-left transition-all outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-70",
                                isSelected
                                  ? "border-primary bg-primary/[0.04] ring-2 ring-primary/40"
                                  : "border-border hover:border-primary/40 hover:bg-muted/30",
                                isBinding && "cursor-wait",
                              )}
                            >
                              <span className="flex w-full min-w-0 items-start gap-2.5">
                                <span
                                  className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted/50 text-muted-foreground"
                                  aria-hidden="true"
                                >
                                  <LayersIcon className="size-3.5" />
                                </span>
                                <span className="min-w-0 flex-1 space-y-1">
                                  <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                                    <span
                                      className="line-clamp-2 break-words font-medium text-sm leading-snug"
                                      title={label}
                                    >
                                      {label}
                                    </span>
                                    <StatusBadge domain="task" value={task.status} stopReason={task.stop_reason} dot />
                                  </span>
                                  <span className="block text-muted-foreground text-xs tabular-nums">
                                    <span className="font-mono">#{task.id}</span>
                                  </span>
                                  <span
                                    className={cn(
                                      "flex items-start gap-1 text-xs leading-relaxed",
                                      bound
                                        ? boundRevoked
                                          ? "text-amber-700 dark:text-amber-400"
                                          : "text-emerald-700 dark:text-emerald-400"
                                        : "text-muted-foreground",
                                    )}
                                  >
                                    {bound ? (
                                      <Link2Icon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                                    ) : (
                                      <UnlinkIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                                    )}
                                    <span className="min-w-0 break-words">
                                      {bound
                                        ? boundRevoked
                                          ? t("vulnhubProjectsPanel.tasks.boundRevoked", { project: boundLabel })
                                          : t("vulnhubProjectsPanel.tasks.boundTo", { project: boundLabel })
                                        : t("vulnhubProjectsPanel.tasks.unboundHint")}
                                    </span>
                                    {isBinding ? (
                                      <span
                                        className="ml-1 inline-flex shrink-0 items-center text-muted-foreground"
                                        role="status"
                                        aria-live="polite"
                                      >
                                        <Loader2Icon className="size-3.5 animate-spin" aria-hidden="true" />
                                        <span className="sr-only">{t("vulnhubProjectsPanel.tasks.savingRow")}</span>
                                      </span>
                                    ) : null}
                                  </span>
                                </span>
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  ) : null}
                </section>

                {/* ---- Projects column ---- */}
                <section className="min-w-0 space-y-3" aria-labelledby="vulnhub-sync-projects-heading">
                  <h3
                    id="vulnhub-sync-projects-heading"
                    className="flex items-center gap-2 font-medium text-sm leading-snug"
                  >
                    <span
                      className="flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted/60 text-muted-foreground"
                      aria-hidden="true"
                    >
                      <FolderKanbanIcon className="size-3.5" />
                    </span>
                    <span>{t("vulnhubProjectsPanel.projects.columnTitle")}</span>
                    <Badge variant="secondary" className="font-normal text-[11px] tabular-nums">
                      {projectNodes.length}
                    </Badge>
                  </h3>

                  <p className="flex items-start gap-1.5 rounded-lg border border-dashed bg-muted/20 px-3 py-2 text-muted-foreground text-xs leading-relaxed">
                    <InfoIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                    <span>{t("vulnhubProjectsPanel.rules.defaultsHint")}</span>
                  </p>

                  {projectNodes.length === 0 && projectsLoaded && projectsError === null ? (
                    <div className="flex flex-col items-center gap-1.5 rounded-xl border border-dashed bg-muted/20 px-4 py-10 text-center">
                      <FolderKanbanIcon className="size-5 text-muted-foreground/60" aria-hidden="true" />
                      <p className="font-medium text-sm">{t("vulnhubProjectsPanel.projects.empty")}</p>
                      <p className="max-w-sm text-muted-foreground text-xs leading-relaxed">
                        {t("vulnhubProjectsPanel.projects.emptyHint")}
                      </p>
                    </div>
                  ) : null}

                  {projectNodes.length > 0 ? (
                    <ul className="m-0 grid list-none gap-2.5 p-0">
                      {projectNodes.map((node) => {
                        const project = node.project;
                        const name = (project?.name || "").trim();
                        const code = (project?.code || "").trim();
                        const title = node.revoked ? node.id : name || code || node.id;
                        const showCode = !node.revoked && code !== "" && code !== title && code !== node.id;
                        const phaseRaw = (project?.phase || project?.project_phase || "").trim();
                        const statusRaw = (project?.status || "").trim();
                        const primaryState = node.revoked ? "" : phaseLabel(phaseRaw || statusRaw, t);
                        const secondaryState =
                          !node.revoked &&
                          phaseRaw !== "" &&
                          statusRaw !== "" &&
                          statusRaw.toLowerCase() !== phaseRaw.toLowerCase()
                            ? phaseLabel(statusRaw, t)
                            : "";
                        const isSelectedProject = selectedTask !== null && selectedTaskProjectId === node.id;
                        const isDropTarget = dragOverProjectId === node.id && !node.revoked;
                        const savedRule = resolveProjectRule(projectSync, node.id);
                        const draft = ruleDrafts[node.id];
                        const currentDraft = draft ?? draftFromRule(savedRule);
                        const timeoutSeconds = parseTimeoutSeconds(currentDraft.timeoutSeconds);
                        const timeoutInvalid = timeoutSeconds === null;
                        const ruleDirty = draft !== undefined && !sameRuleDraft(draft, savedRule);
                        const ruleSaving = savingRule === node.id;
                        const ruleInputsDisabled = savingRule !== null || refreshing || loading;
                        const saveDisabled = ruleLocked || !draft || !ruleDirty || timeoutInvalid;
                        const ruleError = ruleErrors[node.id];

                        let cardTone = "border-border";
                        if (node.revoked) {
                          cardTone = "border-amber-500/50 bg-amber-500/[0.04]";
                        } else if (isDropTarget) {
                          cardTone = "border-primary bg-primary/[0.06] ring-2 ring-primary/50";
                        } else if (selectedTask !== null) {
                          cardTone = isSelectedProject
                            ? "border-primary bg-primary/[0.04] ring-2 ring-primary/40"
                            : "border-primary/40 hover:border-primary/70 hover:bg-primary/[0.03]";
                        }

                        return (
                          <li
                            key={node.id}
                            data-sync-project-id={node.id}
                            onDragOver={(event) => handleProjectDragOver(event, node)}
                            onDragLeave={(event) => handleProjectDragLeave(event, node)}
                            onDrop={(event) => handleProjectDrop(event, node)}
                            onClick={(event) => handleProjectCardClick(event, node)}
                            className={cn("relative rounded-xl border bg-card p-3 transition-all", cardTone)}
                          >
                            <div className="flex items-start gap-2">
                              <button
                                type="button"
                                disabled={bindLocked}
                                onClick={() => activateProject(node)}
                                aria-label={
                                  selectedTask !== null && !node.revoked
                                    ? t("vulnhubProjectsPanel.selection.connectLabel", {
                                        task: selectedTaskLabel,
                                        project: title,
                                      })
                                    : t("vulnhubProjectsPanel.projects.nodeAriaLabel", { project: title })
                                }
                                className="flex min-w-0 flex-1 items-start gap-2.5 rounded-lg text-left outline-none transition-colors focus-visible:ring-3 focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-70"
                              >
                                <span
                                  className={cn(
                                    "mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md border",
                                    node.revoked
                                      ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                                      : "bg-muted/50 text-muted-foreground",
                                  )}
                                  aria-hidden="true"
                                >
                                  {node.revoked ? (
                                    <ShieldAlertIcon className="size-3.5" />
                                  ) : (
                                    <FolderKanbanIcon className="size-3.5" />
                                  )}
                                </span>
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
                                    {node.revoked ? (
                                      <Badge
                                        variant="outline"
                                        className="border-amber-500/50 bg-amber-500/10 font-normal text-[10px] text-amber-700 dark:text-amber-300"
                                      >
                                        {t("vulnhubProjectsPanel.projects.revokedBadge")}
                                      </Badge>
                                    ) : null}
                                  </span>
                                  <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-muted-foreground text-xs">
                                    {showCode ? <code className="font-mono">{code}</code> : null}
                                    {showCode ? <span aria-hidden="true">·</span> : null}
                                    <span className="truncate font-mono text-[11px]" title={node.id}>
                                      {node.id}
                                    </span>
                                  </span>
                                </span>
                              </button>

                              {isDropTarget ? (
                                <Badge variant="default" className="shrink-0 font-normal text-[10px]">
                                  {t("vulnhubProjectsPanel.projects.dropBadge")}
                                </Badge>
                              ) : null}
                              {!isDropTarget && selectedTask !== null && !node.revoked ? (
                                <Badge
                                  variant={isSelectedProject ? "secondary" : "outline"}
                                  className="shrink-0 font-normal text-[10px]"
                                >
                                  {isSelectedProject
                                    ? t("vulnhubProjectsPanel.projects.connectedBadge")
                                    : t("vulnhubProjectsPanel.projects.connectBadge")}
                                </Badge>
                              ) : null}
                            </div>

                            {node.revoked ? (
                              <p className="mt-2 flex items-start gap-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-amber-900 text-xs leading-relaxed dark:text-amber-100">
                                <ShieldAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                                <span>{t("vulnhubProjectsPanel.projects.revokedNote")}</span>
                              </p>
                            ) : null}

                            {!node.revoked && projectSyncLoaded ? (
                              <div
                                className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/20 px-3 py-2.5"
                                onClick={(event) => event.stopPropagation()}
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <Badge variant="outline" className="font-normal text-[11px]">
                                    {t("vulnhubProjectsPanel.rules.autoSummary", {
                                      value: savedRule.auto_submit
                                        ? t("vulnhubProjectsPanel.rules.on")
                                        : t("vulnhubProjectsPanel.rules.off"),
                                    })}
                                  </Badge>
                                  <Badge variant="outline" className="font-normal text-[11px]">
                                    {t("vulnhubProjectsPanel.rules.bulkSummary", {
                                      value: savedRule.bulk_async
                                        ? t("vulnhubProjectsPanel.rules.on")
                                        : t("vulnhubProjectsPanel.rules.off"),
                                    })}
                                  </Badge>
                                  <Badge variant="outline" className="font-normal text-[11px]">
                                    {t("vulnhubProjectsPanel.rules.timeoutSummary", {
                                      value: savedRule.timeout_seconds,
                                    })}
                                  </Badge>
                                </div>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="outline"
                                  className="shrink-0"
                                  onClick={() => setEditRuleProjectId(node.id)}
                                >
                                  <PencilIcon className="size-3.5" aria-hidden="true" />
                                  {t("vulnhubProjectsPanel.rules.edit")}
                                </Button>
                              </div>
                            ) : null}

                            {!node.revoked && !projectSyncLoaded ? (
                              <p className="mt-2 text-muted-foreground text-xs leading-relaxed">
                                {t("vulnhubProjectsPanel.projects.rulesUnavailable")}
                              </p>
                            ) : null}
                          </li>
                        );
                      })}
                    </ul>
                  ) : null}
                </section>
              </div>
            </div>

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
