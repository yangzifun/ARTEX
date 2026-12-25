"use client";

import * as React from "react";

import {
  ActivityIcon,
  CableIcon,
  CheckCircle2Icon,
  CircleAlertIcon,
  Clock3Icon,
  KeyRoundIcon,
  ListChecksIcon,
  Loader2Icon,
  PlugZapIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
  XCircleIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { isVulnhubProjectAuthCode, localizedError } from "@/i18n/errors";
import { useLiveTranslation } from "@/i18n/use-live-translation";
import { api } from "@/lib/api";
import type {
  VulnhubActor,
  VulnhubProject,
  VulnhubSettings,
  VulnhubSettingsUpdate,
  VulnhubStatus,
  VulnhubTestProject,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { SettingRow, SettingsSectionCard } from "./settings-primitives";

/** Radix Select cannot use an empty string as an item value. */
const DEFAULT_PROJECT_NONE = "__none__";

/** How long to wait for the service to come back after a requested restart. */
const RESTART_TIMEOUT_MS = 60_000;
/** Poll interval while the service restarts. */
const RESTART_POLL_MS = 2_000;
/** Even if the service already answers, wait this long so a delayed exit cannot fool us. */
const RESTART_MIN_QUIET_MS = 6_000;

type LinkState = "online" | "offline" | "halted" | "waiting";
type BusyAction = "save" | "restart" | null;

interface VulnhubFormState {
  baseUrl: string;
  apiKey: string;
  proxy: string;
  instanceId: string;
  projectIds: string[];
  defaultProjectId: string;
  autoSubmit: boolean;
  blockNewInRetest: boolean;
  bulkAsync: boolean;
  scopeGuard: boolean;
  timeoutSeconds: string;
}

type TestOutcome =
  | { ok: true; at: number; actor?: VulnhubActor; project?: VulnhubTestProject }
  | { ok: false; at: number; message: string; code?: string };

const EMPTY_FORM: VulnhubFormState = {
  baseUrl: "",
  apiKey: "",
  proxy: "",
  instanceId: "",
  projectIds: [],
  defaultProjectId: "",
  autoSubmit: false,
  // Platform D26 relaxed new findings during retest: default is allow (false).
  blockNewInRetest: false,
  bulkAsync: false,
  scopeGuard: false,
  timeoutSeconds: "30",
};

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/**
 * The settings API returns the effective base URL (always ending in /api/v1),
 * while the editable field should show the domain-level URL the operator
 * entered (e.g. https://vuln.sunglowsec.com/). The connection layer appends
 * /api/v1 automatically, so strip it for display and keep a trailing slash.
 */
function baseUrlForDisplay(effective: string): string {
  const trimmed = (effective ?? "").trim();
  const withoutAPISuffix = trimmed.replace(/\/api\/v1\/?$/i, "");
  if (withoutAPISuffix === trimmed) return trimmed;
  return `${withoutAPISuffix}/`;
}

function formFromSettings(settings: VulnhubSettings): VulnhubFormState {
  const projectIds = Array.isArray(settings.project_ids) ? settings.project_ids.filter(Boolean) : [];
  const defaultProjectId =
    settings.default_project_id && projectIds.includes(settings.default_project_id) ? settings.default_project_id : "";
  return {
    baseUrl: baseUrlForDisplay(settings.base_url ?? ""),
    // The key is write-only: never hydrate it back into the field.
    apiKey: "",
    // Masked display string (credentials stripped); "" means direct connection.
    proxy: settings.proxy || "",
    instanceId: settings.instance_id ?? "",
    projectIds,
    defaultProjectId,
    autoSubmit: Boolean(settings.auto_submit),
    blockNewInRetest: settings.block_new_in_retest === true,
    bulkAsync: Boolean(settings.bulk_async),
    scopeGuard: Boolean(settings.scope_guard),
    timeoutSeconds: String(settings.timeout_seconds > 0 ? settings.timeout_seconds : 30),
  };
}

function sameForm(a: VulnhubFormState, b: VulnhubFormState): boolean {
  return (
    a.baseUrl.trim() === b.baseUrl.trim() &&
    a.apiKey.trim() === b.apiKey.trim() &&
    a.proxy.trim() === b.proxy.trim() &&
    a.instanceId.trim() === b.instanceId.trim()
  );
}

function buildPayload(form: VulnhubFormState, restart: boolean, savedProxy: string): VulnhubSettingsUpdate {
  // Project authorization, default submission and behavior switches now live
  // on the 峰巢同步 page; connection save must omit them so an already-open
  // settings tab cannot overwrite newer sync-page values.
  const payload: VulnhubSettingsUpdate = {
    base_url: form.baseUrl.trim(),
    instance_id: form.instanceId.trim(),
    restart,
  };
  const apiKey = form.apiKey.trim();
  // Blank means "keep the saved key"; only send a value while rotating.
  if (apiKey) payload.api_key = apiKey;
  // The saved proxy is masked (credentials stripped), so only send it when the
  // operator edited it; "" clears the proxy back to a direct connection.
  const proxy = form.proxy.trim();
  if (proxy !== savedProxy.trim()) payload.proxy = proxy;
  return payload;
}

function parseServerTime(value?: string | null): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  // Go zero times (0001-01-01T00:00:00Z) are serialized for unset timestamps.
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

function actorLabel(actor: VulnhubActor | undefined): string {
  if (!actor) return "";
  const name = (actor.name ?? "").trim();
  const username = (actor.username ?? "").trim();
  const userId = (actor.userId ?? "").trim();
  if (name && username && name !== username) return `${name} · @${username}`;
  return name || username || userId || (actor.type ?? "").trim();
}

/** mm:ss when a minute or more remains, otherwise Xs. */
function formatCountdown(totalSeconds: number): string {
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return minutes > 0 ? `${minutes}:${String(seconds).padStart(2, "0")}` : `${seconds}s`;
}

/**
 * Self-ticking countdown to the next heartbeat attempt. Kept as its own
 * component so the 1s interval does not re-render the whole settings card.
 */
function RetryCountdown({ nextAttemptMs }: { nextAttemptMs: number }) {
  const { t } = useLiveTranslation();
  const [now, setNow] = React.useState(() => Date.now());
  React.useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, []);
  const remainingSeconds = Math.max(0, Math.ceil((nextAttemptMs - now) / 1_000));
  return (
    <span className="inline-flex items-center gap-1 text-muted-foreground text-xs tabular-nums">
      <Clock3Icon className="size-3" aria-hidden="true" />
      {t("settings.vulnhub.status.nextRetry")}:{" "}
      {remainingSeconds > 0 ? formatCountdown(remainingSeconds) : t("settings.vulnhub.status.retryDue")}
    </span>
  );
}

function SectionHeading({
  icon: Icon,
  title,
  description,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
}) {
  return (
    <div className="flex items-start gap-2.5">
      <span className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-md border bg-muted/60 text-muted-foreground">
        <Icon className="size-3.5" />
      </span>
      <div className="min-w-0 space-y-0.5">
        <h3 className="font-medium text-sm leading-snug">{title}</h3>
        <p className="text-muted-foreground text-xs leading-relaxed">{description}</p>
      </div>
    </div>
  );
}

export function VulnHubCard() {
  const { t, liveT, locale } = useLiveTranslation();

  const [settings, setSettings] = React.useState<VulnhubSettings | null>(null);
  const [status, setStatus] = React.useState<VulnhubStatus | null>(null);
  const [projects, setProjects] = React.useState<VulnhubProject[]>([]);
  const [form, setForm] = React.useState<VulnhubFormState>(EMPTY_FORM);

  const [loading, setLoading] = React.useState(true);
  const [loaded, setLoaded] = React.useState(false);
  const [loadError, setLoadError] = React.useState<unknown>(null);
  const [statusError, setStatusError] = React.useState<unknown>(null);
  const [statusRefreshing, setStatusRefreshing] = React.useState(false);
  const [projectsLoading, setProjectsLoading] = React.useState(false);
  const [projectsLoaded, setProjectsLoaded] = React.useState(false);
  const [projectsError, setProjectsError] = React.useState<unknown>(null);

  const [saving, setSaving] = React.useState<BusyAction>(null);
  const [restarting, setRestarting] = React.useState(false);
  const [restartRequired, setRestartRequired] = React.useState(false);
  const [restartWarning, setRestartWarning] = React.useState(false);
  const [formError, setFormError] = React.useState<string | null>(null);
  const [testing, setTesting] = React.useState(false);
  const [testOutcome, setTestOutcome] = React.useState<TestOutcome | null>(null);
  const [clearingHalt, setClearingHalt] = React.useState(false);
  const [retryingHeartbeat, setRetryingHeartbeat] = React.useState(false);

  const busy = saving !== null || restarting;
  const canEdit = loaded && !busy;

  const applySettings = React.useCallback((next: VulnhubSettings) => {
    setSettings(next);
    setForm(formFromSettings(next));
  }, []);

  const loadProjects = React.useCallback(async (isConfigured: boolean) => {
    if (!isConfigured) {
      setProjects([]);
      setProjectsError(null);
      setProjectsLoaded(false);
      setProjectsLoading(false);
      return;
    }
    setProjectsLoading(true);
    setProjectsError(null);
    try {
      const result = await api.vulnhubProjects();
      setProjects(result.items);
      setProjectsLoaded(true);
    } catch (e) {
      // Keep whatever was already loaded and keep the selected project_ids in the form.
      setProjectsError(e);
    } finally {
      setProjectsLoading(false);
    }
  }, []);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    setStatusError(null);
    try {
      const [settingsRes, statusRes] = await Promise.allSettled([api.vulnhubSettings(), api.vulnhubStatus()]);
      if (settingsRes.status === "rejected") throw settingsRes.reason;
      const nextSettings = settingsRes.value;
      applySettings(nextSettings);
      setLoaded(true);
      setRestartRequired(false);
      setRestartWarning(false);
      setFormError(null);
      setTestOutcome(null);
      if (statusRes.status === "fulfilled") {
        setStatus(statusRes.value);
      } else {
        setStatus(null);
        setStatusError(statusRes.reason);
      }
      void loadProjects(Boolean(nextSettings.configured));
    } catch (e) {
      setLoadError(e);
      setLoaded(false);
      setSettings(null);
      setStatus(null);
      setProjects([]);
      setProjectsLoaded(false);
      setProjectsError(null);
    } finally {
      setLoading(false);
    }
  }, [applySettings, loadProjects]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const savedForm = React.useMemo(() => (settings ? formFromSettings(settings) : null), [settings]);
  const dirty = savedForm ? !sameForm(form, savedForm) : false;

  const projectById = React.useMemo(() => new Map(projects.map((project) => [project.id, project])), [projects]);
  const orphanProjectIds = React.useMemo(
    () => form.projectIds.filter((id) => !projectById.has(id)),
    [form.projectIds, projectById],
  );

  const configured = Boolean(settings?.configured);
  const configError = (settings?.config_error || status?.config_error || "").trim();
  // While the first project list request is in flight, only show the loading
  // skeleton; after it settles (or if it fails) saved ids are shown as fallback.
  const showOrphanProjects = orphanProjectIds.length > 0 && (projects.length > 0 || !projectsLoading);
  const heartbeat = status?.heartbeat ?? null;
  const halt = status?.halt ?? null;
  const halted = Boolean(status?.halted || halt || heartbeat?.halted);
  const scopeGuard = status?.scope_guard ?? null;
  const scopeActive = Boolean(scopeGuard?.active);
  const projectCount = settings?.project_ids.length ?? 0;

  const successMs = parseServerTime(heartbeat?.last_success_at);
  const attemptMs = parseServerTime(heartbeat?.last_attempt_at);
  const errorAtMs = parseServerTime(heartbeat?.last_error_at);
  const lastError = (heartbeat?.last_error ?? "").trim();
  // WAF challenge is a transport-class failure: the backend retries it with
  // backoff capped at 2 minutes and never halts on it. Older servers may only
  // embed the marker in last_error.
  const failureClass =
    (heartbeat?.failure_class ?? "").trim() || (lastError.includes("VULNHUB_WAF_CHALLENGE") ? "challenge" : "");
  const nextAttemptMs = parseServerTime(heartbeat?.next_attempt_at);
  const effectiveProxy = (status?.proxy ?? settings?.proxy ?? "").trim();

  let linkState: LinkState | null = null;
  if (status && configured) {
    if (halted) {
      linkState = "halted";
    } else if (successMs !== null && (errorAtMs === null || successMs >= errorAtMs)) {
      linkState = "online";
    } else if (lastError || errorAtMs !== null) {
      linkState = "offline";
    } else if (successMs !== null) {
      linkState = "online";
    } else {
      linkState = "waiting";
    }
  }

  let linkHint = "";
  if (!configured) {
    linkHint = t("settings.vulnhub.status.unconfiguredHint");
  } else if (linkState === "halted") {
    linkHint = t("settings.vulnhub.status.link.haltedHint");
  } else if (linkState === "online") {
    linkHint = t("settings.vulnhub.status.link.onlineHint");
  } else if (linkState === "offline") {
    linkHint = t("settings.vulnhub.status.link.offlineHint");
  } else if (linkState === "waiting") {
    linkHint = t("settings.vulnhub.status.link.waitingHint");
  }

  let failureClassLabel = failureClass;
  let failureBadgeClass = "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300";
  if (failureClass === "challenge") {
    failureClassLabel = t("settings.vulnhub.status.failureClass.challenge");
    failureBadgeClass = "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300";
  } else if (failureClass === "transport") {
    failureClassLabel = t("settings.vulnhub.status.failureClass.transport");
  } else if (failureClass === "auth") {
    failureClassLabel = t("settings.vulnhub.status.failureClass.auth");
    failureBadgeClass = "border-destructive/40 bg-destructive/10 text-destructive";
  }

  const lastSuccessLabel = successMs !== null ? formatTimestamp(successMs, locale) : t("settings.vulnhub.status.never");
  const lastAttemptLabel = attemptMs !== null ? formatTimestamp(attemptMs, locale) : t("settings.vulnhub.status.never");
  const heartbeatVersion = (heartbeat?.version ?? "").trim() || "—";
  const scopeGuardLabel = scopeActive
    ? t("settings.vulnhub.status.scopeGuardActive", { entries: scopeGuard?.allowed_entries ?? 0 })
    : t("settings.vulnhub.status.scopeGuardInactive");
  const haltAt = formatTimestamp(halt?.at, locale);
  const haltMessage = (halt?.message ?? "").trim() || t("settings.vulnhub.status.haltFallback");
  const haltCode = (halt?.code ?? "").trim();

  const apiKeyPlaceholder = settings?.api_key_set
    ? settings.api_key_hint
      ? t("settings.vulnhub.connection.apiKeyPlaceholderSet", { hint: settings.api_key_hint })
      : t("settings.vulnhub.connection.apiKeyPlaceholderNoHint")
    : t("settings.vulnhub.connection.apiKeyPlaceholder");

  const phaseText = (raw?: string): string => {
    const value = (raw ?? "").trim();
    if (!value) return "";
    return t(`settings.vulnhub.projects.phase.${value.toLowerCase()}`, { defaultValue: value });
  };

  const projectLabelForId = (id: string): string => {
    const project = projectById.get(id);
    if (!project) return id;
    const name = (project.name ?? "").trim();
    const code = (project.code ?? "").trim();
    if (name && code) return `${name} · ${code}`;
    return name || code || id;
  };

  const refreshStatus = React.useCallback(async () => {
    setStatusRefreshing(true);
    try {
      const next = await api.vulnhubStatus();
      setStatus(next);
      setStatusError(null);
    } catch (e) {
      setStatusError(e);
      toast.error(liveT("settings.vulnhub.status.statusLoadFailed", { message: localizedError(e, liveT) }));
    } finally {
      setStatusRefreshing(false);
    }
  }, [liveT]);

  const toggleProject = (id: string, checked: boolean) => {
    setForm((prev) => {
      let nextIds: string[];
      if (checked) {
        nextIds = prev.projectIds.includes(id) ? prev.projectIds : [...prev.projectIds, id];
      } else {
        nextIds = prev.projectIds.filter((item) => item !== id);
      }
      return {
        ...prev,
        projectIds: nextIds,
        // A default project must always stay inside the selected set; clear it when deselected.
        defaultProjectId: prev.defaultProjectId && nextIds.includes(prev.defaultProjectId) ? prev.defaultProjectId : "",
      };
    });
  };

  const selectAllProjects = () => {
    setForm((prev) => {
      const merged = [...prev.projectIds];
      for (const project of projects) {
        if (project.id && !merged.includes(project.id)) merged.push(project.id);
      }
      return { ...prev, projectIds: merged };
    });
  };

  const clearAllProjects = () => {
    setForm((prev) => ({ ...prev, projectIds: [], defaultProjectId: "" }));
  };

  const handleDefaultProjectChange = (value: string) => {
    setForm((prev) => ({
      ...prev,
      defaultProjectId: value !== DEFAULT_PROJECT_NONE && prev.projectIds.includes(value) ? value : "",
    }));
  };

  const validate = (): string | null => {
    const base = form.baseUrl.trim();
    if (!base) return t("settings.vulnhub.validation.baseUrlRequired");
    try {
      const parsed = new URL(base);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return t("settings.vulnhub.validation.baseUrlInvalid");
      }
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        return t("settings.vulnhub.validation.baseUrlInvalid");
      }
    } catch {
      return t("settings.vulnhub.validation.baseUrlInvalid");
    }
    if (!form.apiKey.trim() && !settings?.api_key_set) return t("settings.vulnhub.validation.apiKeyRequired");
    if (form.instanceId.trim().length > 200) return t("settings.vulnhub.validation.instanceIdTooLong");
    const proxy = form.proxy.trim();
    if (proxy) {
      try {
        const parsed = new URL(proxy);
        if (!["http:", "https:", "socks5:", "socks5h:"].includes(parsed.protocol) || !parsed.hostname) {
          return t("settings.vulnhub.validation.proxyInvalid");
        }
      } catch {
        return t("settings.vulnhub.validation.proxyInvalid");
      }
    }
    return null;
  };

  const waitForRestart = React.useCallback(async () => {
    setRestarting(true);
    setRestartWarning(false);
    const startedAt = Date.now();
    const deadline = startedAt + RESTART_TIMEOUT_MS;
    let sawDown = false;
    while (Date.now() < deadline) {
      await sleep(RESTART_POLL_MS);
      try {
        const health = await api.health();
        if (!health?.ok) {
          sawDown = true;
          continue;
        }
        const next = await api.vulnhubSettings();
        if (!next) continue;
        // Wait for a genuine down/up transition, or a short quiet period, so a
        // delayed process exit cannot be mistaken for a completed restart.
        if (!sawDown && Date.now() - startedAt < RESTART_MIN_QUIET_MS) continue;
        applySettings(next);
        setRestartRequired(false);
        setRestartWarning(false);
        setFormError(null);
        setTestOutcome(null);
        try {
          setStatus(await api.vulnhubStatus());
          setStatusError(null);
        } catch {
          // Status is refreshed by the next poll; settings are already back.
        }
        void loadProjects(Boolean(next.configured));
        setRestarting(false);
        toast.success(liveT("settings.vulnhub.restartDone"));
        return;
      } catch {
        sawDown = true;
      }
    }
    setRestarting(false);
    setRestartWarning(true);
    toast.error(liveT("settings.vulnhub.restartTimeout"));
  }, [applySettings, liveT, loadProjects]);

  const submit = async (restart: boolean) => {
    if (saving !== null || restarting) return;
    setFormError(null);
    const problem = validate();
    if (problem) {
      setFormError(problem);
      toast.error(problem);
      return;
    }
    setSaving(restart ? "restart" : "save");
    setRestartWarning(false);
    try {
      const result = await api.saveVulnhubSettings(buildPayload(form, restart, settings?.proxy ?? ""));
      const nextSettings = result.settings ?? (await api.vulnhubSettings());
      applySettings(nextSettings);
      setRestartRequired(Boolean(result.restart_required));
      setTestOutcome(null);
      if (restart && result.restart_requested !== false) {
        setSaving(null);
        await waitForRestart();
        return;
      }
      if (restart) {
        toast.success(liveT("settings.vulnhub.savedNoRestart"));
      } else if (result.restart_required) {
        toast.success(liveT("settings.vulnhub.savedRestartRequired"));
      } else {
        toast.success(liveT("settings.vulnhub.saved"));
      }
      void loadProjects(Boolean(nextSettings.configured));
      try {
        setStatus(await api.vulnhubStatus());
        setStatusError(null);
      } catch {
        // Saved settings are authoritative; the status panel can be refreshed manually.
      }
    } catch (e) {
      const failure = liveT("settings.vulnhub.saveFailed", { message: localizedError(e, liveT) });
      setFormError(failure);
      toast.error(failure);
    } finally {
      setSaving(null);
    }
  };

  const runTest = async () => {
    if (testing || busy) return;
    setTesting(true);
    setTestOutcome(null);
    try {
      // Default project was removed and saved projectIds may contain revoked
      // entries, so never send savedProjectIds[0]. Let the backend test the
      // first project the platform currently authorizes for this key.
      const outcome = await api.testVulnhub();
      setTestOutcome({ ok: true, at: Date.now(), actor: outcome.actor, project: outcome.project });
      toast.success(liveT("settings.vulnhub.status.testSuccess"));
    } catch (e) {
      const code = e instanceof Error ? (e as Error & { code?: string }).code : undefined;
      const message = localizedError(e, liveT);
      setTestOutcome({ ok: false, at: Date.now(), message, code });
      toast.error(liveT("settings.vulnhub.status.testFailed", { message }));
    } finally {
      setTesting(false);
      try {
        // A successful test may clear a stale halt; a revoked key may set one.
        setStatus(await api.vulnhubStatus());
        setStatusError(null);
      } catch {
        // Status refresh is best-effort after a test.
      }
    }
  };

  const clearHalt = async () => {
    if (clearingHalt || busy) return;
    setClearingHalt(true);
    try {
      await api.clearVulnhubHalt();
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              halted: false,
              halt: null,
              heartbeat: prev.heartbeat ? { ...prev.heartbeat, halted: false } : prev.heartbeat,
            }
          : prev,
      );
      toast.success(liveT("settings.vulnhub.status.haltCleared"));
      try {
        setStatus(await api.vulnhubStatus());
        setStatusError(null);
      } catch {
        // Keep the optimistic state; the next refresh will reconcile it.
      }
    } catch (e) {
      toast.error(liveT("settings.vulnhub.status.haltClearFailed", { message: localizedError(e, liveT) }));
    } finally {
      setClearingHalt(false);
    }
  };

  const retryHeartbeat = async () => {
    if (retryingHeartbeat || busy) return;
    setRetryingHeartbeat(true);
    try {
      const result = await api.retryVulnhubHeartbeat();
      if (result?.heartbeat) {
        setStatus((prev) => (prev ? { ...prev, heartbeat: result.heartbeat } : prev));
      }
      toast.success(liveT("settings.vulnhub.status.retrySuccess"));
      try {
        setStatus(await api.vulnhubStatus());
        setStatusError(null);
      } catch {
        // The retry response already carried a fresh heartbeat snapshot.
      }
    } catch (e) {
      // 409 VULNHUB_HEARTBEAT_NOT_RUNNING surfaces the backend error text.
      toast.error(localizedError(e, liveT));
    } finally {
      setRetryingHeartbeat(false);
    }
  };

  const testActor = testOutcome?.ok ? actorLabel(testOutcome.actor) : "";
  const testScopes = testOutcome?.ok && testOutcome.actor?.scopes?.length ? testOutcome.actor.scopes.join(", ") : "";
  let testProjectLabel = "";
  if (testOutcome?.ok && testOutcome.project) {
    const project = testOutcome.project;
    const name = (project.name ?? "").trim();
    const code = (project.code ?? "").trim();
    const base = name || code || project.id || "";
    const stateRaw = (project.phase || project.project_phase || project.status || "").trim();
    const state = stateRaw ? phaseText(stateRaw) : "";
    testProjectLabel = [base, state].filter(Boolean).join(" · ");
  }

  return (
    <SettingsSectionCard
      icon={PlugZapIcon}
      title={t("settings.vulnhub.title")}
      badge={
        <Badge variant={configured ? "default" : "secondary"} className="font-normal text-[11px]">
          {!loaded
            ? t("settings.vulnhub.badge.loading")
            : configured
              ? t("settings.vulnhub.badge.configured")
              : t("settings.vulnhub.badge.unconfigured")}
        </Badge>
      }
      description={t("settings.vulnhub.description")}
      action={
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void refreshStatus()}
          disabled={!loaded || busy || loading || statusRefreshing}
        >
          <RefreshCwIcon className={cn(statusRefreshing && "animate-spin")} />
          {t("settings.vulnhub.refreshStatus")}
        </Button>
      }
      contentClassName="space-y-5"
    >
      {loading && !loaded ? (
        <div className="space-y-4" aria-busy="true">
          <p className="flex items-center gap-2 text-muted-foreground text-sm">
            <Loader2Icon className="size-4 animate-spin" />
            {t("settings.vulnhub.loading")}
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
      ) : loadError && !loaded ? (
        <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
          <CircleAlertIcon />
          <AlertTitle>{t("settings.vulnhub.loadFailedTitle")}</AlertTitle>
          <AlertDescription className="space-y-2">
            <p className="break-all">{t("settings.vulnhub.loadFailed", { message: localizedError(loadError, t) })}</p>
            <Button type="button" variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
              <RefreshCwIcon className={cn(loading && "animate-spin")} />
              {t("settings.vulnhub.reload")}
            </Button>
          </AlertDescription>
        </Alert>
      ) : settings ? (
        <>
          {configError ? (
            <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
              <CircleAlertIcon />
              <AlertTitle>{t("settings.vulnhub.configErrorTitle")}</AlertTitle>
              <AlertDescription className="break-all">
                {t("settings.vulnhub.configErrorBody", { message: configError })}
              </AlertDescription>
            </Alert>
          ) : null}

          {/* ---- Status summary ---- */}
          <div className="rounded-xl border bg-muted/20 p-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="flex min-w-0 items-start gap-2.5">
                <ActivityIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-sm">{t("settings.vulnhub.status.title")}</span>
                    {linkState === "online" ? (
                      <Badge
                        variant="outline"
                        className="gap-1.5 border-emerald-500/40 bg-emerald-500/10 font-normal text-[11px] text-emerald-700 dark:text-emerald-300"
                      >
                        <span className="size-1.5 rounded-full bg-emerald-500" />
                        {t("settings.vulnhub.status.link.online")}
                      </Badge>
                    ) : linkState === "offline" ? (
                      <Badge
                        variant="outline"
                        className="gap-1.5 border-destructive/40 bg-destructive/10 font-normal text-[11px] text-destructive"
                      >
                        <span className="size-1.5 rounded-full bg-destructive" />
                        {t("settings.vulnhub.status.link.offline")}
                      </Badge>
                    ) : linkState === "halted" ? (
                      <Badge variant="destructive" className="gap-1.5 font-normal text-[11px]">
                        <span className="size-1.5 rounded-full bg-destructive" />
                        {t("settings.vulnhub.status.link.halted")}
                      </Badge>
                    ) : linkState === "waiting" ? (
                      <Badge variant="secondary" className="gap-1.5 font-normal text-[11px]">
                        <span className="size-1.5 rounded-full bg-muted-foreground/50" />
                        {t("settings.vulnhub.status.link.waiting")}
                      </Badge>
                    ) : null}
                    {configured && failureClass ? (
                      <Badge
                        variant="outline"
                        className={cn("font-normal text-[11px]", failureBadgeClass)}
                      >
                        {failureClassLabel}
                      </Badge>
                    ) : null}
                  </div>
                  {linkHint ? <p className="text-muted-foreground text-xs leading-relaxed">{linkHint}</p> : null}
                </div>
              </div>
              <div className="flex shrink-0 flex-col items-end gap-1">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => void runTest()}
                  disabled={!configured || testing || busy}
                  title={!configured ? t("settings.vulnhub.status.testDisabledHint") : undefined}
                >
                  {testing ? <Loader2Icon className="animate-spin" /> : <ZapIcon />}
                  {testing ? t("settings.vulnhub.status.testing") : t("settings.vulnhub.status.testConnection")}
                </Button>
                {configured ? (
                  <p className="max-w-56 text-right text-[11px] text-muted-foreground leading-snug">
                    {t("settings.vulnhub.status.testSavedHint")}
                  </p>
                ) : null}
              </div>
            </div>

            {configured && status ? (
              <>
                <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-3">
                  <div className="min-w-0">
                    <dt className="text-[11px] text-muted-foreground uppercase tracking-wide">
                      {t("settings.vulnhub.status.heartbeatVersion")}
                    </dt>
                    <dd className="mt-0.5 truncate font-medium text-xs tabular-nums" title={heartbeatVersion}>
                      {heartbeatVersion}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="flex items-center gap-1 text-[11px] text-muted-foreground uppercase tracking-wide">
                      <Clock3Icon className="size-3" />
                      {t("settings.vulnhub.status.lastSuccess")}
                    </dt>
                    <dd
                      className={cn(
                        "mt-0.5 truncate font-medium text-xs tabular-nums",
                        successMs === null && "text-muted-foreground",
                      )}
                      title={lastSuccessLabel}
                    >
                      {lastSuccessLabel}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-[11px] text-muted-foreground uppercase tracking-wide">
                      {t("settings.vulnhub.status.lastAttempt")}
                    </dt>
                    <dd
                      className={cn(
                        "mt-0.5 truncate font-medium text-xs tabular-nums",
                        attemptMs === null && "text-muted-foreground",
                      )}
                      title={lastAttemptLabel}
                    >
                      {lastAttemptLabel}
                    </dd>
                  </div>
                  <div className="min-w-0">
                    <dt className="text-[11px] text-muted-foreground uppercase tracking-wide">
                      {t("settings.vulnhub.status.proxy")}
                    </dt>
                    <dd
                      className="mt-0.5 truncate font-medium font-mono text-xs"
                      title={effectiveProxy || t("settings.vulnhub.status.proxyDirect")}
                    >
                      {effectiveProxy || t("settings.vulnhub.status.proxyDirect")}
                    </dd>
                  </div>
                </dl>

                {linkState === "offline" && lastError ? (
                  <p className="mt-3 flex items-start gap-1.5 rounded-md border border-destructive/30 bg-destructive/5 px-2.5 py-2 text-destructive text-xs">
                    <CircleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
                    <span className="min-w-0 break-all">
                      {t("settings.vulnhub.status.lastError")}: {lastError}
                      {errorAtMs !== null ? ` · ${formatTimestamp(errorAtMs, locale)}` : ""}
                    </span>
                  </p>
                ) : null}

                {linkState === "offline" ? (
                  <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1.5">
                    {nextAttemptMs !== null && nextAttemptMs > Date.now() ? (
                      <RetryCountdown nextAttemptMs={nextAttemptMs} />
                    ) : null}
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      onClick={() => void retryHeartbeat()}
                      disabled={retryingHeartbeat || busy}
                    >
                      {retryingHeartbeat ? <Loader2Icon className="animate-spin" /> : <RotateCcwIcon />}
                      {t("settings.vulnhub.status.retryNow")}
                    </Button>
                  </div>
                ) : null}

                {failureClass === "challenge" ? (
                  <Alert className="mt-4 border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
                    <TriangleAlertIcon />
                    <AlertTitle>{t("settings.vulnhub.status.wafTitle")}</AlertTitle>
                    <AlertDescription className="space-y-2 text-amber-900/80 dark:text-amber-100/80">
                      <p>{t("settings.vulnhub.status.wafBody")}</p>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => void retryHeartbeat()}
                        disabled={retryingHeartbeat || busy}
                      >
                        {retryingHeartbeat ? <Loader2Icon className="animate-spin" /> : <RotateCcwIcon />}
                        {t("settings.vulnhub.status.retryNow")}
                      </Button>
                    </AlertDescription>
                  </Alert>
                ) : null}

                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t pt-2.5 text-[11px] text-muted-foreground">
                  {settings.config_path ? (
                    <span className="inline-flex min-w-0 max-w-full items-center gap-1">
                      <span>{t("settings.vulnhub.status.configPath")}:</span>
                      <code className="truncate font-mono" title={settings.config_path}>
                        {settings.config_path}
                      </code>
                    </span>
                  ) : null}
                  <span>
                    {t("settings.vulnhub.status.authHeader")}:{" "}
                    {settings.auth_header_set
                      ? t("settings.vulnhub.status.authHeaderCustom")
                      : t("settings.vulnhub.status.authHeaderDefault")}
                  </span>
                </div>
              </>
            ) : null}

            {statusError ? (
              <div
                role="alert"
                className="mt-3 flex flex-wrap items-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-2.5 py-2 text-destructive text-xs"
              >
                <CircleAlertIcon className="size-3.5 shrink-0" />
                <span className="min-w-0 flex-1 break-all">
                  {t("settings.vulnhub.status.statusLoadFailed", { message: localizedError(statusError, t) })}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="xs"
                  onClick={() => void refreshStatus()}
                  disabled={statusRefreshing || busy}
                >
                  <RefreshCwIcon className={cn(statusRefreshing && "animate-spin")} />
                  {t("settings.vulnhub.reload")}
                </Button>
              </div>
            ) : null}

            {halted ? (
              <Alert variant="destructive" className="mt-4 border-destructive/40 bg-destructive/5">
                <ShieldAlertIcon />
                <AlertTitle>{t("settings.vulnhub.status.haltTitle")}</AlertTitle>
                <AlertDescription className="space-y-2">
                  <p className="break-all">{haltMessage}</p>
                  {isVulnhubProjectAuthCode(haltCode) ? (
                    <p className="leading-relaxed">{t("error.vulnhubProjectAuthGuidance")}</p>
                  ) : null}
                  <div className="flex flex-wrap items-center gap-2">
                    {haltCode ? (
                      <Badge variant="destructive" className="font-mono text-[11px]">
                        {t("settings.vulnhub.status.haltCode", { code: haltCode })}
                      </Badge>
                    ) : null}
                    {haltAt ? (
                      <span className="text-xs">{t("settings.vulnhub.status.haltAt", { time: haltAt })}</span>
                    ) : null}
                    <Button
                      type="button"
                      size="sm"
                      variant="destructive"
                      onClick={() => void clearHalt()}
                      disabled={clearingHalt || busy}
                    >
                      {clearingHalt ? <Loader2Icon className="animate-spin" /> : <RotateCcwIcon />}
                      {clearingHalt
                        ? t("settings.vulnhub.status.haltClearing")
                        : t("settings.vulnhub.status.clearHalt")}
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
            ) : null}

            {testOutcome ? (
              <div
                role="status"
                className={cn(
                  "mt-4 rounded-lg border p-3 text-xs",
                  testOutcome.ok ? "border-emerald-500/30 bg-emerald-500/5" : "border-destructive/40 bg-destructive/5",
                )}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span
                    className={cn(
                      "inline-flex items-center gap-1.5 font-medium",
                      testOutcome.ok ? "text-emerald-700 dark:text-emerald-300" : "text-destructive",
                    )}
                  >
                    {testOutcome.ok ? (
                      <CheckCircle2Icon className="size-3.5 shrink-0" />
                    ) : (
                      <XCircleIcon className="size-3.5 shrink-0" />
                    )}
                    {testOutcome.ok
                      ? t("settings.vulnhub.status.testSuccess")
                      : t("settings.vulnhub.status.testFailed", { message: testOutcome.message })}
                  </span>
                  <span className="text-[11px] text-muted-foreground">
                    {t("settings.vulnhub.status.testTime")}: {formatTimestamp(testOutcome.at, locale)}
                  </span>
                </div>
                {testOutcome.ok ? (
                  <dl className="mt-2 grid gap-x-4 gap-y-1 text-muted-foreground sm:grid-cols-2">
                    <div className="min-w-0">
                      <dt className="inline">{t("settings.vulnhub.status.testActor")}: </dt>
                      <dd className="inline break-all text-foreground">
                        {testActor || t("settings.vulnhub.status.testActorFallback")}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="inline">{t("settings.vulnhub.status.testProject")}: </dt>
                      <dd className="inline break-all text-foreground">
                        {testProjectLabel || t("settings.vulnhub.status.testNoProject")}
                      </dd>
                    </div>
                    {testScopes ? (
                      <div className="min-w-0 sm:col-span-2">
                        <dt className="inline">{t("settings.vulnhub.status.testScopes")}: </dt>
                        <dd className="inline break-all font-mono text-foreground">{testScopes}</dd>
                      </div>
                    ) : null}
                  </dl>
                ) : testOutcome.code ? (
                  <p className="mt-1.5 font-mono text-[11px] text-destructive/80">
                    {t("settings.vulnhub.status.haltCode", { code: testOutcome.code })}
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>

          <form
            noValidate
            onSubmit={(event) => {
              event.preventDefault();
              void submit(false);
            }}
            className="space-y-5"
            aria-busy={busy || undefined}
          >
            {/* ---- Connection ---- */}
            <section className="space-y-3">
              <SectionHeading
                icon={KeyRoundIcon}
                title={t("settings.vulnhub.connection.title")}
                description={t("settings.vulnhub.connection.description")}
              />
              <FieldGroup className="gap-4">
                <Field>
                  <FieldLabel htmlFor="vulnhub-base-url" className="flex flex-wrap items-center gap-2">
                    {t("settings.vulnhub.connection.baseUrl")}
                    <span aria-hidden="true" className="text-destructive">
                      *
                    </span>
                  </FieldLabel>
                  <Input
                    id="vulnhub-base-url"
                    type="url"
                    inputMode="url"
                    autoComplete="off"
                    spellCheck={false}
                    value={form.baseUrl}
                    onChange={(event) => setForm((prev) => ({ ...prev, baseUrl: event.target.value }))}
                    placeholder={t("settings.vulnhub.connection.baseUrlPlaceholder")}
                    disabled={!canEdit}
                    aria-describedby="vulnhub-base-url-help"
                  />
                  <FieldDescription id="vulnhub-base-url-help">
                    {t("settings.vulnhub.connection.baseUrlHelp")}
                  </FieldDescription>
                </Field>

                <Field>
                  <FieldLabel htmlFor="vulnhub-api-key" className="flex flex-wrap items-center gap-2">
                    {t("settings.vulnhub.connection.apiKey")}
                    {!settings.api_key_set ? (
                      <span aria-hidden="true" className="text-destructive">
                        *
                      </span>
                    ) : null}
                    <Badge variant={settings.api_key_set ? "secondary" : "outline"} className="font-normal text-[10px]">
                      {settings.api_key_set
                        ? t("settings.vulnhub.connection.apiKeySet")
                        : t("settings.vulnhub.connection.apiKeyUnset")}
                    </Badge>
                  </FieldLabel>
                  <Input
                    id="vulnhub-api-key"
                    type="password"
                    autoComplete="new-password"
                    spellCheck={false}
                    value={form.apiKey}
                    onChange={(event) => setForm((prev) => ({ ...prev, apiKey: event.target.value }))}
                    placeholder={apiKeyPlaceholder}
                    disabled={!canEdit}
                    aria-describedby="vulnhub-api-key-help"
                  />
                  <FieldDescription id="vulnhub-api-key-help">
                    {t("settings.vulnhub.connection.apiKeyHelp")}
                  </FieldDescription>
                </Field>

                <Field>
                  <FieldLabel htmlFor="vulnhub-instance-id">{t("settings.vulnhub.connection.instanceId")}</FieldLabel>
                  <Input
                    id="vulnhub-instance-id"
                    autoComplete="off"
                    spellCheck={false}
                    maxLength={200}
                    value={form.instanceId}
                    placeholder={t("settings.vulnhub.connection.instanceIdPlaceholder")}
                    disabled={!canEdit}
                    readOnly
                    aria-readonly="true"
                    aria-describedby="vulnhub-instance-id-help"
                  />
                  <FieldDescription id="vulnhub-instance-id-help">
                    {t("settings.vulnhub.connection.instanceIdHelp")}
                  </FieldDescription>
                </Field>

                <Field>
                  <FieldLabel htmlFor="vulnhub-proxy">{t("settings.vulnhub.connection.proxy")}</FieldLabel>
                  <Input
                    id="vulnhub-proxy"
                    inputMode="url"
                    autoComplete="off"
                    spellCheck={false}
                    value={form.proxy}
                    onChange={(event) => setForm((prev) => ({ ...prev, proxy: event.target.value }))}
                    placeholder={t("settings.vulnhub.connection.proxyPlaceholder")}
                    disabled={!canEdit}
                    aria-describedby="vulnhub-proxy-help"
                  />
                  <FieldDescription id="vulnhub-proxy-help">
                    {t("settings.vulnhub.connection.proxyHelp")}
                  </FieldDescription>
                </Field>
              </FieldGroup>

              {settings.env_overrides.length > 0 ? (
                <Alert className="border-amber-500/40 bg-amber-500/10 text-amber-900 dark:text-amber-100 [&>svg]:text-amber-600 dark:[&>svg]:text-amber-300">
                  <TriangleAlertIcon />
                  <AlertTitle>{t("settings.vulnhub.connection.envTitle")}</AlertTitle>
                  <AlertDescription className="space-y-2 text-amber-900/80 dark:text-amber-100/80">
                    <p className="break-all">
                      {t("settings.vulnhub.connection.envWarning", { vars: settings.env_overrides.join(", ") })}
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                      {settings.env_overrides.map((name) => (
                        <code
                          key={name}
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px]"
                        >
                          {name}
                        </code>
                      ))}
                    </div>
                  </AlertDescription>
                </Alert>
              ) : null}
            </section>

            {formError ? (
              <p
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2.5 text-destructive text-sm"
              >
                <CircleAlertIcon className="mt-0.5 size-4 shrink-0" />
                <span className="min-w-0 break-all">{formError}</span>
              </p>
            ) : null}

            {restarting ? (
              <div
                role="status"
                aria-live="polite"
                className="flex items-start gap-2.5 rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 text-sky-800 dark:text-sky-200"
              >
                <Loader2Icon className="mt-0.5 size-4 shrink-0 animate-spin" />
                <div className="min-w-0 space-y-0.5">
                  <p className="font-medium text-sm">{t("settings.vulnhub.restartingTitle")}</p>
                  <p className="text-xs leading-relaxed">{t("settings.vulnhub.restartingBody")}</p>
                </div>
              </div>
            ) : restartRequired ? (
              <div className="flex flex-col gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-2.5 text-amber-900 dark:text-amber-100">
                  <TriangleAlertIcon className="mt-0.5 size-4 shrink-0" />
                  <div className="min-w-0 space-y-0.5">
                    <p className="font-medium text-sm">{t("settings.vulnhub.restartRequiredTitle")}</p>
                    <p className="text-xs leading-relaxed">{t("settings.vulnhub.restartRequiredBody")}</p>
                  </div>
                </div>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="shrink-0"
                  onClick={() => void submit(true)}
                  disabled={!canEdit}
                >
                  <RotateCcwIcon />
                  {t("settings.vulnhub.restartNow")}
                </Button>
              </div>
            ) : null}

            {restartWarning ? (
              <Alert variant="destructive" className="border-destructive/40 bg-destructive/5">
                <TriangleAlertIcon />
                <AlertDescription>{t("settings.vulnhub.restartWarning")}</AlertDescription>
              </Alert>
            ) : null}

            <div className="flex flex-col gap-3 border-t pt-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-2 text-xs" aria-live="polite">
                {restarting ? (
                  <span className="inline-flex items-center gap-1.5 text-sky-700 dark:text-sky-300">
                    <Loader2Icon className="size-3.5 animate-spin" />
                    {t("settings.vulnhub.restartingButton")}
                  </span>
                ) : restartRequired ? (
                  <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-300">
                    <Clock3Icon className="size-3.5" />
                    {t("settings.vulnhub.savedNeedsRestart")}
                  </span>
                ) : dirty ? (
                  <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-300">
                    <span className="size-1.5 rounded-full bg-amber-500" />
                    {t("settings.vulnhub.unsaved")}
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                    <CheckCircle2Icon className="size-3.5" />
                    {t("settings.vulnhub.allSaved")}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => void submit(true)}
                  disabled={!canEdit || !(dirty || restartRequired)}
                >
                  {saving === "restart" ? <Loader2Icon className="animate-spin" /> : <RotateCcwIcon />}
                  {saving === "restart"
                    ? t("settings.vulnhub.savingAndRestarting")
                    : restarting
                      ? t("settings.vulnhub.restartingButton")
                      : t("settings.vulnhub.saveAndRestart")}
                </Button>
                <Button type="submit" disabled={!canEdit || !dirty}>
                  {saving === "save" ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
                  {saving === "save" ? t("settings.vulnhub.saving") : t("settings.vulnhub.save")}
                </Button>
              </div>
            </div>
          </form>
        </>
      ) : null}
    </SettingsSectionCard>
  );
}
