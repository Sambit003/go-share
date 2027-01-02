"use client";

import * as React from "react";
import Link from "next/link";
import {
  AlertTriangle,
  Check,
  Download,
  ExternalLink,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth, useMesh, useSecurityUX, useSSE } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import {
  api,
  APIError,
  AutoUpdateMode,
  NodeRolloutState,
  NodeRolloutStatus,
  UpdateStatus,
} from "@/lib/api";
import { isSafeHTTPURL } from "@/lib/preview";
import { cn, formatDateTime } from "@/lib/utils";

const UPDATE_POLL_INTERVAL_MS = 2000;

const MODE_OPTIONS: Array<{
  value: AutoUpdateMode;
  label: string;
  description: string;
}> = [
  {
    value: "off",
    label: "Off (LAN only)",
    description: "Never checks the internet automatically.",
  },
  {
    value: "check",
    label: "Notify only",
    description: "Checks for new releases and lets you know.",
  },
  {
    value: "apply",
    label: "This device",
    description: "Automatically updates this computer when idle.",
  },
  {
    value: "mesh",
    label: "All devices (Rolling)",
    description:
      "Updates paired computers one by one over your local network, then updates this one last.",
  },
];

function formatVersion(v?: string): string {
  const clean = (v || "").trim();
  if (!clean) return "—";
  return clean.startsWith("v") || clean === "dev" ? clean : `v${clean}`;
}

function formatInterval(seconds?: number): string {
  if (!seconds || seconds <= 0) return "Manual only";
  if (seconds < 3600) {
    const mins = Math.max(1, Math.round(seconds / 60));
    return `Every ${mins} min`;
  }
  const hrs = Math.round(seconds / 3600);
  if (hrs === 1) return "Every hour";
  if (hrs % 24 === 0) {
    const days = hrs / 24;
    return days === 1 ? "Every day" : `Every ${days} days`;
  }
  return `Every ${hrs} hours`;
}

function stageMeta(state: NodeRolloutState): {
  label: string;
  variant: "outline" | "default" | "secondary" | "success" | "warning" | "destructive";
  active: boolean;
} {
  switch (state) {
    case "pending":
      return { label: "Waiting", variant: "outline", active: false };
    case "downloading":
      return { label: "Downloading", variant: "default", active: true };
    case "relaying":
      return { label: "Sending over LAN", variant: "default", active: true };
    case "draining":
      return { label: "Finishing transfers", variant: "default", active: true };
    case "verifying":
      return { label: "Verifying", variant: "default", active: true };
    case "restarting":
      return { label: "Restarting", variant: "default", active: true };
    case "healthy":
      return { label: "Up to date", variant: "success", active: false };
    case "skipped":
      return { label: "Skipped", variant: "secondary", active: false };
    case "rolled_back":
      return { label: "Rolled back", variant: "warning", active: false };
    case "failed":
      return { label: "Failed", variant: "destructive", active: false };
    default:
      return { label: "Waiting", variant: "outline", active: false };
  }
}

function nodeProgressWeight(state: NodeRolloutState): number {
  switch (state) {
    case "healthy":
    case "skipped":
    case "failed":
    case "rolled_back":
      return 1;
    case "restarting":
      return 0.85;
    case "verifying":
      return 0.65;
    case "draining":
      return 0.5;
    case "relaying":
      return 0.35;
    case "downloading":
      return 0.2;
    case "pending":
    default:
      return 0;
  }
}

function computeRolloutProgress(nodes: NodeRolloutStatus[]): {
  pct: number;
  doneCount: number;
  totalCount: number;
} {
  const totalCount = nodes.length;
  if (totalCount === 0) return { pct: 0, doneCount: 0, totalCount: 0 };
  let sum = 0;
  let doneCount = 0;
  for (const n of nodes) {
    sum += nodeProgressWeight(n.state);
    if (n.state === "healthy" || n.state === "skipped") doneCount++;
  }
  return {
    pct: Math.round((sum / totalCount) * 100),
    doneCount,
    totalCount,
  };
}

export interface SoftwareUpdatesCardProps {
  compact?: boolean;
  pairedCount?: number;
  onNavigate?: () => void;
  className?: string;
}

export function SoftwareUpdatesCard({
  compact = false,
  pairedCount,
  onNavigate,
  className,
}: SoftwareUpdatesCardProps) {
  const { user, isAdmin } = useAuth();
  const { selfNode, peers, refreshPeers, peerDisplayName } = useMesh();
  const { eventTick } = useSSE();
  const { privacyMode, requestSudo } = useSecurityUX();

  const [status, setStatus] = React.useState<UpdateStatus | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [unavailable, setUnavailable] = React.useState(false);
  const [forbidden, setForbidden] = React.useState(false);
  const [checking, setChecking] = React.useState(false);
  const [savingConfig, setSavingConfig] = React.useState(false);
  const [startingScope, setStartingScope] = React.useState<"self" | "mesh" | null>(null);
  const [reconnecting, setReconnecting] = React.useState(false);

  const mountedRef = React.useRef(true);
  const statusRef = React.useRef<UpdateStatus | null>(null);
  statusRef.current = status;
  const lastVersionRef = React.useRef<string>("");

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const effectivePairedCount = React.useMemo(() => {
    if (typeof pairedCount === "number") return pairedCount;
    return peers.filter((p) => p.paired).length;
  }, [pairedCount, peers]);

  const loadStatus = React.useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!user) return;
      if (!opts?.silent) setLoading(true);
      try {
        const data = await api.getUpdateStatus();
        if (!mountedRef.current) return;
        const wasReconnecting = statusRef.current?.rollout?.state === "running";
        setStatus(data);
        setUnavailable(false);
        setForbidden(false);
        setReconnecting(false);

        if (
          lastVersionRef.current &&
          data.current_version &&
          data.current_version !== lastVersionRef.current
        ) {
          toast.success(`Now running ${formatVersion(data.current_version)}`, {
            id: "goshare-update-version-switched",
          });
          void refreshPeers();
        } else if (wasReconnecting && data.rollout?.state === "completed") {
          void refreshPeers();
        }
        lastVersionRef.current = data.current_version;
      } catch (err) {
        if (!mountedRef.current) return;
        if (err instanceof APIError) {
          if (err.status === 403) {
            setForbidden(true);
            setReconnecting(false);
            return;
          }
          if (err.status === 404) {
            setUnavailable(true);
            setReconnecting(false);
            return;
          }
          if (err.status === 0 && statusRef.current?.rollout?.state === "running") {
            setReconnecting(true);
            return;
          }
        } else if (statusRef.current?.rollout?.state === "running") {
          setReconnecting(true);
          return;
        }
      } finally {
        if (mountedRef.current && !opts?.silent) {
          setLoading(false);
        }
      }
    },
    [user, refreshPeers]
  );

  // Initial load on mount
  React.useEffect(() => {
    if (!user) return;
    if (!isAdmin) {
      setForbidden(true);
      return;
    }
    void loadStatus();
  }, [user, isAdmin, loadStatus]);

  // Refresh cleanly whenever any update SSE event fires
  const updateSignal =
    (eventTick["update.available"] || 0) +
    (eventTick["update.progress"] || 0) +
    (eventTick["update.completed"] || 0) +
    (eventTick["update.failed"] || 0);

  React.useEffect(() => {
    if (updateSignal > 0 && isAdmin && user) {
      void loadStatus({ silent: true });
    }
  }, [updateSignal, isAdmin, user, loadStatus]);

  // Poll every 2s while rollout is running or reconnecting after coordinator restart
  const rolloutRunning = status?.rollout?.state === "running";
  React.useEffect(() => {
    if ((!rolloutRunning && !reconnecting) || !user || !isAdmin) return;
    const timer = window.setInterval(() => {
      void loadStatus({ silent: true });
    }, UPDATE_POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [rolloutRunning, reconnecting, user, isAdmin, loadStatus]);

  const handleCheckNow = async () => {
    setChecking(true);
    try {
      const next = await api.checkForUpdate();
      if (!mountedRef.current) return;
      setStatus(next);
      lastVersionRef.current = next.current_version;
      if (next.check_error) {
        toast.error(privacyMode ? "Could not check for updates" : next.check_error);
      } else if (next.update_available && next.latest_version) {
        toast.success(`Update ${formatVersion(next.latest_version)} is available`);
      } else {
        toast.success(`You're up to date (${formatVersion(next.current_version)})`);
      }
    } catch (err) {
      if (err instanceof APIError && err.status === 403) {
        setForbidden(true);
        return;
      }
      toast.error(err instanceof Error ? err.message : "Could not check for updates");
    } finally {
      if (mountedRef.current) setChecking(false);
    }
  };

  const handleConfigPatch = async (patch: {
    mode?: AutoUpdateMode;
    allow_mesh?: boolean;
  }) => {
    setSavingConfig(true);
    try {
      const next = await api.updateUpdateConfig(patch);
      if (!mountedRef.current) return;
      setStatus(next);
      toast.success("Update preference saved");
    } catch (err) {
      if (err instanceof APIError && err.status === 403) {
        setForbidden(true);
        return;
      }
      toast.error(err instanceof Error ? err.message : "Could not save update preference");
    } finally {
      if (mountedRef.current) setSavingConfig(false);
    }
  };

  const handleStartRollout = async (scope: "self" | "mesh") => {
    const sudoToken = await requestSudo({
      title:
        scope === "mesh"
          ? "Confirm Password to Update All Devices"
          : "Confirm Password to Update This Device",
      description:
        scope === "mesh"
          ? "Updates paired computers one by one over your local network, then updates this computer last."
          : "Installs the verified update and briefly restarts Go-Share on this computer.",
    });
    if (!sudoToken) return;

    setStartingScope(scope);
    try {
      const rollout = await api.startUpdateRollout(
        {
          scope,
          target_version: status?.latest_version || undefined,
        },
        sudoToken
      );
      if (!mountedRef.current) return;
      setStatus((prev) => (prev ? { ...prev, rollout } : prev));
      toast.success(
        scope === "mesh" ? "Rolling update started" : "Updating this device"
      );
      void loadStatus({ silent: true });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not start update");
    } finally {
      if (mountedRef.current) setStartingScope(null);
    }
  };

  const currentVersionLabel = formatVersion(
    status?.current_version || selfNode?.version || "dev"
  );
  const platformLabel = status
    ? `${status.goos}/${status.goarch}`
    : selfNode
    ? `${selfNode.os}/${selfNode.arch}`
    : "";
  const rollout = status?.rollout ?? null;
  const rolloutNodes = rollout?.nodes ?? [];
  const hasVisibleRollout = Boolean(rollout && rollout.state !== "idle");
  const { pct, doneCount, totalCount } = computeRolloutProgress(rolloutNodes);
  const isBusy = checking || startingScope !== null || Boolean(rolloutRunning);
  const safeReleaseURL =
    status?.release_url && isSafeHTTPURL(status.release_url) ? status.release_url : "";
  const canSelfUpdate = Boolean(status?.can_self_update);
  const isPausedOrFailed =
    rollout?.state === "halted" || rollout?.state === "failed";

  // Non-admin read-only presentation (no error toasts, no admin controls)
  if (forbidden || !isAdmin) {
    return (
      <div
        className={cn(
          "rounded-xl border border-border/80 bg-card",
          compact ? "p-4" : "p-5",
          className
        )}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0 space-y-0.5">
            <h3 className="font-display text-sm font-semibold tracking-[-0.025em] text-foreground">
              Software Updates
            </h3>
            <p className="font-mono text-xs text-muted-foreground tabular-nums">
              {currentVersionLabel}
              {platformLabel ? ` · ${platformLabel}` : ""}
            </p>
          </div>
          <Badge variant="outline">Read-only</Badge>
        </div>
        <p className="mt-2 text-xs text-muted-foreground">
          Updates on this computer are managed by an admin.
        </p>
      </div>
    );
  }

  // Status badge helper
  const statusBadge = (() => {
    if (rolloutRunning) {
      return (
        <Badge variant="default">
          <RefreshCw className="h-3 w-3 animate-spin motion-reduce:animate-none" />
          Updating…
        </Badge>
      );
    }
    if (isPausedOrFailed) {
      return (
        <Badge variant={rollout?.state === "halted" ? "warning" : "destructive"}>
          {rollout?.state === "halted" ? "Paused" : "Needs attention"}
        </Badge>
      );
    }
    if (status?.update_available && status.latest_version) {
      return (
        <Badge variant="signal">
          Update {formatVersion(status.latest_version)}
        </Badge>
      );
    }
    if (status?.check_error) {
      return <Badge variant="warning">Check failed</Badge>;
    }
    if (status?.last_checked_at) {
      return (
        <Badge variant="success">
          <Check className="h-3 w-3" />
          Up to date
        </Badge>
      );
    }
    return <Badge variant="outline">{currentVersionLabel}</Badge>;
  })();

  if (compact) {
    return (
      <div
        className={cn(
          "space-y-3 rounded-xl border border-border/80 bg-card p-4",
          className
        )}
      >
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex items-center gap-1.5 font-display text-xs font-semibold text-foreground">
                <Download className="h-3.5 w-3.5 text-muted-foreground" />
                Software Updates
              </span>
              {statusBadge}
            </div>
            <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {currentVersionLabel}
              {platformLabel ? ` · ${platformLabel}` : ""}
              {status?.last_checked_at
                ? ` · Checked ${formatDateTime(status.last_checked_at)}`
                : ""}
            </p>
          </div>
        </div>

        {unavailable ? (
          <p className="text-[11px] text-muted-foreground">
            Update status is unavailable on this server build.
          </p>
        ) : (
          <>
            {reconnecting && (
              <div className="flex items-center gap-2 rounded-lg border border-border bg-secondary/40 px-3 py-2 text-[11px] text-foreground">
                <RefreshCw className="h-3 w-3 shrink-0 animate-spin motion-reduce:animate-none" />
                <span>Restarting this device… reconnecting automatically.</span>
              </div>
            )}

            {hasVisibleRollout && rollout && !reconnecting && (
              <div className="space-y-1.5 rounded-lg border border-border/70 bg-background/60 p-2.5">
                <div className="flex items-center justify-between gap-2 text-[11px]">
                  <span className="font-medium text-foreground">
                    {rollout.state === "running"
                      ? `Updating devices (${doneCount}/${totalCount})`
                      : rollout.state === "completed"
                      ? "All devices updated"
                      : "Update paused for safety"}
                  </span>
                  <span className="font-mono text-muted-foreground tabular-nums">
                    {pct}%
                  </span>
                </div>
                <Progress value={pct} aria-label="Update progress" />
              </div>
            )}

            {status?.check_error && !rolloutRunning && (
              <p
                className={cn(
                  "text-[11px] text-amber-700 dark:text-amber-400",
                  privacyMode && "select-none blur-[4px]"
                )}
              >
                {status.check_error}
              </p>
            )}

            <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-8 gap-1.5 text-xs sm:h-7"
                  disabled={isBusy || loading}
                  onClick={() => void handleCheckNow()}
                >
                  <RefreshCw
                    className={cn(
                      "h-3 w-3",
                      checking && "animate-spin motion-reduce:animate-none"
                    )}
                  />
                  {checking ? "Checking…" : "Check now"}
                </Button>
                {status?.update_available && canSelfUpdate && (
                  <Button
                    type="button"
                    size="sm"
                    className="h-8 gap-1.5 text-xs sm:h-7"
                    disabled={isBusy}
                    onClick={() => void handleStartRollout("self")}
                  >
                    <Download className="h-3 w-3" />
                    Update
                  </Button>
                )}
              </div>
              <Link
                href="/nodes#software-updates"
                onClick={onNavigate}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
              >
                Manage updates
                <ExternalLink className="h-3 w-3" />
              </Link>
            </div>
          </>
        )}
      </div>
    );
  }

  return (
    <div
      className={cn(
        "overflow-hidden rounded-xl border border-border/80 bg-card",
        className
      )}
    >
      {/* Header & Version Summary */}
      <div className="space-y-4 p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-start">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="font-display text-base font-semibold tracking-[-0.025em] text-foreground">
                Software Updates
              </h2>
              {statusBadge}
            </div>
            <p className="font-mono text-xs text-muted-foreground tabular-nums">
              Current {currentVersionLabel}
              {platformLabel ? ` · ${platformLabel}` : ""}
              {status?.last_checked_at
                ? ` · Last checked ${formatDateTime(status.last_checked_at)}`
                : " · Not checked yet"}
            </p>
            {status?.latest_version &&
              (status.update_available ||
                status.latest_version !== status.current_version) && (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-0.5 text-xs">
                  <span className="text-foreground">
                    Latest release:{" "}
                    <span className="font-mono font-medium tabular-nums">
                      {formatVersion(status.latest_version)}
                    </span>
                  </span>
                  {safeReleaseURL && (
                    <a
                      href={safeReleaseURL}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
                    >
                      Release notes
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  )}
                </div>
              )}
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={isBusy || loading || unavailable}
              onClick={() => void handleCheckNow()}
            >
              <RefreshCw
                className={cn(
                  "h-3.5 w-3.5",
                  checking && "animate-spin motion-reduce:animate-none"
                )}
              />
              {checking ? "Checking…" : "Check now"}
            </Button>

            {status && !unavailable && (
              <Button
                type="button"
                variant={status.update_available ? "default" : "outline"}
                size="sm"
                disabled={isBusy || !canSelfUpdate}
                onClick={() => void handleStartRollout("self")}
              >
                <Download className="h-3.5 w-3.5" />
                {startingScope === "self" ? "Starting…" : "Update this device"}
              </Button>
            )}

            {status && !unavailable && effectivePairedCount > 0 && (
              <Button
                type="button"
                variant={status.update_available ? "outline" : "secondary"}
                size="sm"
                disabled={isBusy || !canSelfUpdate}
                onClick={() => void handleStartRollout("mesh")}
              >
                {startingScope === "mesh" ? "Starting…" : "Update all devices"}
              </Button>
            )}
          </div>
        </div>

        {unavailable && (
          <p className="rounded-lg border border-border/60 bg-background/50 px-3.5 py-2.5 text-xs text-muted-foreground">
            Update controls aren&apos;t available on this server build.
          </p>
        )}

        {status?.check_error && !rolloutRunning && (
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-800 dark:text-amber-300"
          >
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span
              className={cn(
                "min-w-0 break-words",
                privacyMode && "select-none blur-[4px]"
              )}
            >
              {status.check_error}
            </span>
          </div>
        )}

        {status && !canSelfUpdate && (
          <p className="text-xs text-muted-foreground">
            Automatic replacement isn&apos;t available for this install — download the
            latest release manually when ready.
          </p>
        )}

        {reconnecting && (
          <div
            role="status"
            className="flex items-center gap-2 rounded-lg border border-border bg-secondary/40 px-3.5 py-2.5 text-xs text-foreground"
          >
            <RefreshCw className="h-3.5 w-3.5 shrink-0 animate-spin motion-reduce:animate-none" />
            <span>Restarting this device… reconnecting automatically.</span>
          </div>
        )}
      </div>

      {/* Live Rolling Progress Panel */}
      {hasVisibleRollout && rollout && (
        <div className="space-y-4 border-t border-border/60 bg-background/40 p-5 sm:p-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="font-display text-sm font-semibold tracking-[-0.025em] text-foreground">
                  {rollout.state === "running"
                    ? "Rolling update in progress"
                    : rollout.state === "completed"
                    ? "Update completed"
                    : "Update paused for safety"}
                </h3>
                {rollout.target_version && (
                  <span className="font-mono text-xs text-muted-foreground tabular-nums">
                    → {formatVersion(rollout.target_version)}
                  </span>
                )}
              </div>
              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                {doneCount} of {totalCount} up to date
              </span>
            </div>

            <Progress value={pct} aria-label="Rolling update progress" />

            {isPausedOrFailed && (
              <div
                role="alert"
                className={cn(
                  "flex items-start gap-2 rounded-lg border px-3.5 py-2.5 text-xs",
                  rollout.state === "halted"
                    ? "border-amber-500/30 bg-amber-500/10 text-amber-800 dark:text-amber-300"
                    : "border-destructive/30 bg-destructive/10 text-destructive"
                )}
              >
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <div className="min-w-0 space-y-0.5">
                  <p className="font-medium">
                    Remaining devices were paused automatically to keep your network safe.
                  </p>
                  {rollout.error && (
                    <p
                      className={cn(
                        "break-words opacity-90",
                        privacyMode && "select-none blur-[4px]"
                      )}
                    >
                      {rollout.error}
                    </p>
                  )}
                </div>
              </div>
            )}

            {rollout.state === "completed" && (
              <div className="flex items-center gap-2 text-xs text-signal-ink">
                <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                <span>
                  Every device verified the new release
                  {rollout.finished_at
                    ? ` · Finished ${formatDateTime(rollout.finished_at)}`
                    : ""}
                  .
                </span>
              </div>
            )}
          </div>

          {rolloutNodes.length > 0 && (
            <div className="divide-y divide-border/60 overflow-hidden rounded-lg border border-border/70 bg-card">
              {rolloutNodes.map((node) => {
                const meta = stageMeta(node.state);
                const nodeDisplayName =
                  (node.self
                    ? node.name
                    : peerDisplayName(node.node_id, node.name)) ||
                  node.node_id.slice(0, 8);
                return (
                  <div
                    key={node.node_id}
                    className="flex flex-col justify-between gap-2 px-4 py-3 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={cn(
                            "min-w-0 truncate text-sm font-medium text-foreground",
                            privacyMode && "select-none blur-[4px]"
                          )}
                        >
                          {nodeDisplayName}
                        </span>
                        {node.self && (
                          <Badge variant="outline" className="text-[10px]">
                            This device
                          </Badge>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                        <span>
                          {node.goos}/{node.goarch}
                        </span>
                        <span>·</span>
                        <span>
                          {formatVersion(node.from_version)} →{" "}
                          {formatVersion(node.target_version)}
                        </span>
                      </div>
                      {node.message && (
                        <p
                          className={cn(
                            "break-words text-xs text-muted-foreground",
                            privacyMode && "select-none blur-[4px]"
                          )}
                        >
                          {node.message}
                        </p>
                      )}
                    </div>

                    <div className="shrink-0">
                      <Badge variant={meta.variant}>
                        {meta.active && (
                          <RefreshCw className="h-3 w-3 animate-spin motion-reduce:animate-none" />
                        )}
                        {node.state === "healthy" && <Check className="h-3 w-3" />}
                        {meta.label}
                      </Badge>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Automatic Update Policy & LAN Relay Toggle */}
      {status && !unavailable && (
        <div className="space-y-5 border-t border-border/60 p-5 sm:p-6">
          <fieldset className="space-y-2.5" disabled={savingConfig || Boolean(rolloutRunning)}>
            <legend className="text-xs font-medium text-foreground">
              Automatic update mode
            </legend>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Automatic update mode">
              {MODE_OPTIONS.map((opt) => {
                const selected = status.mode === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    disabled={savingConfig || Boolean(rolloutRunning)}
                    onClick={() => {
                      if (!selected) void handleConfigPatch({ mode: opt.value });
                    }}
                    className={cn(
                      "flex min-h-[56px] flex-col items-start justify-center gap-0.5 rounded-lg border px-3.5 py-2.5 text-left transition-[background-color,border-color,transform] duration-150 ease-out-quint active:scale-[0.99] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-60",
                      selected
                        ? "border-foreground/50 bg-secondary/50 text-foreground"
                        : "border-border/70 bg-background/40 text-muted-foreground hover:border-border hover:bg-secondary/25 hover:text-foreground"
                    )}
                  >
                    <span className="flex w-full items-center justify-between gap-2 text-xs font-semibold text-foreground">
                      <span>{opt.label}</span>
                      {selected && (
                        <Check className="gs-check-pop h-3.5 w-3.5 shrink-0 text-signal-ink" />
                      )}
                    </span>
                    <span className="text-[11px] leading-relaxed text-muted-foreground">
                      {opt.description}
                    </span>
                  </button>
                );
              })}
            </div>
          </fieldset>

          <div className="flex items-start justify-between gap-4 border-t border-border/60 pt-4">
            <div className="min-w-0 space-y-0.5">
              <p className="text-xs font-medium text-foreground">
                Allow updates from paired devices
              </p>
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                Lets another paired Go-Share computer send verified updates over your
                local network.
              </p>
            </div>
            <Switch
              checked={Boolean(status.allow_mesh)}
              disabled={savingConfig || Boolean(rolloutRunning)}
              onCheckedChange={(checked) =>
                void handleConfigPatch({ allow_mesh: checked })
              }
              aria-label="Allow updates from paired devices"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 pt-3 text-[11px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
              Every update is verified before installing. If anything goes wrong, the
              previous version is kept.
            </span>
          </div>

          <details className="group border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
            <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
              <span>Technical details</span>
              <span className="font-mono text-[10px] opacity-70 group-open:hidden">
                Show
              </span>
              <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">
                Hide
              </span>
            </summary>
            <dl className="mt-2 grid grid-cols-1 gap-2 pb-1 font-mono text-[11px] sm:grid-cols-3">
              <div className="rounded-md border border-border/60 bg-background/50 px-2.5 py-1.5">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                  Check interval
                </dt>
                <dd className="mt-0.5 text-foreground">
                  {formatInterval(status.interval_seconds)}
                </dd>
              </div>
              <div className="rounded-md border border-border/60 bg-background/50 px-2.5 py-1.5">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                  Release source
                </dt>
                <dd className="mt-0.5 truncate text-foreground">
                  {status.repo || "—"}
                </dd>
              </div>
              <div className="rounded-md border border-border/60 bg-background/50 px-2.5 py-1.5">
                <dt className="text-[10px] uppercase tracking-wider text-muted-foreground">
                  Release key
                </dt>
                <dd className="mt-0.5 text-foreground">
                  {status.has_pinned_key ? "Pinned" : "Not configured"}
                </dd>
              </div>
            </dl>
          </details>
        </div>
      )}
    </div>
  );
}
