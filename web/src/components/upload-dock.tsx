"use client";

import * as React from "react";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  Link2,
  Pause,
  Play,
  RotateCcw,
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { FolderKindIcon } from "@/components/folder-icon";
import { MiddleTruncate } from "@/components/middle-truncate";
import { useAuth, useSecurityUX, useUploads } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { formatFolderDisplay } from "@/lib/folder-labels";
import { safeCopyText } from "@/lib/preview";
import { formatSpeedDecimal, type QueuedUploadItem } from "@/lib/uploader";
import { cn, formatBytes } from "@/lib/utils";
import { acquireWakeLock, releaseWakeLock } from "@/lib/wake-lock";

const UploadRow = React.memo(function UploadRow({
  item,
  copied,
  privacyMode,
  scopeLabel,
  onCopyLink,
  onTogglePause,
  onCancel,
  onRetry,
  onDismiss,
}: {
  item: QueuedUploadItem;
  copied: boolean;
  privacyMode: boolean;
  scopeLabel: string;
  onCopyLink: (
    clientId: string,
    fileId: string,
    fileName: string,
    encryptionMode: QueuedUploadItem["encryptionMode"]
  ) => void;
  onTogglePause: (clientId: string) => void;
  onCancel: (clientId: string) => void;
  onRetry: (clientId: string) => void;
  onDismiss: (clientId: string) => void;
}) {
  const pct =
    item.totalSize > 0
      ? Math.min(100, Math.round((item.offset / item.totalSize) * 1000) / 10)
      : 100;
  const displayPct = Math.round(pct);
  const folderDisplay = item.folderPath ? formatFolderDisplay(item.folderPath) : null;

  const linkTooltip =
    item.encryptionMode === "passphrase"
      ? `Copy 1-hour ${scopeLabel} share link (passphrase required to unlock)`
      : `Copy 1-hour ${scopeLabel} share link`;

  return (
    <div className="space-y-2 p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0 flex-1">
          <div className="text-xs font-medium text-foreground">
            <MiddleTruncate
              text={item.fileName}
              tailLength={14}
              className={cn(privacyMode && "select-none blur-[4px]")}
              title={privacyMode ? undefined : item.fileName}
            />
          </div>
          <div className="mt-0.5 flex min-w-0 items-center gap-1.5 text-[11px] text-muted-foreground tabular-nums">
            {folderDisplay?.label && (
              <>
                <span
                  className={cn(
                    "inline-flex max-w-[130px] shrink-0 items-center gap-1",
                    privacyMode && "select-none blur-[4px]"
                  )}
                  title={privacyMode ? undefined : folderDisplay.label}
                >
                  <FolderKindIcon kind={folderDisplay.kind} className="opacity-75" />
                  <span className="truncate">{folderDisplay.label}</span>
                </span>
                <span aria-hidden="true" className="shrink-0">·</span>
              </>
            )}
            <span className="min-w-0 truncate">
              {item.status === "completed" && `Saved & encrypted · ${formatBytes(item.totalSize)}`}
              {item.status === "uploading" &&
                (item.speedBps > 0
                  ? `${displayPct}% · ${formatBytes(item.offset)} / ${formatBytes(item.totalSize)} · ${formatSpeedDecimal(item.speedBps)}`
                  : `${displayPct}% · ${formatBytes(item.offset)} / ${formatBytes(item.totalSize)} · Starting…`)}
              {item.status === "queued" && `Queued · ${formatBytes(item.totalSize)}`}
              {item.status === "paused" && `Paused at ${displayPct}%`}
              {item.status === "cancelled" && "Cancelled"}
              {item.status === "error" && (
                <span className="text-destructive">{item.error || "Upload failed"}</span>
              )}
            </span>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-0.5">
          {item.status === "completed" && item.result?.id && (
            <Button
              variant="ghost"
              size="icon"
              className="h-9 w-9 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
              title={linkTooltip}
              aria-label={`Copy share link for ${item.fileName}`}
              onClick={() => onCopyLink(item.clientId, item.result!.id, item.fileName, item.encryptionMode)}
            >
              {copied ? (
                <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
              ) : (
                <Link2 className="h-3.5 w-3.5" />
              )}
            </Button>
          )}
          {item.status === "completed" && (
            <CheckCircle2 className="gs-check-pop mx-1 h-3.5 w-3.5 text-signal-ink" aria-label="Upload completed" />
          )}
          {item.status === "error" && (
            <>
              {item.file && (
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-9 w-9 text-foreground hover:text-signal-ink sm:h-7 sm:w-7"
                  onClick={() => onRetry(item.clientId)}
                  title="Retry upload"
                  aria-label={`Retry ${item.fileName}`}
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                </Button>
              )}
              <Button
                variant="ghost"
                size="icon"
                className="h-9 w-9 text-muted-foreground hover:text-destructive sm:h-7 sm:w-7"
                onClick={() => onDismiss(item.clientId)}
                title="Dismiss"
                aria-label={`Dismiss ${item.fileName}`}
              >
                <X className="h-3.5 w-3.5" />
              </Button>
              <AlertCircle className="mx-0.5 h-3.5 w-3.5 text-destructive" aria-label="Upload failed" />
            </>
          )}
          {item.status === "queued" && (
            <Button
              variant="ghost"
              size="icon"
              className="h-9 w-9 text-muted-foreground hover:text-destructive sm:h-7 sm:w-7"
              onClick={() => onCancel(item.clientId)}
              title="Cancel queued upload"
              aria-label={`Cancel ${item.fileName}`}
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          )}
          {(item.status === "uploading" || item.status === "paused") && (
            <>
              <Button
                variant="ghost"
                size="icon"
                className="h-9 w-9 sm:h-7 sm:w-7"
                onClick={() => onTogglePause(item.clientId)}
                title={item.status === "paused" ? "Resume" : "Pause"}
                aria-label={item.status === "paused" ? `Resume ${item.fileName}` : `Pause ${item.fileName}`}
              >
                {item.status === "paused" ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="h-9 w-9 text-muted-foreground hover:text-destructive sm:h-7 sm:w-7"
                onClick={() => onCancel(item.clientId)}
                title="Cancel"
                aria-label={`Cancel ${item.fileName}`}
              >
                <X className="h-3.5 w-3.5" />
              </Button>
            </>
          )}
        </div>
      </div>
      {(item.status === "uploading" || item.status === "paused") && <Progress value={pct} />}
    </div>
  );
});

export function UploadDock() {
  const { setupStatus } = useAuth();
  const { privacyMode } = useSecurityUX();
  const { uploads, togglePauseUpload, cancelUpload, retryUpload, dismissUpload, clearFinishedUploads } = useUploads();
  const [collapsed, setCollapsed] = React.useState(false);
  const [copiedId, setCopiedId] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);
  const initializedMobileRef = React.useRef(false);
  const hasActiveTransfer = uploads.some((u) => u.status === "uploading" || u.status === "queued");

  React.useEffect(() => {
    if (!hasActiveTransfer) return;
    acquireWakeLock();
    return () => {
      releaseWakeLock();
    };
  }, [hasActiveTransfer]);

  // Start compact on small phones so the dock stays a slim pill above the bottom tab bar until tapped.
  React.useEffect(() => {
    if (initializedMobileRef.current) return;
    if (uploads.length > 0 && typeof window !== "undefined") {
      initializedMobileRef.current = true;
      if (window.innerWidth < 640) {
        setCollapsed(true);
      }
    }
  }, [uploads.length]);

  React.useEffect(() => {
    if (uploads.length === 0) {
      initializedMobileRef.current = false;
    }
  }, [uploads.length]);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const scopeLabel =
    setupStatus?.wan_mode === "guest-funnel"
      ? "public web"
      : setupStatus?.wan_mode === "overlay" || setupStatus?.wan_mode === "tsnet"
      ? "private VPN"
      : "local Wi-Fi";

  const quickCopyShareLink = React.useCallback(
    async (
      clientId: string,
      fileId: string,
      fileName: string,
      encryptionMode: QueuedUploadItem["encryptionMode"]
    ) => {
      try {
        const res = await api.createShareLink(fileId, { expires_in_seconds: 3600 });
        const url = res.share_url || `${window.location.origin}/s/${encodeURIComponent(res.token)}`;
        const ok = await safeCopyText(url);
        if (!ok) {
          toast.error("Clipboard unavailable on this origin");
          return;
        }
        setCopiedId(clientId);
        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = window.setTimeout(() => {
          setCopiedId((prev) => (prev === clientId ? null : prev));
        }, 1800);
        toast.success(`Copied 1h ${scopeLabel} link`, {
          description:
            encryptionMode === "passphrase"
              ? `${fileName} · Passphrase required to unlock`
              : fileName,
        });
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Failed to create share link");
      }
    },
    [scopeLabel]
  );

  if (uploads.length === 0) return null;

  const activeItems = uploads.filter((u) => u.status === "uploading" || u.status === "queued" || u.status === "paused");
  const activeCount = uploads.filter((u) => u.status === "uploading" || u.status === "queued").length;
  const pausedCount = uploads.filter((u) => u.status === "paused").length;
  const errorCount = uploads.filter((u) => u.status === "error").length;

  const totalBatchBytes = activeItems.reduce((acc, u) => acc + Math.max(0, u.totalSize), 0);
  const uploadedBatchBytes = activeItems.reduce((acc, u) => acc + Math.min(u.offset, u.totalSize), 0);
  const aggPct = totalBatchBytes > 0 ? Math.min(100, (uploadedBatchBytes / totalBatchBytes) * 100) : 0;
  const activeSpeedBps = uploads.reduce((acc, u) => acc + (u.status === "uploading" ? u.speedBps : 0), 0);

  const showSpeedHero = activeCount > 0 && activeSpeedBps > 0;

  let headerText: string;
  if (activeCount > 0) {
    headerText = showSpeedHero
      ? `Uploading ${activeCount} · ${Math.round(aggPct)}%`
      : `Uploading ${activeCount} · ${Math.round(aggPct)}% · Starting…`;
  } else if (pausedCount > 0) {
    headerText = `${pausedCount} paused · ${Math.round(aggPct)}%`;
  } else if (errorCount > 0) {
    headerText = `${errorCount} upload${errorCount > 1 ? "s" : ""} failed`;
  } else {
    headerText = `Uploads complete (${uploads.length})`;
  }

  return (
    <div className="glass-chrome gs-bar-enter fixed bottom-[calc(4.25rem+env(safe-area-inset-bottom,0px))] left-[max(0.75rem,env(safe-area-inset-left,0px))] right-[max(0.75rem,env(safe-area-inset-right,0px))] z-40 w-auto max-w-none overflow-hidden rounded-xl border border-border/80 shadow-2xl lg:bottom-[max(1rem,env(safe-area-inset-bottom,0px))] lg:left-[15rem] lg:right-auto lg:w-full lg:max-w-sm">
      <div className="flex items-center justify-between gap-2 border-b border-border/60 px-3 py-1.5 sm:px-3.5 sm:py-2">
        <button
          type="button"
          onClick={() => setCollapsed((c) => !c)}
          aria-expanded={!collapsed}
          className="flex min-h-[36px] min-w-0 flex-1 items-center gap-2 text-left text-xs font-medium text-foreground sm:min-h-[28px]"
        >
          {errorCount > 0 && activeCount === 0 ? (
            <AlertCircle className="h-3.5 w-3.5 shrink-0 text-destructive" />
          ) : activeCount === 0 && pausedCount === 0 ? (
            <CheckCircle2 className="gs-check-pop h-3.5 w-3.5 shrink-0 text-signal-ink" />
          ) : (
            <UploadCloud className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
          )}
          <span className="truncate tabular-nums">{headerText}</span>
        </button>
        <div className="flex shrink-0 items-center gap-1">
          {activeCount === 0 && pausedCount === 0 && (
            <Button
              variant="ghost"
              size="sm"
              className="h-9 px-2.5 text-xs text-muted-foreground sm:h-7 sm:px-2"
              onClick={clearFinishedUploads}
            >
              Clear
            </Button>
          )}
          <Button
            variant="ghost"
            size="icon"
            className="h-9 w-9 text-muted-foreground sm:h-7 sm:w-7"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? "Expand upload queue" : "Collapse upload queue"}
          >
            <ChevronDown
              className={`h-4 w-4 transition-transform duration-200 ease-out-quint ${collapsed ? "rotate-180" : ""}`}
            />
          </Button>
        </div>
      </div>

      {/* Live Doto speed hero readout & GPU-composited Signal progress hairline during active transfers */}
      {showSpeedHero && (
        <div className={cn("px-3 py-2 sm:px-3.5", !collapsed && "border-b border-border/60")}>
          <div className="flex items-baseline justify-between gap-2">
            <span
              className="font-pixel text-lg font-semibold leading-none tracking-tight text-foreground tabular-nums sm:text-xl"
              aria-live="off"
            >
              {formatSpeedDecimal(activeSpeedBps)}
            </span>
            <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {formatBytes(uploadedBatchBytes)} / {formatBytes(totalBatchBytes)}
            </span>
          </div>
          <div className="mt-2 h-0.5 w-full overflow-hidden rounded-full bg-secondary/80" aria-hidden="true">
            <div
              className="h-full w-full origin-left bg-signal transition-transform duration-150 ease-out-quint"
              style={{ transform: `scaleX(${Math.max(0.02, aggPct / 100)})` }}
            />
          </div>
        </div>
      )}

      {/* Compact GPU-composited progress hairline visible when collapsed while starting or paused */}
      {collapsed && !showSpeedHero && (activeCount > 0 || pausedCount > 0) && (
        <div className="h-0.5 w-full overflow-hidden bg-secondary/80" aria-hidden="true">
          <div
            className="h-full w-full origin-left bg-signal transition-transform duration-150 ease-out-quint"
            style={{ transform: `scaleX(${Math.max(0.02, aggPct / 100)})` }}
          />
        </div>
      )}

      {!collapsed && (
        <div className="gs-bar-enter max-h-[40dvh] divide-y divide-border/60 overflow-y-auto overscroll-contain lg:max-h-72">
          {uploads.map((item) => (
            <UploadRow
              key={item.clientId}
              item={item}
              copied={copiedId === item.clientId}
              privacyMode={privacyMode}
              scopeLabel={scopeLabel}
              onCopyLink={quickCopyShareLink}
              onTogglePause={togglePauseUpload}
              onCancel={cancelUpload}
              onRetry={retryUpload}
              onDismiss={dismissUpload}
            />
          ))}
        </div>
      )}
    </div>
  );
}
