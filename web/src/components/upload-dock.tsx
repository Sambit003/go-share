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
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth, useUploads } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { safeCopyText } from "@/lib/preview";
import type { QueuedUploadItem } from "@/lib/uploader";
import { formatBytes } from "@/lib/utils";

const UploadRow = React.memo(function UploadRow({
  item,
  copied,
  onCopyLink,
  onTogglePause,
  onCancel,
}: {
  item: QueuedUploadItem;
  copied: boolean;
  onCopyLink: (clientId: string, fileId: string, fileName: string) => void;
  onTogglePause: (clientId: string) => void;
  onCancel: (clientId: string) => void;
}) {
  const pct =
    item.totalSize > 0
      ? Math.min(100, Math.round((item.offset / item.totalSize) * 1000) / 10)
      : 100;
  const displayPct = Math.round(pct);

  return (
    <div className="space-y-2 p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0 flex-1">
          <p className="truncate text-xs font-medium text-foreground">
            {item.folderPath ? `${item.folderPath}/` : ""}
            {item.fileName}
          </p>
          <p className="truncate text-[11px] text-muted-foreground tabular-nums">
            {item.status === "completed" && `Encrypted · ${formatBytes(item.totalSize)}`}
            {item.status === "uploading" &&
              `${displayPct}% · ${formatBytes(item.offset)} / ${formatBytes(item.totalSize)} · ${formatBytes(item.speedBps)}/s`}
            {item.status === "queued" && `Queued · ${formatBytes(item.totalSize)}`}
            {item.status === "paused" && `Paused at ${displayPct}%`}
            {item.status === "cancelled" && "Cancelled"}
            {item.status === "error" && (item.error || "Error")}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {item.status === "completed" && item.result?.id && (
            <Button
              variant="ghost"
              size="icon"
              className="h-7 w-7 text-muted-foreground hover:text-foreground"
              title="Copy 1-hour LAN share link"
              aria-label={`Copy share link for ${item.fileName}`}
              onClick={() => onCopyLink(item.clientId, item.result!.id, item.fileName)}
            >
              {copied ? (
                <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
              ) : (
                <Link2 className="h-3.5 w-3.5" />
              )}
            </Button>
          )}
          {item.status === "completed" && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />}
          {item.status === "error" && <AlertCircle className="h-3.5 w-3.5 text-destructive" />}
          {(item.status === "uploading" || item.status === "paused") && (
            <>
              <Button
                variant="ghost"
                size="icon"
                className="h-7 w-7"
                onClick={() => onTogglePause(item.clientId)}
                title={item.status === "paused" ? "Resume" : "Pause"}
                aria-label={item.status === "paused" ? `Resume ${item.fileName}` : `Pause ${item.fileName}`}
              >
                {item.status === "paused" ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="h-7 w-7 text-muted-foreground hover:text-destructive"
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
  const { uploads, togglePauseUpload, cancelUpload, clearFinishedUploads } = useUploads();
  const [collapsed, setCollapsed] = React.useState(false);
  const [copiedId, setCopiedId] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const quickCopyShareLink = React.useCallback(async (clientId: string, fileId: string, fileName: string) => {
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
      const scopeWord =
        setupStatus?.wan_mode === "guest-funnel"
          ? "public guest"
          : setupStatus?.wan_mode === "overlay" || setupStatus?.wan_mode === "tsnet"
          ? "Tailnet overlay"
          : "LAN-only";
      toast.success(`Copied 1h passwordless ${scopeWord} link`, {
        description: fileName,
      });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create share link");
    }
  }, [setupStatus?.wan_mode]);

  if (uploads.length === 0) return null;

  const activeCount = uploads.filter((u) => u.status === "uploading" || u.status === "queued").length;

  return (
    <div className="glass-chrome gs-bar-enter fixed right-[max(1rem,env(safe-area-inset-right,0px))] top-[calc(3.75rem+env(safe-area-inset-top,0px))] z-40 w-[calc(100%-2rem)] max-w-sm overflow-hidden rounded-xl border border-border/80 shadow-2xl lg:bottom-[max(1rem,env(safe-area-inset-bottom,0px))] lg:top-auto">
      <div className="flex items-center justify-between gap-2 border-b border-border/60 px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-2 text-xs font-medium text-foreground">
          <UploadCloud className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate tabular-nums">
            {activeCount > 0 ? `Uploading ${activeCount} file${activeCount > 1 ? "s" : ""}` : "Uploads complete"}
          </span>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {activeCount === 0 && (
            <Button variant="ghost" size="sm" className="h-7 px-2 text-xs text-muted-foreground" onClick={clearFinishedUploads}>
              Clear
            </Button>
          )}
          <Button
            variant="ghost"
            size="icon"
            className="h-7 w-7 text-muted-foreground"
            onClick={() => setCollapsed((c) => !c)}
            aria-label={collapsed ? "Expand upload queue" : "Collapse upload queue"}
          >
            <ChevronDown
              className={`h-4 w-4 transition-transform duration-200 ease-out-quint ${collapsed ? "rotate-180" : ""}`}
            />
          </Button>
        </div>
      </div>

      {!collapsed && (
        <div className="max-h-[45dvh] divide-y divide-border/60 overflow-y-auto overscroll-contain lg:max-h-72">
          {uploads.map((item) => (
            <UploadRow
              key={item.clientId}
              item={item}
              copied={copiedId === item.clientId}
              onCopyLink={quickCopyShareLink}
              onTogglePause={togglePauseUpload}
              onCancel={cancelUpload}
            />
          ))}
        </div>
      )}
    </div>
  );
}
