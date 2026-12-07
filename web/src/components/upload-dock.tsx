"use client";

import * as React from "react";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Link2,
  Pause,
  Play,
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { useApp } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { api } from "@/lib/api";
import { formatBytes } from "@/lib/utils";

export function UploadDock() {
  const { uploads, togglePauseUpload, cancelUpload, clearFinishedUploads } = useApp();
  const [collapsed, setCollapsed] = React.useState(false);
  const [copiedId, setCopiedId] = React.useState<string | null>(null);

  if (uploads.length === 0) return null;

  const activeCount = uploads.filter((u) => u.status === "uploading" || u.status === "queued").length;

  const quickCopyShareLink = async (clientId: string, fileId: string, fileName: string) => {
    try {
      const res = await api.createShareLink(fileId, { expires_in_seconds: 3600 });
      const url = res.share_url || `${window.location.origin}/s/${res.token}`;
      await navigator.clipboard.writeText(url);
      setCopiedId(clientId);
      setTimeout(() => setCopiedId((prev) => (prev === clientId ? null : prev)), 1800);
      toast.success(`LAN share link copied for ${fileName}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create share link");
    }
  };

  return (
    <div className="glass-chrome fixed bottom-[calc(4.75rem+env(safe-area-inset-bottom,0px))] right-4 z-40 w-[calc(100%-2rem)] max-w-sm overflow-hidden rounded-xl border border-border/80 shadow-2xl lg:bottom-4">
      <div className="flex items-center justify-between border-b border-border/60 px-3.5 py-2.5">
        <div className="flex items-center gap-2 text-xs font-medium text-foreground">
          <UploadCloud className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="tabular-nums">
            {activeCount > 0 ? `Uploading ${activeCount} file${activeCount > 1 ? "s" : ""}` : "Uploads complete"}
          </span>
        </div>
        <div className="flex items-center gap-1">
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
            {collapsed ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </Button>
        </div>
      </div>

      {!collapsed && (
        <div className="max-h-72 divide-y divide-border/60 overflow-y-auto overscroll-contain">
          {uploads.map((item) => {
            const pct = item.totalSize > 0 ? Math.min(100, Math.round((item.offset / item.totalSize) * 100)) : 100;
            return (
              <div key={item.clientId} className="space-y-2 p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-xs font-medium text-foreground">
                      {item.folderPath ? `${item.folderPath}/` : ""}
                      {item.file.name}
                    </p>
                    <p className="text-[11px] text-muted-foreground tabular-nums">
                      {item.status === "completed" && `Encrypted · ${formatBytes(item.totalSize)}`}
                      {item.status === "uploading" &&
                        `${pct}% · ${formatBytes(item.offset)} / ${formatBytes(item.totalSize)} · ${formatBytes(item.speedBps)}/s`}
                      {item.status === "queued" && `Queued · ${formatBytes(item.totalSize)}`}
                      {item.status === "paused" && `Paused at ${pct}%`}
                      {item.status === "cancelled" && "Cancelled"}
                      {item.status === "error" && (item.error || "Error")}
                    </p>
                  </div>
                  <div className="flex items-center gap-1">
                    {item.status === "completed" && item.result?.id && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-7 w-7 text-muted-foreground hover:text-foreground"
                        title="Copy 1-hour LAN share link"
                        onClick={() => quickCopyShareLink(item.clientId, item.result!.id, item.file.name)}
                      >
                        {copiedId === item.clientId ? (
                          <Check className="h-3.5 w-3.5 text-emerald-500" />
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
                          onClick={() => togglePauseUpload(item.clientId)}
                          title={item.status === "paused" ? "Resume" : "Pause"}
                        >
                          {item.status === "paused" ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-7 w-7 text-muted-foreground hover:text-destructive"
                          onClick={() => cancelUpload(item.clientId)}
                          title="Cancel"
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
          })}
        </div>
      )}
    </div>
  );
}
