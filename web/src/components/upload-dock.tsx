"use client";

import * as React from "react";
import { CheckCircle2, ChevronDown, ChevronUp, Pause, Play, UploadCloud, X, AlertCircle } from "lucide-react";
import { useApp } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { formatBytes } from "@/lib/utils";

export function UploadDock() {
  const { uploads, togglePauseUpload, cancelUpload, clearFinishedUploads } = useApp();
  const [collapsed, setCollapsed] = React.useState(false);

  if (uploads.length === 0) return null;

  const activeCount = uploads.filter((u) => u.status === "uploading" || u.status === "queued").length;

  return (
    <div className="fixed bottom-4 right-4 z-40 w-[calc(100%-2rem)] max-w-sm overflow-hidden rounded-xl border bg-card/95 shadow-2xl backdrop-blur">
      <div className="flex items-center justify-between border-b bg-muted/40 px-3.5 py-2.5">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <UploadCloud className="h-4 w-4 text-sky-500" />
          <span>
            {activeCount > 0 ? `Uploading ${activeCount} file${activeCount > 1 ? "s" : ""}` : "Uploads Complete"}
          </span>
        </div>
        <div className="flex items-center gap-1">
          {activeCount === 0 && (
            <Button variant="ghost" size="sm" className="h-7 px-2 text-xs" onClick={clearFinishedUploads}>
              Clear
            </Button>
          )}
          <Button variant="ghost" size="icon" className="h-7 w-7" onClick={() => setCollapsed((c) => !c)}>
            {collapsed ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </Button>
        </div>
      </div>

      {!collapsed && (
        <div className="max-h-72 divide-y overflow-y-auto">
          {uploads.map((item) => {
            const pct = item.totalSize > 0 ? Math.min(100, Math.round((item.offset / item.totalSize) * 100)) : 100;
            return (
              <div key={item.clientId} className="space-y-1.5 p-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-xs font-medium">
                      {item.folderPath ? `${item.folderPath}/` : ""}
                      {item.file.name}
                    </p>
                    <p className="text-[11px] text-muted-foreground">
                      {item.status === "completed" && `Encrypted (${formatBytes(item.totalSize)})`}
                      {item.status === "uploading" &&
                        `${pct}% · ${formatBytes(item.offset)} / ${formatBytes(item.totalSize)} · ${formatBytes(item.speedBps)}/s`}
                      {item.status === "queued" && `Queued (${formatBytes(item.totalSize)})`}
                      {item.status === "paused" && `Paused at ${pct}%`}
                      {item.status === "cancelled" && "Cancelled"}
                      {item.status === "error" && (item.error || "Error")}
                    </p>
                  </div>
                  <div className="flex items-center gap-1">
                    {item.status === "completed" && <CheckCircle2 className="h-4 w-4 text-emerald-500" />}
                    {item.status === "error" && <AlertCircle className="h-4 w-4 text-destructive" />}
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
                          className="h-7 w-7 text-destructive"
                          onClick={() => cancelUpload(item.clientId)}
                          title="Cancel"
                        >
                          <X className="h-3.5 w-3.5" />
                        </Button>
                      </>
                    )}
                  </div>
                </div>
                {(item.status === "uploading" || item.status === "paused") && <Progress value={pct} className="h-1.5" />}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
