"use client";

import * as React from "react";
import {
  AlertCircle,
  CheckCircle2,
  Download,
  File as FileIcon,
  KeyRound,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { BrandWordmark } from "@/components/brand-logo";
import { TlsUpgradeBanner } from "@/components/tls-upgrade-banner";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { api, APIError, QuickSessionInfo, QuickStagedFile } from "@/lib/api";
import { downloadBlobSafely } from "@/lib/preview";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

interface QuickQueueItem {
  id: string;
  file: File;
  loaded: number;
  total: number;
  status: "queued" | "uploading" | "done" | "error" | "cancelled";
  error?: string;
}

export default function QuickDropStandalonePage() {
  const [nonce, setNonce] = React.useState("");
  const [info, setInfo] = React.useState<QuickSessionInfo | null>(null);
  const [loadingInfo, setLoadingInfo] = React.useState(true);
  const [infoError, setInfoError] = React.useState("");

  const [pin, setPin] = React.useState("");
  const [verifying, setVerifying] = React.useState(false);
  const [pinError, setPinError] = React.useState("");

  const [quickToken, setQuickToken] = React.useState("");
  const [stagedFiles, setStagedFiles] = React.useState<QuickStagedFile[]>([]);
  const [queue, setQueue] = React.useState<QuickQueueItem[]>([]);
  const [dropActive, setDropActive] = React.useState(false);
  const [hasTransferred, setHasTransferred] = React.useState(false);
  const [downloadingId, setDownloadingId] = React.useState<string | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const abortMapRef = React.useRef<Map<string, AbortController>>(new Map());

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const s = new URLSearchParams(window.location.search).get("s") || "";
    setNonce(s);
    const ctrl = new AbortController();
    api
      .getQuickInfo(s, ctrl.signal)
      .then((res) => {
        if (ctrl.signal.aborted) return;
        setInfo(res);
        setStagedFiles(res.staged_files || []);
        if (!res.active) {
          setInfoError("This Quick Drop session has expired or is no longer active.");
        }
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setInfoError(err instanceof Error ? err.message : "Quick Drop session not found");
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoadingInfo(false);
      });
    return () => ctrl.abort();
  }, []);

  React.useEffect(() => {
    const map = abortMapRef.current;
    return () => {
      for (const ctrl of map.values()) ctrl.abort();
      map.clear();
    };
  }, []);

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    const digits = pin.replace(/\D/g, "");
    if (digits.length !== 6) {
      setPinError("Enter the 6-digit PIN shown on the host screen.");
      return;
    }
    setVerifying(true);
    setPinError("");
    try {
      const res = await api.verifyQuickPin(nonce, digits);
      setQuickToken(res.token);
      if (res.staged_files) setStagedFiles(res.staged_files);
      toast.success(`Connected to ${info?.host_name || "Go-Share"}`);
    } catch (err) {
      if (err instanceof APIError && err.status === 429) {
        setPinError("Too many PIN attempts. Wait a minute before trying again.");
      } else {
        setPinError(err instanceof Error ? err.message : "Invalid PIN — check the host screen and try again.");
      }
    } finally {
      setVerifying(false);
    }
  };

  const enqueueQuickFiles = React.useCallback(
    async (picked: File[]) => {
      if (!quickToken || picked.length === 0) return;
      const items: QuickQueueItem[] = picked.map((file) => ({
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        file,
        loaded: 0,
        total: file.size || 1,
        status: "queued",
      }));
      setQueue((prev) => [...items, ...prev]);

      for (const it of items) {
        const ctrl = new AbortController();
        abortMapRef.current.set(it.id, ctrl);
        setQueue((prev) => prev.map((q) => (q.id === it.id ? { ...q, status: "uploading" } : q)));
        try {
          await api.uploadQuickFile(
            quickToken,
            it.file,
            (loaded, total) => {
              setQueue((prev) =>
                prev.map((q) => (q.id === it.id ? { ...q, loaded, total: total || q.total } : q))
              );
            },
            ctrl.signal
          );
          setQueue((prev) =>
            prev.map((q) => (q.id === it.id ? { ...q, status: "done", loaded: q.total } : q))
          );
          setHasTransferred(true);
        } catch (err) {
          const isAbort = err instanceof DOMException && err.name === "AbortError";
          setQueue((prev) =>
            prev.map((q) =>
              q.id === it.id
                ? {
                    ...q,
                    status: isAbort ? "cancelled" : "error",
                    error: isAbort ? undefined : err instanceof Error ? err.message : "Upload failed",
                  }
                : q
            )
          );
        } finally {
          abortMapRef.current.delete(it.id);
        }
      }
    },
    [quickToken]
  );

  const handleCancelItem = (id: string) => {
    abortMapRef.current.get(id)?.abort();
    abortMapRef.current.delete(id);
  };

  const handleDownloadStaged = async (f: QuickStagedFile) => {
    if (!quickToken) return;
    setDownloadingId(f.id);
    try {
      const resp = await fetch(`/api/v1/quick/files/${encodeURIComponent(f.id)}`, {
        headers: { "X-GoShare-Quick-Token": quickToken },
      });
      if (!resp.ok) {
        const data = await resp.json().catch(() => ({}));
        throw new Error(data.error || `Download failed (HTTP ${resp.status})`);
      }
      const blob = await resp.blob();
      downloadBlobSafely(blob, f.name);
      setHasTransferred(true);
      toast.success(`Downloaded ${f.name}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Download failed");
    } finally {
      setDownloadingId(null);
    }
  };

  const completedCount = queue.filter((q) => q.status === "done").length;

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background px-4 pb-[calc(2rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-md space-y-5">
        <div className="flex flex-col items-center text-center">
          <BrandWordmark size={26} />
          <p className="mt-2 text-xs text-muted-foreground">Instant Zero-CA LAN Quick Drop</p>
        </div>

        <div className="overflow-hidden rounded-2xl border border-border/80 bg-card shadow-sm">
          {loadingInfo ? (
            <div className="flex flex-col items-center justify-center gap-3 px-6 py-14 text-center text-xs text-muted-foreground">
              <Loader2 className="h-5 w-5 animate-spin motion-reduce:animate-none" />
              <span>Checking Quick Drop session…</span>
            </div>
          ) : infoError || !info?.active ? (
            <div className="flex flex-col items-center px-6 py-12 text-center">
              <AlertCircle className="h-8 w-8 text-destructive" />
              <p className="mt-3 text-base font-semibold text-foreground">Quick Drop Unavailable</p>
              <p className="mt-1 max-w-xs text-xs leading-relaxed text-muted-foreground">
                {infoError || "Ask the host to run `go-share serve --quick` and scan the fresh QR code."}
              </p>
            </div>
          ) : !quickToken ? (
            /* Step 1: 6-digit TOFU PIN entry */
            <form onSubmit={(e) => void handleVerify(e)} className="space-y-5 p-5 sm:p-6">
              <div className="space-y-1.5 text-center">
                <div className="flex flex-wrap items-center justify-center gap-1.5">
                  <Badge variant="success">Same Wi-Fi</Badge>
                  {info.verification_code && (
                    <Badge variant="outline" className="font-mono">
                      Code {info.verification_code}
                    </Badge>
                  )}
                </div>
                <h1 className="pt-1 font-display text-xl font-semibold tracking-[-0.03em] text-foreground">
                  Drop to {info.host_name || "Go-Share"}
                </h1>
                <p className="text-xs text-muted-foreground">
                  Enter the 6-digit PIN shown in the host terminal to unlock this session.
                </p>
              </div>

              <div className="space-y-2">
                <Input
                  maxLength={6}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  enterKeyHint="go"
                  autoFocus
                  placeholder="000000"
                  className="h-14 text-center font-mono text-2xl tracking-[0.4em] tabular-nums"
                  value={pin}
                  onChange={(e) => {
                    setPin(e.target.value.replace(/\D/g, "").slice(0, 6));
                    setPinError("");
                  }}
                />
                {pinError && (
                  <p role="alert" className="text-center text-xs text-destructive">
                    {pinError}
                  </p>
                )}
              </div>

              <Button type="submit" className="w-full" disabled={verifying || pin.length !== 6}>
                {verifying ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> Verifying PIN…
                  </>
                ) : (
                  <>
                    <KeyRound className="h-4 w-4" /> Unlock Quick Drop
                  </>
                )}
              </Button>

              <p className="flex items-start gap-2 rounded-lg border border-border/60 bg-background/50 p-3 text-[11px] leading-relaxed text-muted-foreground">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
                <span>
                  The 6-digit PIN protects against unauthorized LAN devices. Files are encrypted at rest in the host
                  vault; upgrade to Dual-CA HTTPS for encryption in transit.
                </span>
              </p>
            </form>
          ) : (
            /* Step 2: Unlocked multi-file upload + staged file download */
            <div className="space-y-5 p-5 sm:p-6">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-3.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />
                    <h1 className="truncate font-display text-base font-semibold tracking-tight text-foreground">
                      Connected to {info.host_name}
                    </h1>
                  </div>
                  {info.expires_at && (
                    <p className="mt-0.5 text-[11px] text-muted-foreground tabular-nums">
                      Session expires {formatDateTime(info.expires_at)}
                    </p>
                  )}
                </div>
                <Badge variant="success">Verified</Badge>
              </div>

              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  const list = Array.from(e.target.files || []);
                  if (list.length > 0) void enqueueQuickFiles(list);
                  e.target.value = "";
                }}
              />

              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDropActive(true);
                }}
                onDragLeave={() => setDropActive(false)}
                onDrop={async (e) => {
                  e.preventDefault();
                  setDropActive(false);
                  if (e.dataTransfer) {
                    const entries = await extractDroppedFiles(e.dataTransfer);
                    if (entries.length > 0) {
                      void enqueueQuickFiles(entries.map((it) => it.file));
                    }
                  }
                }}
                onClick={() => fileInputRef.current?.click()}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    fileInputRef.current?.click();
                  }
                }}
                className={cn(
                  "flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-5 py-8 text-center transition-[border-color,background-color,transform] duration-150 ease-out-quint active:scale-[0.99]",
                  dropActive
                    ? "border-emerald-500 bg-emerald-500/10"
                    : "border-border bg-background/40 hover:border-foreground/40"
                )}
              >
                <UploadCloud className="h-7 w-7 text-foreground" />
                <p className="mt-2.5 text-sm font-medium text-foreground">Select Photos or Files</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  Drop multiple files here — saved encrypted into host&apos;s /Quick Drop
                </p>
              </div>

              {/* Upload Progress Queue */}
              {queue.length > 0 && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs text-muted-foreground tabular-nums">
                    <span>
                      Uploads ({completedCount}/{queue.length} done)
                    </span>
                  </div>
                  <div className="max-h-52 divide-y divide-border/60 overflow-y-auto rounded-xl border border-border/80 bg-background/40">
                    {queue.map((item) => {
                      const pct = item.total > 0 ? Math.min(100, Math.round((item.loaded / item.total) * 100)) : 0;
                      return (
                        <div key={item.id} className="space-y-1.5 px-3 py-2.5 text-xs">
                          <div className="flex items-center justify-between gap-2">
                            <span className="min-w-0 truncate font-medium text-foreground">{item.file.name}</span>
                            <div className="flex shrink-0 items-center gap-1.5">
                              {item.status === "done" && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />}
                              {item.status === "error" && <AlertCircle className="h-3.5 w-3.5 text-destructive" />}
                              {item.status === "uploading" && (
                                <button
                                  type="button"
                                  onClick={() => handleCancelItem(item.id)}
                                  className="rounded p-0.5 text-muted-foreground hover:text-destructive"
                                  aria-label={`Cancel ${item.file.name}`}
                                >
                                  <X className="h-3.5 w-3.5" />
                                </button>
                              )}
                            </div>
                          </div>
                          {item.status === "uploading" && (
                            <>
                              <Progress value={pct} />
                              <p className="font-mono text-[10px] text-muted-foreground tabular-nums">
                                {pct}% · {formatBytes(item.loaded)} / {formatBytes(item.file.size)}
                              </p>
                            </>
                          )}
                          {item.status === "done" && (
                            <p className="font-mono text-[10px] text-emerald-600 tabular-nums dark:text-emerald-400">
                              Delivered · {formatBytes(item.file.size)}
                            </p>
                          )}
                          {item.status === "error" && (
                            <p className="text-[11px] text-destructive">{item.error || "Upload failed"}</p>
                          )}
                          {item.status === "cancelled" && (
                            <p className="text-[11px] text-muted-foreground">Cancelled</p>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Host-staged files for instant fetch */}
              {stagedFiles.length > 0 && (
                <div className="space-y-2 border-t border-border/60 pt-4">
                  <p className="text-xs font-semibold text-foreground">
                    Ready to Download ({stagedFiles.length})
                  </p>
                  <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-background/40">
                    {stagedFiles.map((f) => (
                      <div key={f.id} className="flex items-center justify-between gap-2 px-3 py-2.5 text-xs">
                        <div className="flex min-w-0 items-center gap-2">
                          <FileIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                          <div className="min-w-0">
                            <p className="truncate font-medium text-foreground">{f.name}</p>
                            <p className="font-mono text-[10px] text-muted-foreground tabular-nums">
                              {formatBytes(f.size_bytes)}
                            </p>
                          </div>
                        </div>
                        <Button
                          size="sm"
                          variant="secondary"
                          className="h-7 shrink-0 gap-1 text-xs"
                          disabled={downloadingId === f.id}
                          onClick={() => void handleDownloadStaged(f)}
                        >
                          {downloadingId === f.id ? (
                            <Loader2 className="h-3 w-3 animate-spin motion-reduce:animate-none" />
                          ) : (
                            <Download className="h-3 w-3" />
                          )}
                          Save
                        </Button>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="flex items-center justify-center gap-1.5 text-[11px] text-muted-foreground">
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" />
                <span>Strictly scoped to /Quick Drop · zero access to private vault</span>
              </div>
            </div>
          )}
        </div>

        {/* Post-transfer Dual-CA upgrade card */}
        {hasTransferred && <TlsUpgradeBanner forceShow />}
      </div>
    </div>
  );
}
