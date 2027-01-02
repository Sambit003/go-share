"use client";

import * as React from "react";
import { AlertCircle, CheckCircle2, ImageUp, Loader2, RotateCcw, UploadCloud, X } from "lucide-react";
import { toast } from "sonner";
import { MiddleTruncate } from "@/components/middle-truncate";
import { SecureContextPrompt } from "@/components/tls-upgrade-banner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Switch } from "@/components/ui/switch";
import { api, EncryptionMode, SyncPolicy } from "@/lib/api";
import { formatFolderDisplay } from "@/lib/folder-labels";
import { formatBytes } from "@/lib/utils";
import { acquireWakeLock, releaseWakeLock } from "@/lib/wake-lock";

interface PhotoBackupDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultFolder?: string;
  hasPairedPeers: boolean;
  onQueueBackup: (
    files: { file: File; folderPath: string }[],
    opts: { encryptionMode: EncryptionMode; passphrase: string; description: string; syncPolicy: SyncPolicy }
  ) => void;
}

const DEDUP_BATCH_SIZE = 200;
const MAX_HASH_BYTES = 256 * 1024 * 1024; // 256 MiB guard prevents mobile Safari OOM on 4K videos

async function sha384Hex(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-384", buf);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function PhotoBackupDialog({
  open,
  onOpenChange,
  defaultFolder,
  hasPairedPeers,
  onQueueBackup,
}: PhotoBackupDialogProps) {
  const [targetFolder, setTargetFolder] = React.useState(defaultFolder || "Camera Roll");
  const [autoReplicate, setAutoReplicate] = React.useState(false);
  const [scanning, setScanning] = React.useState(false);
  const [scanPhase, setScanPhase] = React.useState<"idle" | "hashing" | "checking">("idle");
  const [scanProgress, setScanProgress] = React.useState({ done: 0, total: 0 });
  const [currentFileName, setCurrentFileName] = React.useState("");
  const [scanError, setScanError] = React.useState<string | null>(null);
  const [scanComplete, setScanComplete] = React.useState(false);
  const [newFiles, setNewFiles] = React.useState<File[]>([]);
  const [skippedCount, setSkippedCount] = React.useState(0);
  const [oversizedCount, setOversizedCount] = React.useState(0);
  const [scannedTotal, setScannedTotal] = React.useState(0);
  const [insecureContext, setInsecureContext] = React.useState(false);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const pickerButtonRef = React.useRef<HTMLButtonElement>(null);
  const abortRef = React.useRef<AbortController | null>(null);
  const lastPickedRef = React.useRef<File[]>([]);
  const lastHashedRef = React.useRef<{ hashed: Array<{ file: File; hash: string }>; oversized: File[] } | null>(null);

  React.useEffect(() => {
    if (open && typeof window !== "undefined") {
      setInsecureContext(!window.isSecureContext || typeof crypto === "undefined" || !crypto.subtle);
    }
    if (!open) {
      abortRef.current?.abort();
      setScanning(false);
      setScanPhase("idle");
    }
  }, [open]);

  React.useEffect(() => {
    if (!scanning) return;
    acquireWakeLock();
    return () => {
      releaseWakeLock();
    };
  }, [scanning]);

  const runDedupCheck = React.useCallback(
    async (
      hashed: Array<{ file: File; hash: string }>,
      oversized: File[],
      controller: AbortController
    ) => {
      setScanPhase("checking");
      const existingSet = new Set<string>();
      for (let i = 0; i < hashed.length; i += DEDUP_BATCH_SIZE) {
        if (controller.signal.aborted) return;
        const batch = hashed.slice(i, i + DEDUP_BATCH_SIZE).map((h) => h.hash);
        const res = await api.dedupCheck({ sha384: batch }, controller.signal);
        for (const h of res.existing_sha384 || []) {
          existingSet.add(h.toLowerCase());
        }
      }

      if (controller.signal.aborted) return;
      const seenLocal = new Set<string>();
      const uniqueNew: File[] = [];
      let skipped = 0;
      for (const item of hashed) {
        if (existingSet.has(item.hash) || seenLocal.has(item.hash)) {
          skipped++;
          continue;
        }
        seenLocal.add(item.hash);
        uniqueNew.push(item.file);
      }
      for (const bigFile of oversized) {
        uniqueNew.push(bigFile);
      }
      setNewFiles(uniqueNew);
      setSkippedCount(skipped);
      setOversizedCount(oversized.length);
      setScanComplete(true);
      setScanError(null);
    },
    []
  );

  const runFullScan = React.useCallback(
    async (list: File[]) => {
      if (list.length === 0) return;
      if (typeof crypto === "undefined" || !crypto.subtle) {
        setInsecureContext(true);
        return;
      }

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      lastPickedRef.current = list;
      lastHashedRef.current = null;
      setScanning(true);
      setScanPhase("hashing");
      setScanError(null);
      setScanComplete(false);
      setScannedTotal(list.length);
      setScanProgress({ done: 0, total: list.length });
      setCurrentFileName(list[0]?.name || "");
      setNewFiles([]);
      setSkippedCount(0);
      setOversizedCount(0);

      try {
        // Hash sequentially so mobile RAM stays flat; bypass RAM buffer for >256 MiB 4K videos.
        const hashed: Array<{ file: File; hash: string }> = [];
        const oversized: File[] = [];
        for (let i = 0; i < list.length; i++) {
          if (controller.signal.aborted) return;
          const file = list[i];
          setCurrentFileName(file.name);
          if (file.size > MAX_HASH_BYTES) {
            oversized.push(file);
          } else {
            const hash = await sha384Hex(file);
            hashed.push({ file, hash });
          }
          setScanProgress({ done: i + 1, total: list.length });
        }

        lastHashedRef.current = { hashed, oversized };
        await runDedupCheck(hashed, oversized, controller);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        const msg = err instanceof Error ? err.message : "Failed to scan photos for duplicates";
        setScanError(msg);
        setScanComplete(false);
        setNewFiles([]);
        setSkippedCount(0);
        toast.error(msg);
      } finally {
        if (abortRef.current === controller) {
          setScanning(false);
          setScanPhase("idle");
        }
      }
    },
    [runDedupCheck]
  );

  const handleRetryDedup = async () => {
    if (scanning) return;
    if (lastHashedRef.current) {
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      setScanning(true);
      setScanError(null);
      setScanComplete(false);
      try {
        await runDedupCheck(lastHashedRef.current.hashed, lastHashedRef.current.oversized, controller);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        const msg = err instanceof Error ? err.message : "Failed to check vault duplicates";
        setScanError(msg);
        setScanComplete(false);
        toast.error(msg);
      } finally {
        if (abortRef.current === controller) {
          setScanning(false);
          setScanPhase("idle");
        }
      }
      return;
    }
    if (lastPickedRef.current.length > 0) {
      await runFullScan(lastPickedRef.current);
    }
  };

  const handleCancelScan = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    setScanning(false);
    setScanPhase("idle");
    setScanComplete(false);
    setScannedTotal(0);
    setCurrentFileName("");
  };

  const handleSelectMedia = async (picked: FileList | null) => {
    if (!picked || picked.length === 0) return;
    await runFullScan(Array.from(picked));
  };

  const newTotalBytes = React.useMemo(() => newFiles.reduce((acc, f) => acc + f.size, 0), [newFiles]);
  const progressPct =
    scanPhase === "checking"
      ? 100
      : scanProgress.total > 0
      ? Math.round((scanProgress.done / scanProgress.total) * 100)
      : 0;

  const handleStartBackup = () => {
    if (newFiles.length === 0) return;
    const cleanFolder = targetFolder.trim().replace(/^\/+|\/+$/g, "") || "Camera Roll";
    onQueueBackup(
      newFiles.map((file) => ({ file, folderPath: cleanFolder })),
      {
        encryptionMode: "managed",
        passphrase: "",
        description: "Camera Roll LAN Backup",
        syncPolicy: autoReplicate && hasPairedPeers ? "replicate" : "local",
      }
    );
    toast.success(
      `Backing up ${newFiles.length} new item${newFiles.length === 1 ? "" : "s"} to "${formatFolderDisplay(cleanFolder).label}" (${skippedCount} already backed up)`
    );
    setNewFiles([]);
    setSkippedCount(0);
    setOversizedCount(0);
    setScannedTotal(0);
    setScanComplete(false);
    setScanError(null);
    lastPickedRef.current = [];
    lastHashedRef.current = null;
    onOpenChange(false);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-md"
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          pickerButtonRef.current?.focus();
        }}
      >
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="flex items-center gap-2 py-0.5">
            <ImageUp className="h-4 w-4 text-foreground" /> Photo Backup
          </DialogTitle>
          <DialogDescription>
            Skips duplicate photos automatically and only copies new photos &amp; videos over your Wi-Fi.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          {insecureContext && (
            <SecureContextPrompt
              feature="Skip-Duplicate Photo Backup"
              description="Checking photos for duplicates on your device needs a private HTTPS connection."
            />
          )}

          <div className="space-y-1.5">
            <label
              htmlFor="photo-backup-folder"
              className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground"
            >
              Destination Folder
            </label>
            <Input
              id="photo-backup-folder"
              value={targetFolder}
              maxLength={512}
              onChange={(e) => setTargetFolder(e.target.value)}
              placeholder="Camera Roll"
              className="h-11 text-base sm:h-9 sm:text-sm"
            />
          </div>

          {hasPairedPeers && (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-secondary/30 px-3 py-2.5">
              <div className="min-w-0">
                <p className="text-xs font-medium text-foreground">Also save to my other devices</p>
                <p className="text-[11px] text-muted-foreground">Automatically sends new photos to your computer or drive</p>
              </div>
              <Switch checked={autoReplicate} onCheckedChange={setAutoReplicate} />
            </div>
          )}

          <input
            ref={fileInputRef}
            type="file"
            accept="image/*,video/*"
            multiple
            className="hidden"
            onChange={(e) => {
              void handleSelectMedia(e.target.files);
              e.target.value = "";
            }}
          />

          <Button
            ref={pickerButtonRef}
            type="button"
            variant="outline"
            className="min-h-[56px] w-full flex-col gap-1 border-dashed py-3 text-sm"
            disabled={scanning}
            onClick={() => fileInputRef.current?.click()}
          >
            {scanning ? (
              <span className="inline-flex items-center gap-2">
                <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />
                {scanPhase === "checking"
                  ? "Skipping photos already saved…"
                  : `Checking ${scanProgress.done} of ${scanProgress.total}…`}
              </span>
            ) : (
              <>
                <span className="inline-flex items-center gap-2 font-medium">
                  <ImageUp className="h-4 w-4" /> Select Photos &amp; Videos
                </span>
                <span className="text-[11px] font-normal text-muted-foreground">
                  Skips duplicates automatically — only new items are uploaded
                </span>
              </>
            )}
          </Button>

          {scanning && (
            <div className="space-y-2 rounded-lg border border-border/80 bg-secondary/30 p-3">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="min-w-0 flex-1 truncate text-muted-foreground">
                  {scanPhase === "checking"
                    ? "Skipping photos already saved…"
                    : currentFileName
                    ? `Checking: ${currentFileName}`
                    : "Checking selected photos…"}
                </span>
                <span className="shrink-0 font-mono text-[11px] text-foreground tabular-nums">
                  {progressPct}%
                </span>
              </div>
              <Progress value={progressPct} />
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  {scanProgress.done} / {scanProgress.total}
                </span>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-8 gap-1 px-2 text-xs text-muted-foreground hover:text-destructive"
                  onClick={handleCancelScan}
                >
                  <X className="h-3.5 w-3.5" /> Cancel Scan
                </Button>
              </div>
            </div>
          )}

          {!scanning && scanError && (
            <div
              role="alert"
              className="space-y-2.5 rounded-lg border border-destructive/40 bg-destructive/10 p-3.5 text-xs"
            >
              <div className="flex items-start gap-2 text-destructive">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                <div className="min-w-0 flex-1 space-y-0.5">
                  <p className="font-semibold">Duplicate check failed</p>
                  <p className="break-words text-[11px] opacity-90">{scanError}</p>
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-9 w-full border-destructive/30 text-xs sm:h-8"
                onClick={() => void handleRetryDedup()}
              >
                <RotateCcw className="h-3.5 w-3.5" /> Check Again
              </Button>
            </div>
          )}

          {!scanning && !scanError && scanComplete && scannedTotal > 0 && (
            <div className="space-y-2 rounded-lg border border-border bg-card p-3.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">New items to back up</span>
                <span className="font-mono font-semibold text-foreground tabular-nums">
                  {newFiles.length} ({formatBytes(newTotalBytes)})
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Already in vault (skipped)</span>
                <span className="inline-flex items-center gap-1 font-mono text-signal-ink tabular-nums">
                  <CheckCircle2 className="h-3.5 w-3.5" /> {skippedCount}
                </span>
              </div>
              {oversizedCount > 0 && (
                <p className="text-[11px] text-muted-foreground">
                  {oversizedCount} large video{oversizedCount === 1 ? "" : "s"} (over 250 MB) will upload directly without duplicate checking.
                </p>
              )}
              {newFiles.length > 0 && (
                <div className="mt-1 space-y-1 border-t border-border/60 pt-2">
                  {newFiles.slice(0, 3).map((f, idx) => (
                    <div key={`${f.name}-${f.size}-${idx}`} className="flex items-center justify-between gap-2 text-[11px]">
                      <MiddleTruncate text={f.name} tailLength={12} title={f.name} className="text-foreground/90" />
                      <span className="shrink-0 font-mono text-muted-foreground tabular-nums">{formatBytes(f.size)}</span>
                    </div>
                  ))}
                  {newFiles.length > 3 && (
                    <p className="text-[11px] text-muted-foreground tabular-nums">
                      +{newFiles.length - 3} more item{newFiles.length - 3 === 1 ? "" : "s"}
                    </p>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={scanning || !!scanError || !scanComplete || newFiles.length === 0}
            onClick={handleStartBackup}
          >
            <UploadCloud className="h-3.5 w-3.5" /> Back Up {newFiles.length > 0 ? `${newFiles.length} New` : ""}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
