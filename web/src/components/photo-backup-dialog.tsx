"use client";

import * as React from "react";
import { CheckCircle2, ImageUp, Loader2, UploadCloud } from "lucide-react";
import { toast } from "sonner";
import { SecureContextPrompt } from "@/components/tls-upgrade-banner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { api, EncryptionMode, SyncPolicy } from "@/lib/api";
import { formatBytes } from "@/lib/utils";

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
  const [scanProgress, setScanProgress] = React.useState({ done: 0, total: 0 });
  const [newFiles, setNewFiles] = React.useState<File[]>([]);
  const [skippedCount, setSkippedCount] = React.useState(0);
  const [scannedTotal, setScannedTotal] = React.useState(0);
  const [insecureContext, setInsecureContext] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const abortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    if (open && typeof window !== "undefined") {
      setInsecureContext(!window.isSecureContext || typeof crypto === "undefined" || !crypto.subtle);
    }
    if (!open) {
      abortRef.current?.abort();
      setScanning(false);
    }
  }, [open]);

  const handleSelectMedia = async (picked: FileList | null) => {
    if (!picked || picked.length === 0) return;
    if (typeof crypto === "undefined" || !crypto.subtle) {
      setInsecureContext(true);
      return;
    }

    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const list = Array.from(picked);
    setScanning(true);
    setScannedTotal(list.length);
    setScanProgress({ done: 0, total: list.length });
    setNewFiles([]);
    setSkippedCount(0);

    try {
      // Hash sequentially so mobile RAM stays flat even with large 4K videos/RAW photos.
      const hashed: Array<{ file: File; hash: string }> = [];
      for (let i = 0; i < list.length; i++) {
        if (controller.signal.aborted) return;
        const hash = await sha384Hex(list[i]);
        hashed.push({ file: list[i], hash });
        setScanProgress({ done: i + 1, total: list.length });
      }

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
      // Also deduplicate within the user's current selection itself.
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
      setNewFiles(uniqueNew);
      setSkippedCount(skipped);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      toast.error(err instanceof Error ? err.message : "Failed to scan photos for duplicates");
    } finally {
      if (abortRef.current === controller) {
        setScanning(false);
      }
    }
  };

  const newTotalBytes = React.useMemo(() => newFiles.reduce((acc, f) => acc + f.size, 0), [newFiles]);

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
      `Backing up ${newFiles.length} new photo${newFiles.length === 1 ? "" : "s"} to "${cleanFolder}" (${skippedCount} already backed up)`
    );
    setNewFiles([]);
    setSkippedCount(0);
    setScannedTotal(0);
    onOpenChange(false);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="flex items-center gap-2">
            <ImageUp className="h-4 w-4 text-foreground" /> Camera Roll LAN Backup
          </DialogTitle>
          <DialogDescription>
            Hashes photos &amp; videos locally with SHA-384, skips already-backed-up items, and streams only new media over your LAN.
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          {insecureContext && (
            <SecureContextPrompt
              feature="SHA-384 Photo Backup Dedup"
              description="Local SHA-384 hashing uses Web Crypto (crypto.subtle), which browsers enable only over HTTPS."
            />
          )}

          <div className="space-y-1.5">
            <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
              Destination Folder
            </label>
            <Input
              value={targetFolder}
              onChange={(e) => setTargetFolder(e.target.value)}
              placeholder="Camera Roll"
              className="h-9 text-xs"
            />
          </div>

          {hasPairedPeers && (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-secondary/30 px-3 py-2.5">
              <div className="min-w-0">
                <p className="text-xs font-medium text-foreground">Replicate to paired LAN nodes</p>
                <p className="text-[11px] text-muted-foreground">Auto-pushes new media to your desktop/NAS</p>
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
            type="button"
            variant="outline"
            className="w-full"
            disabled={scanning}
            onClick={() => fileInputRef.current?.click()}
          >
            {scanning ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> Hashing {scanProgress.done}/{scanProgress.total}...
              </>
            ) : (
              <>
                <ImageUp className="h-4 w-4" /> Select Photos / Videos to Compare
              </>
            )}
          </Button>

          {!scanning && scannedTotal > 0 && (
            <div className="space-y-1.5 rounded-lg border border-border bg-card p-3.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">New items to back up</span>
                <span className="font-mono font-semibold text-foreground tabular-nums">
                  {newFiles.length} ({formatBytes(newTotalBytes)})
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">Already in vault (skipped)</span>
                <span className="inline-flex items-center gap-1 font-mono text-emerald-600 tabular-nums dark:text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" /> {skippedCount}
                </span>
              </div>
            </div>
          )}
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="button" disabled={scanning || newFiles.length === 0} onClick={handleStartBackup}>
            <UploadCloud className="h-3.5 w-3.5" /> Back Up {newFiles.length > 0 ? `${newFiles.length} New` : ""}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
