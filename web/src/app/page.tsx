"use client";

import * as React from "react";
import {
  Archive,
  ChevronRight,
  Download,
  Eye,
  File as FileIcon,
  FileAudio,
  FileCode,
  FileImage,
  FileVideo,
  Folder,
  FolderUp,
  HardDrive,
  History,
  LayoutGrid,
  List as ListIcon,
  Lock,
  MoreHorizontal,
  Pencil,
  Play,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Settings2,
  Share2,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { FileThumbnail } from "@/components/file-thumbnail";
import { useApp } from "@/components/providers";
import { detectPreviewKind, QuickLookDialog } from "@/components/quick-look-dialog";
import { ShareDialog } from "@/components/share-dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, apiFetch, EncryptionMode, FileRecord, SyncPolicy } from "@/lib/api";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

function FileTypeIcon({ file }: { file: FileRecord }) {
  const kind = detectPreviewKind(file);
  const cls = "h-4 w-4 shrink-0 text-muted-foreground";
  if (kind === "image") return <FileImage className={cls} />;
  if (kind === "video") return <FileVideo className={cls} />;
  if (kind === "audio") return <FileAudio className={cls} />;
  if (kind === "text") return <FileCode className={cls} />;
  return <FileIcon className={cls} />;
}

function FilesWorkspace() {
  const { selfNode, peers, eventTick, peerDisplayName, enqueueUploads } = useApp();
  const [files, setFiles] = React.useState<FileRecord[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [folder, setFolder] = React.useState("");
  const [scope, setScope] = React.useState<"mesh" | "local" | "trash">("mesh");
  const [trashFiles, setTrashFiles] = React.useState<FileRecord[]>([]);
  const [versionsFile, setVersionsFile] = React.useState<FileRecord | null>(null);
  const [versionsList, setVersionsList] = React.useState<FileRecord[]>([]);
  const [versionsLoading, setVersionsLoading] = React.useState(false);
  const [viewMode, setViewMode] = React.useState<"list" | "grid">("list");

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const saved = window.localStorage.getItem("goshare_view_mode");
    if (saved === "grid" || saved === "list") setViewMode(saved);
  }, []);

  const changeViewMode = (mode: "list" | "grid") => {
    setViewMode(mode);
    if (typeof window !== "undefined") {
      window.localStorage.setItem("goshare_view_mode", mode);
    }
  };

  const [encMode, setEncMode] = React.useState<EncryptionMode>("managed");
  const [passphrase, setPassphrase] = React.useState("");
  const [uploadDesc, setUploadDesc] = React.useState("");
  const [autoReplicate, setAutoReplicate] = React.useState(false);
  const [showUploadOpts, setShowUploadOpts] = React.useState(false);
  const [windowDragOver, setWindowDragOver] = React.useState(false);

  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(new Set());
  const [quickLookIndex, setQuickLookIndex] = React.useState(-1);

  const [shareFile, setShareFile] = React.useState<FileRecord | null>(null);
  const [renameFile, setRenameFile] = React.useState<FileRecord | null>(null);
  const [renameVal, setRenameVal] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<FileRecord | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);
  const dragDepthRef = React.useRef(0);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const f = new URLSearchParams(window.location.search).get("folder");
    if (f) setFolder(f);
  }, []);

  const loadTrash = React.useCallback(async () => {
    try {
      const res = await api.listTrash();
      setTrashFiles(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  const loadFiles = React.useCallback(async () => {
    setLoading(true);
    try {
      if (scope === "trash") {
        await loadTrash();
        setSelectedIds(new Set());
        return;
      }
      const [page] = await Promise.all([
        api.listFiles({ q: query.trim(), folder, scope, limit: 100 }),
        loadTrash(),
      ]);
      setFiles(page.items || []);
      setSelectedIds(new Set());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to load files");
    } finally {
      setLoading(false);
    }
  }, [folder, query, scope, loadTrash]);

  React.useEffect(() => {
    loadFiles();
  }, [loadFiles, eventTick["file.created"], eventTick["file.deleted"], eventTick["drop.received"]]);

  const pairedPeers = React.useMemo(() => peers.filter((p) => p.paired), [peers]);

  const startUploadEntries = React.useCallback(
    (entries: { file: File; relativeFolder: string }[]) => {
      if (entries.length === 0) return;
      if (encMode === "passphrase" && passphrase.length < 8) {
        setShowUploadOpts(true);
        toast.error("Passphrase must be at least 8 characters for zero-knowledge encryption");
        return;
      }
      const syncPolicy: SyncPolicy = autoReplicate ? "replicate" : "local";
      enqueueUploads(
        entries.map((e) => ({
          file: e.file,
          folderPath: [folder, e.relativeFolder].filter(Boolean).join("/"),
        })),
        { encryptionMode: encMode, passphrase, description: uploadDesc.trim(), syncPolicy }
      );
      toast.info(`Queued ${entries.length} file${entries.length > 1 ? "s" : ""} for encrypted upload`);
    },
    [encMode, passphrase, autoReplicate, folder, uploadDesc, enqueueUploads]
  );

  // Window-wide drag-and-drop
  React.useEffect(() => {
    const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types || []).includes("Files");

    const onDragEnter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      dragDepthRef.current += 1;
      setWindowDragOver(true);
    };
    const onDragOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
    };
    const onDragLeave = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) setWindowDragOver(false);
    };
    const onDrop = async (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      dragDepthRef.current = 0;
      setWindowDragOver(false);
      if (e.dataTransfer) {
        const entries = await extractDroppedFiles(e.dataTransfer);
        startUploadEntries(entries);
      }
    };

    window.addEventListener("dragenter", onDragEnter);
    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("dragenter", onDragEnter);
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
    };
  }, [startUploadEntries]);

  // Spacebar Finder-style Quick Look
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.code !== "Space" || quickLookIndex >= 0 || shareFile || renameFile || deleteTarget) return;
      const target = e.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT", "BUTTON", "A"].includes(target.tagName)) return;
      if (selectedIds.size === 1) {
        const onlyId = Array.from(selectedIds)[0];
        const idx = files.findIndex((f) => f.id === onlyId);
        if (idx >= 0) {
          e.preventDefault();
          setQuickLookIndex(idx);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedIds, files, quickLookIndex, shareFile, renameFile, deleteTarget]);

  const handleCopyStreamURL = async (f: FileRecord) => {
    try {
      const tok = await api.createStreamToken(f.id);
      await navigator.clipboard.writeText(tok.stream_url).catch(() => {});
      toast.success(`Copied direct stream URL for "${f.name}" (paste into VLC / MPV)`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not generate stream URL");
    }
  };

  const handleDownload = async (f: FileRecord) => {
    const headers: Record<string, string> = {};
    if (f.encryption_mode === "passphrase") {
      const p = window.prompt(`Enter zero-knowledge passphrase to decrypt "${f.name}"`);
      if (!p) return;
      headers["X-File-Passphrase"] = p;
    }
    try {
      const resp = await apiFetch(`/api/v1/files/${encodeURIComponent(f.id)}/download`, { headers });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.error || `Download failed (HTTP ${resp.status})`);
      }
      const servedBy = resp.headers.get("X-GoShare-Served-By");
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = f.name;
      a.click();
      URL.revokeObjectURL(url);
      if (servedBy) {
        toast.success(`Downloaded "${f.name}" via ${peerDisplayName(servedBy)}`);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Download failed");
    }
  };

  const handleDownloadZip = async () => {
    try {
      const resp = await apiFetch(`/api/v1/folders/archive?prefix=${encodeURIComponent(folder)}`);
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.error || `Archive download failed (HTTP ${resp.status})`);
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${folder ? folder.split("/").pop() : "go-share-archive"}.zip`;
      a.click();
      URL.revokeObjectURL(url);
      toast.success("Streaming decrypted ZIP archive downloaded");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "ZIP archive failed");
    }
  };

  const handlePush = async (f: FileRecord, targetNodeId: string) => {
    try {
      const res = await api.pushFile(f.id, targetNodeId);
      if (res.queued) {
        toast.info(`Peer offline — queued "${f.name}" for ${peerDisplayName(targetNodeId)}`);
      } else {
        toast.success(`Sent "${f.name}" to ${peerDisplayName(targetNodeId)}`);
        loadFiles();
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Push failed");
    }
  };

  const handleBroadcast = async (f: FileRecord) => {
    try {
      const res = await api.broadcastFile(f.id);
      const pushedN = res.pushed?.length || 0;
      const queuedN = res.queued?.length || 0;
      const skippedN = res.skipped?.length || 0;
      const failedN = res.failed?.length || 0;
      if (res.total_peers === 0) {
        toast.info("No paired nodes available to broadcast to");
        return;
      }
      if (pushedN === 0 && queuedN === 0 && failedN === 0 && skippedN > 0) {
        toast.info(`"${f.name}" is already replicated on all ${skippedN} paired node${skippedN === 1 ? "" : "s"}`);
        return;
      }
      const parts: string[] = [];
      if (pushedN > 0) parts.push(`sent to ${pushedN}`);
      if (queuedN > 0) parts.push(`queued for ${queuedN} offline`);
      if (failedN > 0) parts.push(`${failedN} failed`);
      if (failedN > 0 && pushedN === 0 && queuedN === 0) {
        toast.error(`Broadcast failed for "${f.name}" (${res.failed[0]?.error || "peer error"})`);
      } else {
        toast.success(`Broadcast "${f.name}" — ${parts.join(" · ")}`);
      }
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Broadcast failed");
    }
  };

  const handleBatchPush = async (targetNodeId: string) => {
    const picked = files.filter((f) => selectedIds.has(f.id));
    if (picked.length === 0) return;
    let sent = 0;
    for (const f of picked) {
      try {
        await api.pushFile(f.id, targetNodeId);
        sent++;
      } catch {
        // continue
      }
    }
    toast.success(`Pushed ${sent} of ${picked.length} file(s) to ${peerDisplayName(targetNodeId)}`);
    setSelectedIds(new Set());
    loadFiles();
  };

  const handleBatchBroadcast = async () => {
    const picked = files.filter((f) => selectedIds.has(f.id));
    if (picked.length === 0) return;
    let totalPushed = 0;
    let totalQueued = 0;
    let okFiles = 0;
    for (const f of picked) {
      try {
        const res = await api.broadcastFile(f.id);
        totalPushed += res.pushed?.length || 0;
        totalQueued += res.queued?.length || 0;
        okFiles++;
      } catch {
        // continue
      }
    }
    const parts: string[] = [];
    if (totalPushed > 0) parts.push(`${totalPushed} replica${totalPushed === 1 ? "" : "s"} sent`);
    if (totalQueued > 0) parts.push(`${totalQueued} queued offline`);
    toast.success(
      parts.length > 0
        ? `Broadcast ${okFiles} file${okFiles === 1 ? "" : "s"} — ${parts.join(" · ")}`
        : `All ${okFiles} file${okFiles === 1 ? "" : "s"} already synced across paired nodes`
    );
    setSelectedIds(new Set());
    loadFiles();
  };

  const handleMoveToTrash = async (f: FileRecord) => {
    try {
      await api.moveToTrash(f.id);
      toast(`Moved "${f.name}" to Trash`, {
        description: "Kept for 7 days before permanent purge",
        duration: 8000,
        action: {
          label: "Undo",
          onClick: () => {
            api
              .restoreFromTrash(f.id)
              .then(() => {
                toast.success(`Restored "${f.name}"`);
                void loadFiles();
              })
              .catch((err) => toast.error(err instanceof Error ? err.message : "Undo failed"));
          },
        },
      });
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not move to Trash");
    }
  };

  const handleRestoreFromTrash = async (f: FileRecord) => {
    try {
      await api.restoreFromTrash(f.id);
      toast.success(`Restored "${f.name}"`);
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Restore failed");
    }
  };

  const handleEmptyTrash = async () => {
    try {
      const res = await api.emptyTrash();
      toast.success(`Permanently purged ${res.purged} file${res.purged === 1 ? "" : "s"}`);
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to empty Trash");
    }
  };

  const openVersions = async (f: FileRecord) => {
    setVersionsFile(f);
    setVersionsList([]);
    setVersionsLoading(true);
    try {
      const res = await api.listVersions(f.id);
      setVersionsList(res.items || []);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to load version history");
    } finally {
      setVersionsLoading(false);
    }
  };

  const handleDownloadVersion = async (parentFile: FileRecord, ver: FileRecord) => {
    try {
      const resp = await apiFetch(
        `/api/v1/files/${encodeURIComponent(parentFile.id)}/versions/${encodeURIComponent(ver.id)}/download`
      );
      if (!resp.ok) throw new Error(`Download failed (HTTP ${resp.status})`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = ver.name;
      a.click();
      URL.revokeObjectURL(url);
      toast.success(`Downloaded v${ver.version || 1} of "${ver.name}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Version download failed");
    }
  };

  const handleRestoreVersion = async (parentFile: FileRecord, ver: FileRecord) => {
    try {
      const promoted = await api.restoreVersion(parentFile.id, ver.id);
      toast.success(`Restored v${ver.version || 1} as v${promoted.version || 1}`);
      setVersionsFile(null);
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Version restore failed");
    }
  };

  const handleEvictLocalCopy = async (f: FileRecord) => {
    try {
      await api.evictLocalCopy(f.id);
      toast.success(`Freed ${formatBytes(f.size)} locally — "${f.name}" remains downloadable from paired peer`);
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not evict local copy");
    }
  };

  const handleBatchDelete = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    let moved = 0;
    for (const id of ids) {
      try {
        await api.moveToTrash(id);
        moved++;
      } catch {
        // continue
      }
    }
    toast.success(`Moved ${moved} file${moved === 1 ? "" : "s"} to Trash (7-day recovery)`);
    setSelectedIds(new Set());
    loadFiles();
  };

  const handleRename = async () => {
    if (!renameFile || !renameVal.trim()) return;
    try {
      await api.updateFile(renameFile.id, { name: renameVal.trim() });
      toast.success("File renamed");
      setRenameFile(null);
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Rename failed");
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    try {
      await api.deleteFile(deleteTarget.id);
      toast.success(`Deleted "${deleteTarget.name}"`);
      setDeleteTarget(null);
      loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedIds.size === files.length) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(files.map((f) => f.id)));
    }
  };

  const folderSegments = folder ? folder.split("/") : [];
  const allSelected = files.length > 0 && selectedIds.size === files.length;
  const totalBytes = React.useMemo(() => files.reduce((acc, f) => acc + f.size, 0), [files]);

  const encLabel = encMode === "managed" ? "Managed" : encMode === "passphrase" ? "Passphrase" : "Unencrypted";
  const optsSummary = autoReplicate ? `${encLabel} · Sync` : encLabel;
  const hasCustomOpts = encMode !== "managed" || autoReplicate || uploadDesc.trim().length > 0;

  return (
    <div className="space-y-6">
      {/* Hidden File & Folder Inputs */}
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          const list = Array.from(e.target.files || []);
          startUploadEntries(list.map((file) => ({ file, relativeFolder: "" })));
          e.target.value = "";
        }}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        className="hidden"
        onChange={(e) => {
          const list = Array.from(e.target.files || []);
          const entries = list.map((file) => {
            const rel = (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
            const parts = rel.split("/");
            parts.pop();
            return { file, relativeFolder: parts.join("/") };
          });
          startUploadEntries(entries);
          e.target.value = "";
        }}
      />

      {/* Full-Viewport Monochrome Drop Overlay */}
      {windowDragOver && (
        <div className="glass-chrome fixed inset-0 z-50 flex items-center justify-center p-6">
          <div className="flex w-full max-w-md flex-col items-center rounded-2xl border border-dashed border-foreground/35 bg-card/90 p-10 text-center shadow-2xl">
            <UploadCloud className="h-10 w-10 text-foreground" />
            <p className="mt-4 text-base font-semibold tracking-tight">Drop to upload into /{folder || "root"}</p>
            <p className="mt-1 text-xs text-muted-foreground">
              {encMode} encryption{autoReplicate ? " · auto-replicate enabled" : ""}
            </p>
          </div>
        </div>
      )}

      {/* Level 1: Canvas Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Files</h1>
          <p className="mt-1 text-sm text-muted-foreground tabular-nums">
            {loading
              ? "Loading encrypted vault..."
              : `${files.length} ${files.length === 1 ? "item" : "items"} · ${formatBytes(totalBytes)} · drop anywhere to upload`}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Popover open={showUploadOpts} onOpenChange={setShowUploadOpts}>
            <PopoverTrigger asChild>
              <Button
                variant="ghost"
                size="sm"
                className={cn(
                  "h-8 gap-1.5 text-xs",
                  hasCustomOpts ? "bg-secondary/70 text-foreground" : "text-muted-foreground hover:text-foreground"
                )}
              >
                <Settings2 className="h-3.5 w-3.5" />
                <span>{optsSummary}</span>
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Encryption
                  </label>
                  <span className="text-[11px] text-muted-foreground">
                    {encMode === "managed" && "AES-256-GCM"}
                    {encMode === "passphrase" && "Zero-Knowledge"}
                    {encMode === "none" && "Plaintext"}
                  </span>
                </div>
                <div className="grid grid-cols-3 rounded-lg border border-border/80 bg-secondary/40 p-0.5 text-xs">
                  {(
                    [
                      { value: "managed", label: "Managed" },
                      { value: "passphrase", label: "Passphrase" },
                      { value: "none", label: "None" },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => setEncMode(opt.value)}
                      className={cn(
                        "rounded-md py-1.5 text-center font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                        encMode === opt.value
                          ? "bg-background text-foreground shadow-sm"
                          : "text-muted-foreground hover:text-foreground"
                      )}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>

              {encMode === "passphrase" ? (
                <div className="space-y-1.5">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Passphrase
                  </label>
                  <Input
                    type="password"
                    placeholder="Minimum 8 characters"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    className="h-8 text-xs"
                  />
                </div>
              ) : (
                <div className="space-y-1.5">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Note <span className="font-normal normal-case">(optional)</span>
                  </label>
                  <Input
                    placeholder="Add context for this upload..."
                    value={uploadDesc}
                    onChange={(e) => setUploadDesc(e.target.value)}
                    className="h-8 text-xs"
                  />
                </div>
              )}

              <div className="flex items-center justify-between gap-4 border-t border-border/60 pt-3.5">
                <div className="space-y-0.5">
                  <p className="text-xs font-medium text-foreground">Auto-replicate to LAN</p>
                  <p className="text-[11px] text-muted-foreground">ML-KEM-1024 HPKE with offline queue</p>
                </div>
                <Switch checked={autoReplicate} onCheckedChange={setAutoReplicate} />
              </div>
            </PopoverContent>
          </Popover>

          <Button variant="outline" size="sm" onClick={() => folderInputRef.current?.click()}>
            <FolderUp className="h-4 w-4" /> Folder
          </Button>
          <Button size="sm" onClick={() => fileInputRef.current?.click()}>
            <UploadCloud className="h-4 w-4" /> Upload
          </Button>
        </div>
      </div>

      {/* Level 2: Borderless Filter & Breadcrumb Control Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-border/80 bg-secondary/40 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setScope("mesh")}
              className={cn(
                "rounded-md px-2.5 py-1 font-medium transition-[background-color,color] duration-150 ease-out-quint",
                scope === "mesh" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              All Mesh
            </button>
            <button
              type="button"
              onClick={() => setScope("local")}
              className={cn(
                "rounded-md px-2.5 py-1 font-medium transition-[background-color,color] duration-150 ease-out-quint",
                scope === "local" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              This Node
            </button>
            <button
              type="button"
              onClick={() => setScope("trash")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-[background-color,color] duration-150 ease-out-quint",
                scope === "trash" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              <Trash2 className="h-3 w-3" />
              Trash
              {trashFiles.length > 0 && (
                <span className="font-mono text-[10px] tabular-nums opacity-75">{trashFiles.length}</span>
              )}
            </button>
          </div>

          {folderSegments.length > 0 && (
            <div className="flex flex-wrap items-center gap-1 text-xs text-muted-foreground">
              <button type="button" onClick={() => setFolder("")} className="inline-flex items-center gap-1 rounded px-1.5 py-1 hover:bg-secondary hover:text-foreground">
                <Folder className="h-3.5 w-3.5" /> Root
              </button>
              {folderSegments.map((seg, idx) => {
                const target = folderSegments.slice(0, idx + 1).join("/");
                const last = idx === folderSegments.length - 1;
                return (
                  <React.Fragment key={target}>
                    <ChevronRight className="h-3 w-3 opacity-50" />
                    <button
                      type="button"
                      onClick={() => setFolder(target)}
                      className={cn(
                        "rounded px-1.5 py-1 hover:bg-secondary",
                        last ? "font-medium text-foreground" : "hover:text-foreground"
                      )}
                    >
                      {seg}
                    </button>
                  </React.Fragment>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
          <div className="relative flex-1 sm:w-56 sm:flex-none">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              placeholder="Filter files..."
              enterKeyHint="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-8 pl-8 text-xs"
            />
          </div>
          <div className="inline-flex rounded-lg border border-border/80 bg-secondary/40 p-0.5">
            <button
              type="button"
              onClick={() => changeViewMode("list")}
              title="List view"
              aria-label="List view"
              className={cn(
                "rounded-md p-1.5 transition-[background-color,color] duration-150 ease-out-quint",
                viewMode === "list" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              <ListIcon className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => changeViewMode("grid")}
              title="Gallery grid view"
              aria-label="Gallery grid view"
              className={cn(
                "rounded-md p-1.5 transition-[background-color,color] duration-150 ease-out-quint",
                viewMode === "grid" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
            </button>
          </div>
          <Button variant="outline" size="sm" className="h-8 text-xs" onClick={handleDownloadZip} disabled={files.length === 0}>
            <Archive className="h-3.5 w-3.5" /> ZIP
          </Button>
          <Button variant="ghost" size="icon" className="h-8 w-8 text-muted-foreground hover:text-foreground" onClick={loadFiles} title="Refresh">
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Multi-Select Action Bar */}
      {selectedIds.size > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-secondary/70 px-3.5 py-2">
          <span className="text-xs font-medium text-foreground tabular-nums">
            {selectedIds.size} selected
            {selectedIds.size === 1 && (
              <span className="ml-2 hidden font-normal text-muted-foreground sm:inline">
                Press <kbd className="rounded border border-border bg-background px-1 font-mono text-[10px]">Space</kbd> to preview
              </span>
            )}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            {pairedPeers.length > 0 && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline" size="sm" className="h-8 text-xs">
                    <Send className="h-3.5 w-3.5" /> Push to Node
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuLabel>Send Encrypted Replicas</DropdownMenuLabel>
                  <DropdownMenuItem onClick={handleBatchBroadcast}>
                    <Radio className="h-3.5 w-3.5 text-foreground" />
                    <span className="font-medium">Broadcast to All Nodes ({pairedPeers.length})</span>
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  {pairedPeers.map((p) => (
                    <DropdownMenuItem key={p.node_id} onClick={() => handleBatchPush(p.node_id)}>
                      <Send className="h-3.5 w-3.5 text-muted-foreground" />
                      {p.name || p.hostname}
                    </DropdownMenuItem>
                  ))}
                </DropdownMenuContent>
              </DropdownMenu>
            )}

            <HoldButton
              onConfirm={handleBatchDelete}
              holdingLabel={
                <>
                  <Trash2 className="h-3.5 w-3.5" /> Deleting...
                </>
              }
            >
              <Trash2 className="h-3.5 w-3.5" /> Hold to Delete ({selectedIds.size})
            </HoldButton>

            <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setSelectedIds(new Set())} title="Clear selection">
              <X className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}

      {/* Level 3: Primary File Surface (single clean surface — zero nested cards) */}
      <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
        {loading ? (
          <div className="space-y-3 p-5">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : scope === "trash" ? (
          trashFiles.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
              <Trash2 className="h-8 w-8 text-muted-foreground/60" />
              <p className="mt-3 text-sm font-medium text-foreground">Trash is empty</p>
              <p className="mt-1 max-w-xs text-xs text-muted-foreground">
                Deleted files are kept safely for 7 days with 1-click restore before permanent purge.
              </p>
            </div>
          ) : (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 bg-secondary/30 px-4 py-2.5 text-xs text-muted-foreground">
                <span>Items in Trash are automatically purged after 7 days.</span>
                <HoldButton
                  onConfirm={handleEmptyTrash}
                  holdingLabel={
                    <>
                      <Trash2 className="h-3.5 w-3.5" /> Emptying...
                    </>
                  }
                >
                  <Trash2 className="h-3.5 w-3.5" /> Hold to Empty Trash
                </HoldButton>
              </div>
              <div className="divide-y divide-border/50">
                {trashFiles.map((f) => (
                  <div key={f.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <FileTypeIcon file={f} />
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-foreground">{f.name}</p>
                        <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          {formatBytes(f.size)}
                          {f.deleted_at ? ` · Trashed ${formatDateTime(f.deleted_at)}` : ""}
                        </p>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button variant="outline" size="sm" onClick={() => handleRestoreFromTrash(f)}>
                        <RotateCcw className="h-3.5 w-3.5" /> Restore
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        onClick={() => setDeleteTarget(f)}
                      >
                        <Trash2 className="h-3.5 w-3.5" /> Delete Forever
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )
        ) : files.length === 0 ? (
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="flex w-full flex-col items-center justify-center px-6 py-16 text-center transition-colors duration-150 hover:bg-secondary/30"
          >
            <UploadCloud className="h-8 w-8 text-muted-foreground" />
            <p className="mt-3 text-sm font-medium text-foreground">No files yet</p>
            <p className="mt-1 max-w-xs text-xs text-muted-foreground">
              Drop files or folders anywhere on this page, or click here to upload.
            </p>
          </button>
        ) : viewMode === "grid" ? (
          <div className="grid grid-cols-2 gap-3.5 p-4 sm:grid-cols-3 lg:grid-cols-4">
            {files.map((f, idx) => {
              const selfId = selfNode?.node_id || "";
              const reps = f.replicas && f.replicas.length > 0 ? f.replicas : f.origin_node_id ? [f.origin_node_id] : [];
              const isLocal = !selfId || reps.includes(selfId);
              const hasRemoteCopy = Boolean(selfId && reps.some((r) => r !== selfId));
              const pushTargets = isLocal ? pairedPeers.filter((p) => !reps.includes(p.node_id)) : [];
              const isSelected = selectedIds.has(f.id);
              const kind = detectPreviewKind(f);
              const canStream = (kind === "video" || kind === "audio") && (f.encryption_mode === "managed" || f.encryption_mode === "none");

              return (
                <div
                  key={f.id}
                  data-state={isSelected ? "selected" : undefined}
                  className={cn(
                    "group relative flex flex-col overflow-hidden rounded-xl border bg-background transition-colors duration-150",
                    isSelected ? "border-foreground ring-1 ring-foreground/20" : "border-border/80 hover:border-foreground/35"
                  )}
                >
                  <div className="relative">
                    <button
                      type="button"
                      onClick={() => setQuickLookIndex(idx)}
                      className="block w-full text-left"
                      title="Quick Look preview"
                    >
                      <FileThumbnail file={f} isLocal={isLocal} />
                    </button>
                    <label className="absolute left-2 top-2 flex h-6 w-6 cursor-pointer items-center justify-center rounded-md bg-background/85 shadow-sm backdrop-blur-sm">
                      <input
                        type="checkbox"
                        aria-label={`Select ${f.name}`}
                        checked={isSelected}
                        onChange={() => toggleSelect(f.id)}
                        className="h-3.5 w-3.5 rounded border-input accent-foreground"
                      />
                    </label>
                  </div>

                  <div className="flex items-start justify-between gap-2 p-2.5">
                    <div className="min-w-0">
                      <button
                        type="button"
                        onClick={() => setQuickLookIndex(idx)}
                        className="block max-w-full truncate text-left text-xs font-medium text-foreground hover:underline underline-offset-4"
                      >
                        {f.name}
                      </button>
                      <p className="mt-0.5 flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                        <span>{formatBytes(f.size)}</span>
                        <span className={cn("h-1.5 w-1.5 rounded-full", isLocal ? "bg-emerald-500" : "bg-muted-foreground/50")} />
                      </p>
                    </div>
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button variant="ghost" size="icon" className="h-7 w-7 shrink-0 text-muted-foreground hover:text-foreground" aria-label="More actions">
                          <MoreHorizontal className="h-3.5 w-3.5" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end">
                        <DropdownMenuItem onClick={() => setQuickLookIndex(idx)}>
                          <Eye className="h-4 w-4 text-muted-foreground" /> Quick Look
                        </DropdownMenuItem>
                        {canStream && (
                          <DropdownMenuItem onClick={() => handleCopyStreamURL(f)}>
                            <Play className="h-4 w-4 text-muted-foreground" /> Copy Stream URL (VLC)
                          </DropdownMenuItem>
                        )}
                        <DropdownMenuItem onClick={() => handleDownload(f)}>
                          <Download className="h-4 w-4 text-muted-foreground" /> Download
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => setShareFile(f)}>
                          <Share2 className="h-4 w-4 text-muted-foreground" /> Share &amp; QR
                        </DropdownMenuItem>
                        {pushTargets.length > 0 && (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuLabel>Push to Peer</DropdownMenuLabel>
                            <DropdownMenuItem onClick={() => handleBroadcast(f)}>
                              <Radio className="h-3.5 w-3.5 text-foreground" />
                              <span className="font-medium">
                                Broadcast to All{pushTargets.length > 1 ? ` (${pushTargets.length})` : ""}
                              </span>
                            </DropdownMenuItem>
                            {pushTargets.map((p) => (
                              <DropdownMenuItem key={p.node_id} onClick={() => handlePush(f, p.node_id)}>
                                <Send className="h-3.5 w-3.5 text-muted-foreground" />
                                {p.name || p.hostname}
                              </DropdownMenuItem>
                            ))}
                          </>
                        )}
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          onClick={() => {
                            setRenameFile(f);
                            setRenameVal(f.name);
                          }}
                        >
                          <Pencil className="h-3.5 w-3.5 text-muted-foreground" /> Rename
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => openVersions(f)}>
                          <History className="h-3.5 w-3.5 text-muted-foreground" /> Version History
                          {(f.version || 1) > 1 && (
                            <span className="ml-auto font-mono text-[10px] text-muted-foreground">v{f.version}</span>
                          )}
                        </DropdownMenuItem>
                        {isLocal && hasRemoteCopy && (
                          <DropdownMenuItem onClick={() => handleEvictLocalCopy(f)}>
                            <HardDrive className="h-3.5 w-3.5 text-muted-foreground" /> Evict Local Copy
                          </DropdownMenuItem>
                        )}
                        <DropdownMenuItem
                          className="text-destructive focus:text-destructive"
                          onClick={() => handleMoveToTrash(f)}
                        >
                          <Trash2 className="h-3.5 w-3.5" /> Move to Trash
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow className="border-border/60 hover:bg-transparent">
                <TableHead className="w-10 pr-0">
                  <input
                    type="checkbox"
                    aria-label="Select all files"
                    checked={allSelected}
                    onChange={toggleSelectAll}
                    className="h-3.5 w-3.5 rounded border-input accent-foreground"
                  />
                </TableHead>
                <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Name</TableHead>
                <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground sm:table-cell">Size</TableHead>
                <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:table-cell">Security</TableHead>
                <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground sm:table-cell">Location</TableHead>
                <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground lg:table-cell">Modified</TableHead>
                <TableHead className="text-right text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {files.map((f, idx) => {
                const selfId = selfNode?.node_id || "";
                const reps = f.replicas && f.replicas.length > 0 ? f.replicas : f.origin_node_id ? [f.origin_node_id] : [];
                const isLocal = !selfId || reps.includes(selfId);
                const hasRemoteCopy = Boolean(selfId && reps.some((r) => r !== selfId));
                const pushTargets = isLocal ? pairedPeers.filter((p) => !reps.includes(p.node_id)) : [];
                const isSelected = selectedIds.has(f.id);

                return (
                  <TableRow
                    key={f.id}
                    data-state={isSelected ? "selected" : undefined}
                    className="group border-border/50"
                  >
                    <TableCell className="w-10 pr-0">
                      <input
                        type="checkbox"
                        aria-label={`Select ${f.name}`}
                        checked={isSelected}
                        onChange={() => toggleSelect(f.id)}
                        className="h-3.5 w-3.5 rounded border-input accent-foreground"
                      />
                    </TableCell>
                    <TableCell className="max-w-[200px] py-3 sm:max-w-xs">
                      <div className="flex items-center gap-3">
                        <FileTypeIcon file={f} />
                        <div className="min-w-0">
                          <button
                            type="button"
                            onClick={() => setQuickLookIndex(idx)}
                            className="block max-w-full truncate text-left text-sm font-medium text-foreground hover:underline underline-offset-4"
                            title="Quick Look preview"
                          >
                            <span className="truncate">{f.name}</span>
                            {(f.version || 1) > 1 && (
                              <span className="ml-1.5 inline-block rounded border border-border bg-secondary/70 px-1 py-0 font-mono text-[10px] font-normal text-muted-foreground">
                                v{f.version}
                              </span>
                            )}
                          </button>
                          <div className="mt-0.5 flex items-center gap-2 text-[11px] text-muted-foreground">
                            {f.folder_path && (
                              <button
                                type="button"
                                onClick={() => setFolder(f.folder_path || "")}
                                className="truncate hover:text-foreground hover:underline"
                              >
                                /{f.folder_path}
                              </button>
                            )}
                            <span className="font-mono tabular-nums sm:hidden">{formatBytes(f.size)}</span>
                            <span className="sm:hidden">
                              {isLocal ? "This Node" : peerDisplayName(reps[0] || f.origin_node_id)}
                            </span>
                          </div>
                        </div>
                      </div>
                    </TableCell>
                    <TableCell className="hidden whitespace-nowrap font-mono text-xs text-muted-foreground tabular-nums sm:table-cell">
                      {formatBytes(f.size)}
                    </TableCell>
                    <TableCell className="hidden md:table-cell">
                      <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                        {f.encryption_mode !== "none" && <Lock className="h-3 w-3" />}
                        <span className="capitalize">{f.encryption_mode}</span>
                      </span>
                    </TableCell>
                    <TableCell className="hidden sm:table-cell">
                      <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                        <span className={cn("h-1.5 w-1.5 rounded-full", isLocal ? "bg-emerald-500" : "bg-muted-foreground/50")} />
                        {isLocal && reps.length > 1
                          ? `This Node +${reps.length - 1}`
                          : isLocal
                          ? "This Node"
                          : peerDisplayName(reps[0] || f.origin_node_id)}
                      </span>
                    </TableCell>
                    <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground tabular-nums lg:table-cell">
                      {formatDateTime(f.updated_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center justify-end gap-0.5 opacity-80 transition-opacity duration-150 group-hover:opacity-100">
                        <Button
                          variant="ghost"
                          size="icon"
                          className="hidden h-8 w-8 text-muted-foreground hover:text-foreground sm:inline-flex"
                          onClick={() => setQuickLookIndex(idx)}
                          title="Quick Look"
                        >
                          <Eye className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-8 w-8 text-muted-foreground hover:text-foreground"
                          onClick={() => handleDownload(f)}
                          title="Download"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-8 w-8 text-muted-foreground hover:text-foreground"
                          onClick={() => setShareFile(f)}
                          title="Share & QR"
                        >
                          <Share2 className="h-3.5 w-3.5" />
                        </Button>
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button variant="ghost" size="icon" className="h-8 w-8 text-muted-foreground hover:text-foreground" aria-label="More actions">
                              <MoreHorizontal className="h-3.5 w-3.5" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end">
                            <DropdownMenuItem onClick={() => setQuickLookIndex(idx)}>
                              <Eye className="h-4 w-4 text-muted-foreground" /> Quick Look
                            </DropdownMenuItem>
                            {(detectPreviewKind(f) === "video" || detectPreviewKind(f) === "audio") &&
                              (f.encryption_mode === "managed" || f.encryption_mode === "none") && (
                                <DropdownMenuItem onClick={() => handleCopyStreamURL(f)}>
                                  <Play className="h-4 w-4 text-muted-foreground" /> Copy Stream URL (VLC)
                                </DropdownMenuItem>
                              )}
                            <DropdownMenuItem onClick={() => handleDownload(f)}>
                              <Download className="h-4 w-4 text-muted-foreground" /> Download
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => setShareFile(f)}>
                              <Share2 className="h-4 w-4 text-muted-foreground" /> Share &amp; QR
                            </DropdownMenuItem>
                            {pushTargets.length > 0 && (
                              <>
                                <DropdownMenuSeparator />
                                <DropdownMenuLabel>Push to Peer</DropdownMenuLabel>
                                <DropdownMenuItem onClick={() => handleBroadcast(f)}>
                                  <Radio className="h-3.5 w-3.5 text-foreground" />
                                  <span className="font-medium">
                                    Broadcast to All{pushTargets.length > 1 ? ` (${pushTargets.length})` : ""}
                                  </span>
                                </DropdownMenuItem>
                                {pushTargets.map((p) => (
                                  <DropdownMenuItem key={p.node_id} onClick={() => handlePush(f, p.node_id)}>
                                    <Send className="h-3.5 w-3.5 text-muted-foreground" />
                                    {p.name || p.hostname}
                                  </DropdownMenuItem>
                                ))}
                              </>
                            )}
                            <DropdownMenuSeparator />
                            <DropdownMenuItem
                              onClick={() => {
                                setRenameFile(f);
                                setRenameVal(f.name);
                              }}
                            >
                              <Pencil className="h-3.5 w-3.5 text-muted-foreground" /> Rename
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => openVersions(f)}>
                              <History className="h-3.5 w-3.5 text-muted-foreground" /> Version History
                              {(f.version || 1) > 1 && (
                                <span className="ml-auto font-mono text-[10px] text-muted-foreground">v{f.version}</span>
                              )}
                            </DropdownMenuItem>
                            {isLocal && hasRemoteCopy && (
                              <DropdownMenuItem onClick={() => handleEvictLocalCopy(f)}>
                                <HardDrive className="h-3.5 w-3.5 text-muted-foreground" /> Evict Local Copy
                              </DropdownMenuItem>
                            )}
                            <DropdownMenuItem
                              className="text-destructive focus:text-destructive"
                              onClick={() => handleMoveToTrash(f)}
                            >
                              <Trash2 className="h-3.5 w-3.5" /> Move to Trash
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </div>

      <QuickLookDialog
        files={files}
        index={quickLookIndex}
        onIndexChange={setQuickLookIndex}
        onClose={() => setQuickLookIndex(-1)}
        onDownload={handleDownload}
        onShare={(f) => {
          setQuickLookIndex(-1);
          setShareFile(f);
        }}
      />

      <ShareDialog file={shareFile} onClose={() => setShareFile(null)} />

      <Dialog open={!!renameFile} onOpenChange={(o) => !o && setRenameFile(null)}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>Rename File</DialogTitle>
          </DialogHeader>
          <Input value={renameVal} onChange={(e) => setRenameVal(e.target.value)} onKeyDown={(e) => e.key === "Enter" && handleRename()} />
          <DialogFooter>
            <Button variant="outline" onClick={() => setRenameFile(null)}>
              Cancel
            </Button>
            <Button onClick={handleRename}>Save</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!versionsFile} onOpenChange={(o) => !o && setVersionsFile(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 truncate">
              <History className="h-4 w-4 shrink-0" />
              <span className="truncate">Versions · {versionsFile?.name}</span>
            </DialogTitle>
          </DialogHeader>
          {versionsLoading ? (
            <p className="py-8 text-center text-xs text-muted-foreground">Loading version history…</p>
          ) : versionsList.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted-foreground">No previous versions stored yet.</p>
          ) : (
            <div className="max-h-80 divide-y divide-border/60 overflow-y-auto rounded-lg border border-border/80">
              {versionsList.map((ver, i) => (
                <div key={ver.id} className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-semibold tabular-nums">v{ver.version || 1}</span>
                      {i === 0 && (
                        <span className="rounded bg-foreground px-1.5 py-0.5 text-[10px] font-medium text-background">
                          Current
                        </span>
                      )}
                      <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                        {formatBytes(ver.size)}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-muted-foreground tabular-nums">
                      {formatDateTime(ver.created_at)}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {versionsFile && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 text-xs"
                        onClick={() => handleDownloadVersion(versionsFile, ver)}
                      >
                        <Download className="h-3 w-3" />
                      </Button>
                    )}
                    {i > 0 && versionsFile && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 text-xs"
                        onClick={() => handleRestoreVersion(versionsFile, ver)}
                      >
                        <RotateCcw className="h-3 w-3" /> Restore
                      </Button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!deleteTarget} onOpenChange={(o) => !o && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete &ldquo;{deleteTarget?.name}&rdquo;?</AlertDialogTitle>
            <AlertDialogDescription>
              This removes the encrypted blob, revokes active share links, and broadcasts a deletion tombstone to paired LAN nodes.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={handleDelete}>Delete Permanently</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default function HomePage() {
  return (
    <AppShell>
      <FilesWorkspace />
    </AppShell>
  );
}
