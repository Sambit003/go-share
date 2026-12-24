"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import {
  Archive,
  Check,
  ChevronRight,
  Copy,
  Download,
  Folder,
  FolderUp,
  HardDrive,
  History,
  ImageUp,
  LayoutGrid,
  List as ListIcon,
  Lock,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Settings2,
  Smartphone,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { FileGridCard, FileTableRow, FileTypeIcon } from "@/components/file-list-items";
import { NearbyDevicesStrip } from "@/components/nearby-devices-strip";
import { useAuth, useMesh, useSecurityUX, useSSE, useUploadActions } from "@/components/providers";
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
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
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
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, apiFetch, EncryptionMode, FileRecord, SyncPolicy } from "@/lib/api";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const QuickLookDialog = dynamic(
  () => import("@/components/quick-look-dialog").then((m) => m.QuickLookDialog),
  { ssr: false }
);
const ShareDialog = dynamic(
  () => import("@/components/share-dialog").then((m) => m.ShareDialog),
  { ssr: false }
);
const PhotoBackupDialog = dynamic(
  () => import("@/components/photo-backup-dialog").then((m) => m.PhotoBackupDialog),
  { ssr: false }
);

function FilesWorkspace() {
  const { user } = useAuth();
  const { selfNode, peers, peerDisplayName } = useMesh();
  const { eventTick } = useSSE();
  const { enqueueUploads } = useUploadActions();
  const { privacyMode, requestSudo } = useSecurityUX();
  const [copiedQuickCmd, setCopiedQuickCmd] = React.useState(false);

  const [files, setFiles] = React.useState<FileRecord[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [debouncedQuery, setDebouncedQuery] = React.useState("");
  const [folder, setFolder] = React.useState("");
  const [scope, setScope] = React.useState<"mesh" | "local" | "trash">("mesh");
  const [trashFiles, setTrashFiles] = React.useState<FileRecord[]>([]);
  const [versionsFile, setVersionsFile] = React.useState<FileRecord | null>(null);
  const [versionsList, setVersionsList] = React.useState<FileRecord[]>([]);
  const [versionsLoading, setVersionsLoading] = React.useState(false);
  const [viewMode, setViewMode] = React.useState<"list" | "grid">("list");

  const [encMode, setEncMode] = React.useState<EncryptionMode>("managed");
  const [passphrase, setPassphrase] = React.useState("");
  const [uploadDesc, setUploadDesc] = React.useState("");
  const [autoReplicate, setAutoReplicate] = React.useState(false);
  const [showUploadOpts, setShowUploadOpts] = React.useState(false);
  const [windowDragOver, setWindowDragOver] = React.useState(false);

  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(new Set());
  const [quickLookIndex, setQuickLookIndex] = React.useState(-1);

  const [shareFile, setShareFile] = React.useState<FileRecord | null>(null);
  const [photoBackupOpen, setPhotoBackupOpen] = React.useState(false);
  const [downloadingBatchZip, setDownloadingBatchZip] = React.useState(false);
  const [renameFile, setRenameFile] = React.useState<FileRecord | null>(null);
  const [renameVal, setRenameVal] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<FileRecord | null>(null);
  const [passphraseTarget, setPassphraseTarget] = React.useState<FileRecord | null>(null);
  const [downloadPassphrase, setDownloadPassphrase] = React.useState("");
  const [downloadingPassphrase, setDownloadingPassphrase] = React.useState(false);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);
  const dragDepthRef = React.useRef(0);
  const filesAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const saved = window.localStorage.getItem("goshare_view_mode");
    if (saved === "grid" || saved === "list") setViewMode(saved);
    const f = new URLSearchParams(window.location.search).get("folder");
    if (f) {
      const normalized = f.replace(/^\/+|\/+$/g, "").replace(/\/{2,}/g, "/");
      if (normalized && !normalized.split("/").includes("..")) {
        setFolder(normalized);
      }
    }
  }, []);

  // Debounce search input to avoid firing API fetches on every keystroke.
  React.useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query.trim()), 200);
    return () => window.clearTimeout(t);
  }, [query]);

  const changeViewMode = React.useCallback((mode: "list" | "grid") => {
    setViewMode(mode);
    if (typeof window !== "undefined") {
      window.localStorage.setItem("goshare_view_mode", mode);
    }
  }, []);

  const loadTrash = React.useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await api.listTrash(signal);
      setTrashFiles(res.items || []);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
    }
  }, []);

  const loadFiles = React.useCallback(async () => {
    filesAbortRef.current?.abort();
    const controller = new AbortController();
    filesAbortRef.current = controller;

    setLoading(true);
    try {
      if (scope === "trash") {
        await loadTrash(controller.signal);
        if (controller.signal.aborted) return;
        setSelectedIds(new Set());
        return;
      }
      const page = await api.listFiles(
        { q: debouncedQuery, folder, scope, limit: 100 },
        controller.signal
      );
      if (controller.signal.aborted) return;
      setFiles(page.items || []);
      setSelectedIds(new Set());
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      toast.error(err instanceof Error ? err.message : "Failed to load files");
    } finally {
      if (filesAbortRef.current === controller) {
        setLoading(false);
      }
    }
  }, [folder, debouncedQuery, scope, loadTrash]);

  const fileCreatedTick = eventTick["file.created"] || 0;
  const fileDeletedTick = eventTick["file.deleted"] || 0;
  const dropReceivedTick = eventTick["drop.received"] || 0;

  React.useEffect(() => {
    void loadFiles();
  }, [loadFiles, fileCreatedTick, fileDeletedTick, dropReceivedTick]);

  // Refresh trash badge count only on mount / delete events, not per search keystroke.
  React.useEffect(() => {
    const controller = new AbortController();
    void loadTrash(controller.signal);
    return () => controller.abort();
  }, [loadTrash, fileDeletedTick]);

  React.useEffect(() => {
    return () => {
      filesAbortRef.current?.abort();
    };
  }, []);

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

  const startUploadEntriesRef = React.useRef(startUploadEntries);
  startUploadEntriesRef.current = startUploadEntries;

  // Window-wide drag-and-drop (mounted once; reads latest upload config via ref)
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
        startUploadEntriesRef.current(entries);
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
  }, []);

  const spaceStateRef = React.useRef({
    selectedIds,
    files,
    blocked: quickLookIndex >= 0 || !!shareFile || !!renameFile || !!deleteTarget || !!passphraseTarget || !!versionsFile,
  });
  spaceStateRef.current = {
    selectedIds,
    files,
    blocked: quickLookIndex >= 0 || !!shareFile || !!renameFile || !!deleteTarget || !!passphraseTarget || !!versionsFile,
  };

  // Spacebar Finder-style Quick Look (mounted once; reads state via ref)
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.code !== "Space" || spaceStateRef.current.blocked) return;
      const target = e.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT", "BUTTON", "A"].includes(target.tagName)) return;
      const sel = spaceStateRef.current.selectedIds;
      if (sel.size === 1) {
        const onlyId = Array.from(sel)[0];
        const idx = spaceStateRef.current.files.findIndex((f) => f.id === onlyId);
        if (idx >= 0) {
          e.preventDefault();
          setQuickLookIndex(idx);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const handleCopyStreamURL = React.useCallback(async (f: FileRecord) => {
    try {
      const tok = await api.createStreamToken(f.id);
      const ok = await safeCopyText(tok.stream_url);
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
      toast.success(`Copied direct stream URL for "${f.name}" (paste into VLC / MPV)`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not generate stream URL");
    }
  }, []);

  const performFileDownload = React.useCallback(
    async (f: FileRecord, pass = "") => {
      const headers: Record<string, string> = {};
      if (pass) headers["X-File-Passphrase"] = pass;
      try {
        const resp = await apiFetch(`/api/v1/files/${encodeURIComponent(f.id)}/download`, { headers });
        if (!resp.ok) {
          const err = await resp.json().catch(() => ({}));
          throw new Error(err.error || `Download failed (HTTP ${resp.status})`);
        }
        const servedBy = resp.headers.get("X-GoShare-Served-By");
        const blob = await resp.blob();
        downloadBlobSafely(blob, f.name);
        if (servedBy) {
          toast.success(`Downloaded "${f.name}" via ${peerDisplayName(servedBy)}`);
        }
        return true;
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Download failed");
        return false;
      }
    },
    [peerDisplayName]
  );

  const handleDownload = React.useCallback(
    async (f: FileRecord) => {
      if (f.encryption_mode === "passphrase") {
        setDownloadPassphrase("");
        setPassphraseTarget(f);
        return;
      }
      await performFileDownload(f);
    },
    [performFileDownload]
  );

  const handlePassphraseDownloadSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passphraseTarget || !downloadPassphrase) return;
    setDownloadingPassphrase(true);
    try {
      const ok = await performFileDownload(passphraseTarget, downloadPassphrase);
      if (ok) {
        setDownloadPassphrase("");
        setPassphraseTarget(null);
      }
    } finally {
      setDownloadingPassphrase(false);
    }
  };

  const handleDownloadZip = React.useCallback(async () => {
    try {
      const resp = await apiFetch(`/api/v1/folders/archive?prefix=${encodeURIComponent(folder)}`);
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({}));
        throw new Error(err.error || `Archive download failed (HTTP ${resp.status})`);
      }
      const blob = await resp.blob();
      downloadBlobSafely(blob, `${folder ? folder.split("/").pop() : "go-share-archive"}.zip`);
      toast.success("Streaming decrypted ZIP archive downloaded");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "ZIP archive failed");
    }
  }, [folder]);

  const handlePush = React.useCallback(
    async (f: FileRecord, targetNodeId: string) => {
      try {
        const res = await api.pushFile(f.id, targetNodeId);
        if (res.queued) {
          toast.info(`Peer offline — queued "${f.name}" for ${peerDisplayName(targetNodeId)}`);
        } else {
          toast.success(`Sent "${f.name}" to ${peerDisplayName(targetNodeId)}`);
          void loadFiles();
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Push failed");
      }
    },
    [peerDisplayName, loadFiles]
  );

  const handleBroadcast = React.useCallback(
    async (f: FileRecord) => {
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
        void loadFiles();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Broadcast failed");
      }
    },
    [loadFiles]
  );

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
    void loadFiles();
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
    void loadFiles();
  };

  const handleMoveToTrash = React.useCallback(
    async (f: FileRecord) => {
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
                  void loadTrash();
                })
                .catch((err) => toast.error(err instanceof Error ? err.message : "Undo failed"));
            },
          },
        });
        void loadFiles();
        void loadTrash();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not move to Trash");
      }
    },
    [loadFiles, loadTrash]
  );

  const handleRestoreFromTrash = async (f: FileRecord) => {
    try {
      await api.restoreFromTrash(f.id);
      toast.success(`Restored "${f.name}"`);
      void loadFiles();
      void loadTrash();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Restore failed");
    }
  };

  const handleEmptyTrash = async () => {
    const sudoToken = await requestSudo({
      title: "Confirm Password to Empty Trash",
      description: "Emptying Trash permanently destroys all trashed files and cannot be undone.",
    });
    if (!sudoToken) return;
    try {
      const res = await api.emptyTrash(sudoToken);
      toast.success(`Permanently purged ${res.purged} file${res.purged === 1 ? "" : "s"}`);
      void loadFiles();
      void loadTrash();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to empty Trash");
    }
  };

  const openVersions = React.useCallback(async (f: FileRecord) => {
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
  }, []);

  const handleDownloadVersion = async (parentFile: FileRecord, ver: FileRecord) => {
    try {
      const resp = await apiFetch(
        `/api/v1/files/${encodeURIComponent(parentFile.id)}/versions/${encodeURIComponent(ver.id)}/download`
      );
      if (!resp.ok) throw new Error(`Download failed (HTTP ${resp.status})`);
      const blob = await resp.blob();
      downloadBlobSafely(blob, ver.name);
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
      void loadFiles();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Version restore failed");
    }
  };

  const handleEvictLocalCopy = React.useCallback(
    async (f: FileRecord) => {
      try {
        await api.evictLocalCopy(f.id);
        toast.success(`Freed ${formatBytes(f.size)} locally — "${f.name}" remains downloadable from paired peer`);
        void loadFiles();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not evict local copy");
      }
    },
    [loadFiles]
  );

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
    void loadFiles();
    void loadTrash();
  };

  const handleRename = async () => {
    if (!renameFile || !renameVal.trim()) return;
    try {
      await api.updateFile(renameFile.id, { name: renameVal.trim() });
      toast.success("File renamed");
      setRenameFile(null);
      void loadFiles();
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
      void loadFiles();
      void loadTrash();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Delete failed");
    }
  };

  const toggleSelect = React.useCallback((id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const toggleSelectAll = React.useCallback(() => {
    setSelectedIds((prev) => {
      if (prev.size === files.length) return new Set();
      return new Set(files.map((f) => f.id));
    });
  }, [files]);

  const handleRenameOpen = React.useCallback((f: FileRecord) => {
    setRenameFile(f);
    setRenameVal(f.name);
  }, []);

  const handleQuickLookClose = React.useCallback(() => setQuickLookIndex(-1), []);
  const handleQuickLookShare = React.useCallback((f: FileRecord) => {
    setQuickLookIndex(-1);
    setShareFile(f);
  }, []);
  const handleShareClose = React.useCallback(() => setShareFile(null), []);

  const folderSegments = folder ? folder.split("/") : [];
  const allSelected = files.length > 0 && selectedIds.size === files.length;
  const totalBytes = React.useMemo(() => files.reduce((acc, f) => acc + f.size, 0), [files]);
  const selfId = selfNode?.node_id || "";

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
        <div data-state="open" className="glass-chrome gs-overlay fixed inset-0 z-50 flex items-center justify-center p-4 sm:p-6">
          <div className="gs-bar-enter flex w-full max-w-md flex-col items-center rounded-2xl border border-dashed border-foreground/35 bg-card/90 p-8 text-center shadow-2xl sm:p-10">
            <UploadCloud className="h-10 w-10 text-foreground" />
            <p className="mt-4 max-w-full truncate text-base font-semibold tracking-tight">
              Drop to upload into /{folder || "root"}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              {encMode} encryption{autoReplicate ? " · auto-replicate enabled" : ""}
            </p>
          </div>
        </div>
      )}

      {/* Level 1: Canvas Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.035em]">Vault</h1>
          <p className="mt-1 text-sm text-muted-foreground tabular-nums">
            {loading
              ? "Loading encrypted vault..."
              : files.length === 0 && scope !== "trash"
              ? "Zero cloud. Every transfer encrypted on your own network."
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
            <PopoverContent align="end" className="space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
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
                    className="h-9 text-xs"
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
                    className="h-9 text-xs"
                  />
                </div>
              )}

              <div className="flex items-center justify-between gap-4 border-t border-border/60 pt-3.5">
                <div className="min-w-0 space-y-0.5">
                  <p className="text-xs font-medium text-foreground">Auto-replicate to LAN</p>
                  <p className="text-[11px] text-muted-foreground">ML-KEM-1024 HPKE with offline queue</p>
                </div>
                <Switch checked={autoReplicate} onCheckedChange={setAutoReplicate} />
              </div>
            </PopoverContent>
          </Popover>

          <Button variant="outline" size="sm" onClick={() => setPhotoBackupOpen(true)}>
            <ImageUp className="h-4 w-4" /> Photos
          </Button>
          <Button variant="outline" size="sm" onClick={() => folderInputRef.current?.click()}>
            <FolderUp className="h-4 w-4" /> Folder
          </Button>
          <Button size="sm" onClick={() => fileInputRef.current?.click()}>
            <UploadCloud className="h-4 w-4" /> Upload
          </Button>
        </div>
      </div>

      {/* Collapsible AirDrop-Style Nearby Devices Strip */}
      <NearbyDevicesStrip collapsible />

      {/* Level 2: Borderless Filter & Breadcrumb Control Strip (hidden on brand-new empty vault to remove noise) */}
      {(loading || scope === "trash" || files.length > 0 || query.length > 0 || folder.length > 0 || trashFiles.length > 0) && (
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-border/80 bg-secondary/40 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setScope("mesh")}
              className={cn(
                "rounded-md px-2.5 py-1 font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                scope === "mesh" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              All Mesh
            </button>
            <button
              type="button"
              onClick={() => setScope("local")}
              className={cn(
                "rounded-md px-2.5 py-1 font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
                scope === "local" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              This Node
            </button>
            <button
              type="button"
              onClick={() => setScope("trash")}
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97]",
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
            <div className="flex min-w-0 max-w-full flex-wrap items-center gap-1 text-xs text-muted-foreground">
              <button
                type="button"
                onClick={() => setFolder("")}
                className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-1 transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.97]"
              >
                <Folder className="h-3.5 w-3.5" /> Root
              </button>
              {folderSegments.map((seg, idx) => {
                const target = folderSegments.slice(0, idx + 1).join("/");
                const last = idx === folderSegments.length - 1;
                return (
                  <React.Fragment key={target}>
                    <ChevronRight className="h-3 w-3 shrink-0 opacity-50" />
                    <button
                      type="button"
                      onClick={() => setFolder(target)}
                      className={cn(
                        "max-w-[140px] truncate rounded px-1.5 py-1 transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary active:scale-[0.97]",
                        last ? "font-medium text-foreground" : "hover:text-foreground",
                        privacyMode && "select-none blur-[4px]"
                      )}
                      title={privacyMode ? undefined : seg}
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
          <div className="relative min-w-[140px] flex-1 sm:w-56 sm:flex-none">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-muted-foreground" />
            <Input
              placeholder="Filter files..."
              enterKeyHint="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="h-8 pl-8 text-xs"
            />
          </div>
          <div className="inline-flex shrink-0 rounded-lg border border-border/80 bg-secondary/40 p-0.5">
            <button
              type="button"
              onClick={() => changeViewMode("list")}
              title="List view"
              aria-label="List view"
              className={cn(
                "rounded-md p-1.5 transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.95]",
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
                "rounded-md p-1.5 transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.95]",
                viewMode === "grid" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"
              )}
            >
              <LayoutGrid className="h-3.5 w-3.5" />
            </button>
          </div>
          <Button variant="outline" size="sm" className="h-8 shrink-0 text-xs" onClick={handleDownloadZip} disabled={files.length === 0}>
            <Archive className="h-3.5 w-3.5" /> ZIP
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 shrink-0 text-muted-foreground hover:text-foreground"
            onClick={() => void loadFiles()}
            title="Refresh"
            aria-label="Refresh files"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", loading && "animate-spin motion-reduce:animate-none")} />
          </Button>
        </div>
      </div>
      )}

      {/* Multi-Select Action Bar */}
      {selectedIds.size > 0 && (
        <div className="gs-bar-enter flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-secondary/70 px-3.5 py-2">
          <span className="text-xs font-medium text-foreground tabular-nums">
            {selectedIds.size} selected
            {selectedIds.size === 1 && (
              <span className="ml-2 hidden font-normal text-muted-foreground sm:inline">
                Press <kbd className="rounded border border-border bg-background px-1 font-mono text-[10px]">Space</kbd> to preview
              </span>
            )}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              disabled={downloadingBatchZip}
              onClick={async () => {
                const ids = Array.from(selectedIds);
                if (ids.length === 0) return;
                setDownloadingBatchZip(true);
                try {
                  const resp = await api.downloadSelectedArchive(ids, `go-share-${ids.length}-files.zip`);
                  if (!resp.ok) {
                    const data = await resp.json().catch(() => ({}));
                    throw new Error(data.error || `Archive failed (HTTP ${resp.status})`);
                  }
                  const blob = await resp.blob();
                  downloadBlobSafely(blob, `go-share-${ids.length}-files.zip`);
                  toast.success(`Downloaded ZIP (${ids.length} selected file${ids.length === 1 ? "" : "s"})`);
                } catch (err) {
                  toast.error(err instanceof Error ? err.message : "Batch ZIP download failed");
                } finally {
                  setDownloadingBatchZip(false);
                }
              }}
            >
              <Archive className="h-3.5 w-3.5" /> {downloadingBatchZip ? "Zipping..." : "Download ZIP"}
            </Button>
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

            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => setSelectedIds(new Set())}
              title="Clear selection"
              aria-label="Clear selection"
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}

      {/* Level 3: Primary File Surface */}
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
                    <div className="flex min-w-0 flex-1 items-center gap-3">
                      <FileTypeIcon file={f} />
                      <div className="min-w-0 flex-1">
                        <p className={cn("truncate text-sm font-medium text-foreground", privacyMode && "select-none blur-[5px]")}>
                          {f.name}
                        </p>
                        <p className="truncate font-mono text-[11px] text-muted-foreground tabular-nums">
                          {formatBytes(f.size)}
                          {f.deleted_at ? ` · Trashed ${formatDateTime(f.deleted_at)}` : ""}
                        </p>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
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
          <div className="space-y-6 p-5 sm:p-6">
            <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border/90 bg-background/40 px-6 py-10 text-center">
              <UploadCloud className="h-8 w-8 text-foreground" />
              <p className="mt-3 font-display text-base font-semibold tracking-tight text-foreground">
                Your encrypted vault is ready
              </p>
              <p className="mt-1 max-w-sm text-xs leading-relaxed text-muted-foreground">
                Drop files or folders anywhere on this window, beam from a connected phone, or mount this vault as a
                network drive.
              </p>
              <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
                <Button size="sm" onClick={() => fileInputRef.current?.click()}>
                  <UploadCloud className="h-3.5 w-3.5" /> Upload Files
                </Button>
                <Button size="sm" variant="outline" onClick={() => folderInputRef.current?.click()}>
                  <FolderUp className="h-3.5 w-3.5" /> Upload Folder
                </Button>
              </div>
            </div>

            {/* 3-Card Quick-Start Strip */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <button
                type="button"
                onClick={() => {
                  if (typeof window !== "undefined") {
                    window.dispatchEvent(new Event("goshare:open-connect-phone"));
                  }
                }}
                className="flex flex-col items-start gap-2 rounded-xl border border-border/80 bg-background/60 p-4 text-left transition-[border-color,background-color,transform] duration-150 ease-out-quint hover:border-foreground/35 hover:bg-secondary/35 active:scale-[0.99]"
              >
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                  <Smartphone className="h-4 w-4" />
                </span>
                <div>
                  <p className="text-xs font-semibold text-foreground">Drop from Phone</p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">
                    Scan a single-use QR to sign in on iOS or Android and beam photos in 1 tap.
                  </p>
                </div>
              </button>

              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="flex flex-col items-start gap-2 rounded-xl border border-border/80 bg-background/60 p-4 text-left transition-[border-color,background-color,transform] duration-150 ease-out-quint hover:border-foreground/35 hover:bg-secondary/35 active:scale-[0.99]"
              >
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                  <FolderUp className="h-4 w-4" />
                </span>
                <div>
                  <p className="text-xs font-semibold text-foreground">Upload Files &amp; Folders</p>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">
                    Resumable 4 MiB chunks with AES-256-GCM encryption and optional LAN replication.
                  </p>
                </div>
              </button>

              <div className="flex flex-col justify-between gap-2.5 rounded-xl border border-border/80 bg-background/60 p-4 text-left">
                <div className="space-y-2">
                  <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                    <HardDrive className="h-4 w-4" />
                  </span>
                  <div>
                    <p className="text-xs font-semibold text-foreground">WebDAV Drive / CLI Login</p>
                    <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">
                      Pre-filled for <span className="font-mono text-foreground">{user?.email || "you@lan.local"}</span>
                    </p>
                  </div>
                </div>
                <div className="flex items-center justify-between gap-1.5 rounded-lg border border-border/70 bg-card px-2.5 py-1.5">
                  <code className="truncate font-mono text-[10px] text-foreground">
                    {`go-share login --email ${user?.email || "you@lan.local"}`}
                  </code>
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="h-6 w-6 shrink-0"
                    onClick={() => {
                      const origin = typeof window !== "undefined" ? window.location.origin : "https://localhost:8443";
                      const cmd = `go-share login --url ${origin} --email ${user?.email || "you@lan.local"}`;
                      void safeCopyText(cmd).then((ok) => {
                        if (ok) {
                          setCopiedQuickCmd(true);
                          toast.success("Copied CLI login command");
                          window.setTimeout(() => setCopiedQuickCmd(false), 1600);
                        }
                      });
                    }}
                    aria-label="Copy CLI login command"
                  >
                    {copiedQuickCmd ? (
                      <Check className="gs-check-pop h-3 w-3 text-emerald-500" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                  </Button>
                </div>
              </div>
            </div>
          </div>
        ) : viewMode === "grid" ? (
          <div className="grid grid-cols-2 gap-3 p-3 sm:grid-cols-3 sm:gap-3.5 sm:p-4 lg:grid-cols-4">
            {files.map((f, idx) => (
              <FileGridCard
                key={f.id}
                file={f}
                index={idx}
                selfId={selfId}
                pairedPeers={pairedPeers}
                isSelected={selectedIds.has(f.id)}
                privacyMode={privacyMode}
                peerDisplayName={peerDisplayName}
                onQuickLook={setQuickLookIndex}
                onToggleSelect={toggleSelect}
                onDownload={handleDownload}
                onShare={setShareFile}
                onCopyStreamURL={handleCopyStreamURL}
                onBroadcast={handleBroadcast}
                onPush={handlePush}
                onRenameOpen={handleRenameOpen}
                onVersionsOpen={openVersions}
                onEvictLocal={handleEvictLocalCopy}
                onMoveToTrash={handleMoveToTrash}
                onSelectFolder={setFolder}
              />
            ))}
          </div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow className="border-border/60 hover:bg-transparent">
                <TableHead className="w-9 pr-0">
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
              {files.map((f, idx) => (
                <FileTableRow
                  key={f.id}
                  file={f}
                  index={idx}
                  selfId={selfId}
                  pairedPeers={pairedPeers}
                  isSelected={selectedIds.has(f.id)}
                  privacyMode={privacyMode}
                  peerDisplayName={peerDisplayName}
                  onQuickLook={setQuickLookIndex}
                  onToggleSelect={toggleSelect}
                  onDownload={handleDownload}
                  onShare={setShareFile}
                  onCopyStreamURL={handleCopyStreamURL}
                  onBroadcast={handleBroadcast}
                  onPush={handlePush}
                  onRenameOpen={handleRenameOpen}
                  onVersionsOpen={openVersions}
                  onEvictLocal={handleEvictLocalCopy}
                  onMoveToTrash={handleMoveToTrash}
                  onSelectFolder={setFolder}
                />
              ))}
            </TableBody>
          </Table>
        )}
      </div>

      {quickLookIndex >= 0 && (
        <QuickLookDialog
          files={files}
          index={quickLookIndex}
          onIndexChange={setQuickLookIndex}
          onClose={handleQuickLookClose}
          onDownload={handleDownload}
          onShare={handleQuickLookShare}
        />
      )}

      {shareFile && <ShareDialog file={shareFile} onClose={handleShareClose} />}

      {/* Masked Zero-Knowledge Passphrase Download Dialog (replaces insecure window.prompt) */}
      <Dialog
        open={!!passphraseTarget}
        onOpenChange={(o) => {
          if (!o) {
            setDownloadPassphrase("");
            setPassphraseTarget(null);
          }
        }}
      >
        <DialogContent className="max-w-sm">
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle className="flex items-center gap-2 truncate">
              <Lock className="h-4 w-4 shrink-0" />
              <span className="truncate">Decrypt File</span>
            </DialogTitle>
            <DialogDescription className="break-words">
              Enter the zero-knowledge passphrase to decrypt &ldquo;{passphraseTarget?.name}&rdquo;.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handlePassphraseDownloadSubmit} className="space-y-4">
            <Input
              type="password"
              placeholder="Zero-knowledge passphrase"
              enterKeyHint="go"
              value={downloadPassphrase}
              onChange={(e) => setDownloadPassphrase(e.target.value)}
            />
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  setDownloadPassphrase("");
                  setPassphraseTarget(null);
                }}
              >
                Cancel
              </Button>
              <Button type="submit" disabled={!downloadPassphrase || downloadingPassphrase}>
                {downloadingPassphrase ? "Decrypting..." : "Download"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={!!renameFile} onOpenChange={(o) => !o && setRenameFile(null)}>
        <DialogContent className="max-w-sm">
          <DialogHeader className="pr-6">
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
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle className="flex min-w-0 items-center gap-2">
              <History className="h-4 w-4 shrink-0" />
              <span className="min-w-0 truncate">Versions · {versionsFile?.name}</span>
            </DialogTitle>
          </DialogHeader>
          {versionsLoading ? (
            <p className="py-8 text-center text-xs text-muted-foreground">Loading version history…</p>
          ) : versionsList.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted-foreground">No previous versions stored yet.</p>
          ) : (
            <div className="max-h-80 divide-y divide-border/60 overflow-y-auto overscroll-contain rounded-lg border border-border/80">
              {versionsList.map((ver, i) => (
                <div key={ver.id} className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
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
                        aria-label={`Download version ${ver.version || 1}`}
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
            <AlertDialogTitle className="break-words">Delete &ldquo;{deleteTarget?.name}&rdquo;?</AlertDialogTitle>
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
      {photoBackupOpen && (
        <PhotoBackupDialog
          open={photoBackupOpen}
          onOpenChange={setPhotoBackupOpen}
          defaultFolder={folder || "Camera Roll"}
          hasPairedPeers={pairedPeers.length > 0}
          onQueueBackup={enqueueUploads}
        />
      )}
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
