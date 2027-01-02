"use client";

import * as React from "react";
import { createPortal } from "react-dom";
import dynamic from "next/dynamic";
import {
  Archive,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  ChevronRight,
  Compass,
  Copy,
  Download,
  Folder,
  FolderUp,
  HardDrive,
  History,
  ImageUp,
  LayoutGrid,
  List as ListIcon,
  Loader2,
  Lock,
  MoreHorizontal,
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
import { FileGridCard, FileTableRow, FileTypeIcon } from "@/components/file-list-items";
import { FolderKindIcon } from "@/components/folder-icon";
import { GettingStartedStrip } from "@/components/getting-started-strip";
import { MiddleTruncate } from "@/components/middle-truncate";
import { DiscoveryStatusPill, NearbyDevicesStrip } from "@/components/nearby-devices-strip";
import { useAuth, useDevices, useMesh, useSecurityUX, useSSE, useUploadActions } from "@/components/providers";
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
import { formatFolderDisplay, formatFolderName } from "@/lib/folder-labels";
import { downloadBlobSafely, safeCopyText } from "@/lib/preview";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const PAGE_SIZE = 100;

type SortField = "created_at" | "name" | "size";
type SortOrder = "asc" | "desc";

const SORT_OPTIONS: Array<{ field: SortField; order: SortOrder; label: string }> = [
  { field: "created_at", order: "desc", label: "Newest first" },
  { field: "created_at", order: "asc", label: "Oldest first" },
  { field: "name", order: "asc", label: "Name (A–Z)" },
  { field: "name", order: "desc", label: "Name (Z–A)" },
  { field: "size", order: "desc", label: "Largest first" },
  { field: "size", order: "asc", label: "Smallest first" },
];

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
  const { connectedDevices, selfDeviceId } = useDevices();
  const { selfNode, peers, peerDisplayName } = useMesh();
  const { eventTick } = useSSE();
  const { enqueueUploads } = useUploadActions();
  const { privacyMode, requestSudo } = useSecurityUX();

  const [copiedQuickCmd, setCopiedQuickCmd] = React.useState(false);
  const [quickConnectTab, setQuickConnectTab] = React.useState<"cli" | "webdav">("cli");
  const [originURL, setOriginURL] = React.useState("https://localhost:8443");

  const [files, setFiles] = React.useState<FileRecord[]>([]);
  const [totalFiles, setTotalFiles] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [debouncedQuery, setDebouncedQuery] = React.useState("");
  const [folder, setFolder] = React.useState("");
  const [scope, setScope] = React.useState<"mesh" | "local" | "trash">("mesh");
  const [sortBy, setSortBy] = React.useState<SortField>("created_at");
  const [sortOrder, setSortOrder] = React.useState<SortOrder>("desc");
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
  const [pendingPreviewId, setPendingPreviewId] = React.useState<string | null>(null);

  const [shareFile, setShareFile] = React.useState<FileRecord | null>(null);
  const [photoBackupOpen, setPhotoBackupOpen] = React.useState(false);
  const [downloadingBatchZip, setDownloadingBatchZip] = React.useState(false);
  const [renameFile, setRenameFile] = React.useState<FileRecord | null>(null);
  const [renameVal, setRenameVal] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<FileRecord | null>(null);
  const [passphraseTarget, setPassphraseTarget] = React.useState<FileRecord | null>(null);
  const [downloadPassphrase, setDownloadPassphrase] = React.useState("");
  const [downloadingPassphrase, setDownloadingPassphrase] = React.useState(false);

  // Default NearbyDevicesStrip collapsed when 0 remote devices so Empty Vault & File List sit above the fold.
  const remoteDeviceCount = React.useMemo(() => {
    const remoteClients = connectedDevices.filter((d) => d.device_id !== selfDeviceId).length;
    return remoteClients + peers.length;
  }, [connectedDevices, selfDeviceId, peers.length]);
  const [nearbyExpanded, setNearbyExpanded] = React.useState(false);
  const prevRemoteCountRef = React.useRef(0);

  React.useEffect(() => {
    if (prevRemoteCountRef.current === 0 && remoteDeviceCount > 0) {
      setNearbyExpanded(true);
    }
    prevRemoteCountRef.current = remoteDeviceCount;
  }, [remoteDeviceCount]);

  // Allow the interactive product tour to expand Nearby Devices automatically if collapsed.
  React.useEffect(() => {
    const onExpandNearby = () => setNearbyExpanded(true);
    window.addEventListener("goshare:expand-nearby", onExpandNearby);
    return () => window.removeEventListener("goshare:expand-nearby", onExpandNearby);
  }, []);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);
  const searchInputRef = React.useRef<HTMLInputElement>(null);
  const dragDepthRef = React.useRef(0);
  const filesAbortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    setOriginURL(window.location.origin);
    const saved = window.localStorage.getItem("goshare_view_mode");
    if (saved === "grid" || saved === "list") setViewMode(saved);
    const params = new URLSearchParams(window.location.search);
    const f = params.get("folder");
    if (f) {
      const normalized = f.replace(/^\/+|\/+$/g, "").replace(/\/{2,}/g, "/");
      if (normalized && !normalized.split("/").includes("..")) {
        setFolder(normalized);
      }
    }
    const previewId = params.get("preview");
    if (previewId) {
      setPendingPreviewId(previewId);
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

  const toggleSort = React.useCallback((field: SortField) => {
    setSortBy((prevField) => {
      if (prevField === field) {
        setSortOrder((prevOrder) => (prevOrder === "asc" ? "desc" : "asc"));
        return prevField;
      }
      setSortOrder(field === "name" ? "asc" : "desc");
      return field;
    });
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
        {
          q: debouncedQuery,
          folder,
          scope,
          sort_by: sortBy,
          order: sortOrder,
          limit: PAGE_SIZE,
          offset: 0,
        },
        controller.signal
      );
      if (controller.signal.aborted) return;
      const items = page.items || [];
      setFiles(items);
      setTotalFiles(typeof page.total === "number" ? page.total : items.length);
      setSelectedIds(new Set());
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      toast.error(err instanceof Error ? err.message : "Failed to load files");
    } finally {
      if (filesAbortRef.current === controller) {
        setLoading(false);
      }
    }
  }, [folder, debouncedQuery, scope, sortBy, sortOrder, loadTrash]);

  const handleLoadMore = React.useCallback(async () => {
    if (loadingMore || loading || scope === "trash" || files.length >= totalFiles) return;
    setLoadingMore(true);
    try {
      const page = await api.listFiles({
        q: debouncedQuery,
        folder,
        scope,
        sort_by: sortBy,
        order: sortOrder,
        limit: PAGE_SIZE,
        offset: files.length,
      });
      const incoming = page.items || [];
      setFiles((prev) => {
        const seen = new Set(prev.map((f) => f.id));
        const next = [...prev];
        for (const item of incoming) {
          if (!seen.has(item.id)) {
            seen.add(item.id);
            next.push(item);
          }
        }
        return next;
      });
      if (typeof page.total === "number") {
        setTotalFiles(page.total);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to load more files");
    } finally {
      setLoadingMore(false);
    }
  }, [loadingMore, loading, scope, files.length, totalFiles, debouncedQuery, folder, sortBy, sortOrder]);

  // Open Quick Look automatically when navigated with ?preview=<fileId>
  React.useEffect(() => {
    if (!pendingPreviewId || loading || files.length === 0) return;
    const idx = files.findIndex((f) => f.id === pendingPreviewId);
    if (idx >= 0) {
      setQuickLookIndex(idx);
      setPendingPreviewId(null);
    }
  }, [pendingPreviewId, loading, files]);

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
        toast.error("Choose a passphrase of at least 8 characters to lock this file.");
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
      toast.info(`Queued ${entries.length} file${entries.length > 1 ? "s" : ""} for upload`);
    },
    [encMode, passphrase, autoReplicate, folder, uploadDesc, enqueueUploads]
  );

  const startUploadEntriesRef = React.useRef(startUploadEntries);
  startUploadEntriesRef.current = startUploadEntries;

  // Window-wide drag-and-drop (mounted once; resets cleanly on dragend / window blur)
  React.useEffect(() => {
    const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types || []).includes("Files");
    const isOverDeviceTarget = (e: DragEvent) =>
      Boolean((e.target as Element | null)?.closest?.("[data-device-drop-target]"));
    const resetDrag = () => {
      dragDepthRef.current = 0;
      setWindowDragOver(false);
    };

    const onDragEnter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      if (isOverDeviceTarget(e)) {
        resetDrag();
        return;
      }
      e.preventDefault();
      dragDepthRef.current += 1;
      setWindowDragOver(true);
    };
    const onDragOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      if (isOverDeviceTarget(e)) {
        if (dragDepthRef.current !== 0) resetDrag();
        return;
      }
      e.preventDefault();
    };
    const onDragLeave = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      if (isOverDeviceTarget(e)) return;
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) setWindowDragOver(false);
    };
    const onDrop = async (e: DragEvent) => {
      if (!hasFiles(e)) return;
      if (isOverDeviceTarget(e)) {
        resetDrag();
        return;
      }
      e.preventDefault();
      resetDrag();
      if (e.dataTransfer) {
        const entries = await extractDroppedFiles(e.dataTransfer);
        startUploadEntriesRef.current(entries);
      }
    };

    window.addEventListener("dragenter", onDragEnter);
    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);
    window.addEventListener("dragend", resetDrag);
    window.addEventListener("blur", resetDrag);
    return () => {
      window.removeEventListener("dragenter", onDragEnter);
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
      window.removeEventListener("dragend", resetDrag);
      window.removeEventListener("blur", resetDrag);
    };
  }, []);

  const kbdStateRef = React.useRef({
    selectedIds,
    files,
    query,
    blocked:
      quickLookIndex >= 0 ||
      !!shareFile ||
      !!renameFile ||
      !!deleteTarget ||
      !!passphraseTarget ||
      !!versionsFile ||
      photoBackupOpen,
  });
  kbdStateRef.current = {
    selectedIds,
    files,
    query,
    blocked:
      quickLookIndex >= 0 ||
      !!shareFile ||
      !!renameFile ||
      !!deleteTarget ||
      !!passphraseTarget ||
      !!versionsFile ||
      photoBackupOpen,
  };

  // Instant keyboard shortcuts: `/` search focus, `Esc` clear selection/query, `Space` Quick Look
  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (kbdStateRef.current.blocked) return;
      const target = e.target as HTMLElement | null;
      const isEditable =
        target &&
        (["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName) || target.isContentEditable);

      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey && !isEditable) {
        if (searchInputRef.current) {
          e.preventDefault();
          searchInputRef.current.focus();
          searchInputRef.current.select();
        }
        return;
      }

      if (e.key === "Escape") {
        if (target === searchInputRef.current) {
          if (kbdStateRef.current.query) {
            e.preventDefault();
            setQuery("");
          } else {
            searchInputRef.current?.blur();
          }
          return;
        }
        if (isEditable) return;
        if (kbdStateRef.current.selectedIds.size > 0) {
          e.preventDefault();
          setSelectedIds(new Set());
          return;
        }
        if (kbdStateRef.current.query) {
          e.preventDefault();
          setQuery("");
          return;
        }
        return;
      }

      if (e.code !== "Space") return;
      if (target && ["INPUT", "TEXTAREA", "SELECT", "BUTTON", "A"].includes(target.tagName)) return;
      const sel = kbdStateRef.current.selectedIds;
      if (sel.size === 1) {
        const onlyId = Array.from(sel)[0];
        const idx = kbdStateRef.current.files.findIndex((f) => f.id === onlyId);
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
      toast.success(`Copied video link for "${f.name}" (paste into VLC or another player)`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not create video link");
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
      toast.success("ZIP folder downloaded");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "ZIP download failed");
    }
  }, [folder]);

  const handlePush = React.useCallback(
    async (f: FileRecord, targetNodeId: string) => {
      try {
        const res = await api.pushFile(f.id, targetNodeId);
        if (res.queued) {
          toast.info(`${peerDisplayName(targetNodeId)} is offline — "${f.name}" will send when it reconnects`);
        } else {
          toast.success(`Sent "${f.name}" to ${peerDisplayName(targetNodeId)}`);
          void loadFiles();
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not send file");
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
          toast.info("Connect another device first to send files to all of them.");
          return;
        }
        if (pushedN === 0 && queuedN === 0 && failedN === 0 && skippedN > 0) {
          toast.info(`"${f.name}" is already on all ${skippedN} of your device${skippedN === 1 ? "" : "s"}`);
          return;
        }
        const parts: string[] = [];
        if (pushedN > 0) parts.push(`sent to ${pushedN}`);
        if (queuedN > 0) parts.push(`queued for ${queuedN} offline`);
        if (failedN > 0) parts.push(`${failedN} failed`);
        if (failedN > 0 && pushedN === 0 && queuedN === 0) {
          toast.error(`Couldn't send "${f.name}" to all devices`);
        } else {
          toast.success(`Sent "${f.name}" — ${parts.join(" · ")}`);
        }
        void loadFiles();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Couldn't send to all devices");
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
    toast.success(`Sent ${sent} of ${picked.length} file(s) to ${peerDisplayName(targetNodeId)}`);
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
    if (totalPushed > 0) parts.push(`${totalPushed} copied`);
    if (totalQueued > 0) parts.push(`${totalQueued} queued offline`);
    toast.success(
      parts.length > 0
        ? `Sent ${okFiles} file${okFiles === 1 ? "" : "s"} — ${parts.join(" · ")}`
        : `All ${okFiles} file${okFiles === 1 ? "" : "s"} already on all your devices`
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
        toast.success(`Freed ${formatBytes(f.size)} on this device — you can still download "${f.name}" from your other device`);
        void loadFiles();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not free up local space");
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

  const folderSegments = React.useMemo(() => (folder ? folder.split("/") : []), [folder]);
  const collapsedAncestors = React.useMemo(
    () => (folderSegments.length > 3 ? folderSegments.slice(0, -2) : []),
    [folderSegments]
  );
  const visibleTrailSegments = React.useMemo(() => {
    if (folderSegments.length <= 3) {
      return folderSegments.map((seg, idx) => ({
        seg,
        idx,
        target: folderSegments.slice(0, idx + 1).join("/"),
        last: idx === folderSegments.length - 1,
      }));
    }
    const startIdx = folderSegments.length - 2;
    return folderSegments.slice(startIdx).map((seg, offset) => {
      const idx = startIdx + offset;
      return {
        seg,
        idx,
        target: folderSegments.slice(0, idx + 1).join("/"),
        last: idx === folderSegments.length - 1,
      };
    });
  }, [folderSegments]);

  const filteredTrashFiles = React.useMemo(() => {
    const q = debouncedQuery.toLowerCase();
    if (!q) return trashFiles;
    return trashFiles.filter(
      (f) =>
        f.name.toLowerCase().includes(q) ||
        (f.folder_path &&
          (f.folder_path.toLowerCase().includes(q) ||
            formatFolderDisplay(f.folder_path).label.toLowerCase().includes(q)))
    );
  }, [trashFiles, debouncedQuery]);

  const trashBytes = React.useMemo(() => trashFiles.reduce((acc, f) => acc + f.size, 0), [trashFiles]);
  const totalBytes = React.useMemo(() => files.reduce((acc, f) => acc + f.size, 0), [files]);
  const selectedBytes = React.useMemo(
    () => files.reduce((acc, f) => (selectedIds.has(f.id) ? acc + f.size : acc), 0),
    [files, selectedIds]
  );

  const allSelected = files.length > 0 && selectedIds.size === files.length;
  const selfId = selfNode?.node_id || "";
  const isFilteredEmpty = Boolean(debouncedQuery || folder || scope === "local");
  const hasMoreFiles = scope !== "trash" && files.length < totalFiles;
  const remainingCount = Math.max(0, totalFiles - files.length);

  const encLabel = encMode === "managed" ? "Auto-Encrypted" : encMode === "passphrase" ? "Passphrase-Locked" : "Unencrypted";
  const optsSummary = autoReplicate ? `${encLabel} · All Devices` : encLabel;
  const hasCustomOpts = encMode !== "managed" || autoReplicate || uploadDesc.trim().length > 0;

  const userEmail = user?.email || "you@lan.local";
  const cliCommand = `go-share login --url ${originURL} --email ${userEmail}`;
  const webdavURL = `${originURL}/dav/`;
  const activeSortLabel =
    SORT_OPTIONS.find((o) => o.field === sortBy && o.order === sortOrder)?.label || "Newest first";

  const renderSortIcon = (field: SortField) => {
    if (sortBy !== field) return <ArrowUpDown className="h-3 w-3 opacity-40" />;
    return sortOrder === "asc" ? (
      <ArrowUp className="h-3 w-3 text-foreground" />
    ) : (
      <ArrowDown className="h-3 w-3 text-foreground" />
    );
  };

  let headerSubtitle: string;
  if (loading) {
    headerSubtitle = "Loading your files...";
  } else if (scope === "trash") {
    headerSubtitle = `${trashFiles.length} ${trashFiles.length === 1 ? "item" : "items"} in Trash · ${formatBytes(trashBytes)} · purged after 7 days`;
  } else if (totalFiles === 0 && !isFilteredEmpty) {
    headerSubtitle = "Private files on your own Wi-Fi. Never uploaded to the cloud.";
  } else if (hasMoreFiles) {
    headerSubtitle = `${totalFiles} items (showing ${files.length}) · ${formatBytes(totalBytes)} loaded`;
  } else {
    headerSubtitle = `${totalFiles} ${totalFiles === 1 ? "item" : "items"} · ${formatBytes(totalBytes)}`;
  }

  const showControlStrip =
    loading ||
    scope === "trash" ||
    scope === "local" ||
    files.length > 0 ||
    totalFiles > 0 ||
    query.length > 0 ||
    folder.length > 0 ||
    trashFiles.length > 0;

  return (
    <div className="space-y-5 sm:space-y-6">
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

      {/* Full-Viewport Monochrome Drop Overlay (portaled outside .gs-page-enter; keeps desktop sidebar exposed for direct phone beaming) */}
      {windowDragOver &&
        typeof document !== "undefined" &&
        createPortal(
          <div data-state="open" className="glass-chrome gs-overlay fixed inset-0 z-40 flex items-center justify-center p-4 sm:p-6 lg:left-56">
            <div className="gs-bar-enter flex w-full max-w-md flex-col items-center rounded-xl border border-dashed border-foreground/35 bg-card/90 p-8 text-center shadow-2xl sm:p-10">
              <UploadCloud className="h-10 w-10 text-foreground" />
              <div className="mt-4 flex max-w-full items-center gap-1.5 text-base font-semibold tracking-tight">
                {folder ? (
                  <>
                    <span className="shrink-0">Drop to upload into</span>
                    <MiddleTruncate text={formatFolderDisplay(folder).label} tailLength={16} />
                  </>
                ) : (
                  <span>Drop to upload to Vault</span>
                )}
              </div>
              <p className="mt-1.5 inline-flex items-center gap-1.5 text-xs text-muted-foreground">
                <Lock className="h-3 w-3 shrink-0" />
                <span>
                  {encLabel}
                  {autoReplicate ? " · copying to all my devices" : ""}
                </span>
              </p>
            </div>
          </div>,
          document.body
        )}

      {/* Level 1: Canvas Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.035em]">Vault</h1>
          <p className="mt-1 text-sm text-muted-foreground tabular-nums">{headerSubtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Popover open={showUploadOpts} onOpenChange={setShowUploadOpts}>
            <PopoverTrigger asChild>
              <Button
                variant="ghost"
                size="sm"
                className={cn(
                  "h-9 gap-1.5 text-xs sm:h-8",
                  hasCustomOpts ? "bg-secondary/70 text-foreground" : "text-muted-foreground hover:text-foreground"
                )}
              >
                <Settings2 className="h-3.5 w-3.5" />
                <span>{optsSummary}</span>
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-[min(21rem,calc(100vw-1.5rem))] space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    File Protection
                  </label>
                  <span className="text-[11px] text-muted-foreground">
                    {encMode === "managed" && "Automatic"}
                    {encMode === "passphrase" && "Extra passphrase"}
                    {encMode === "none" && "No lock"}
                  </span>
                </div>
                <div className="space-y-1 rounded-lg border border-border/80 bg-secondary/40 p-1 text-xs">
                  {(
                    [
                      {
                        value: "managed",
                        label: "Auto-Encrypted",
                        hint: "Protected automatically (default)",
                      },
                      {
                        value: "passphrase",
                        label: "Passphrase-Locked",
                        hint: "Only opens with your secret passphrase",
                      },
                      {
                        value: "none",
                        label: "Unencrypted",
                        hint: "Best only for public or non-sensitive files",
                      },
                    ] as const
                  ).map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      onClick={() => setEncMode(opt.value)}
                      className={cn(
                        "flex min-h-[38px] w-full flex-col items-start rounded-md px-2.5 py-1.5 text-left transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] sm:min-h-[34px]",
                        encMode === opt.value
                          ? "border border-border/80 bg-background text-foreground"
                          : "border border-transparent text-muted-foreground hover:text-foreground"
                      )}
                    >
                      <span className="font-medium leading-tight">{opt.label}</span>
                      <span className="text-[10px] leading-tight text-muted-foreground">{opt.hint}</span>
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
                    className="h-10 text-base sm:h-9 sm:text-xs"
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
                    className="h-10 text-base sm:h-9 sm:text-xs"
                  />
                </div>
              )}

              <div className="flex items-center justify-between gap-4 border-t border-border/60 pt-3.5">
                <div className="min-w-0 space-y-0.5">
                  <p className="text-xs font-medium text-foreground">Copy to all my devices</p>
                  <p className="text-[11px] text-muted-foreground">Syncs automatically when devices reconnect</p>
                </div>
                <Switch checked={autoReplicate} onCheckedChange={setAutoReplicate} />
              </div>

              <details className="border-t border-border/60 pt-2.5 text-[11px] text-muted-foreground">
                <summary className="cursor-pointer select-none font-medium text-muted-foreground hover:text-foreground">
                  Technical details
                </summary>
                <p className="mt-1.5 leading-relaxed">
                  Auto-Encrypted uses AES-256-GCM managed keys. Passphrase-Locked uses zero-knowledge passphrase
                  encryption. Device sync uses ML-KEM-1024 HPKE with an offline queue.
                </p>
              </details>
            </PopoverContent>
          </Popover>

          <Button variant="outline" size="sm" className="group h-9 sm:h-8" onClick={() => setPhotoBackupOpen(true)}>
            <ImageUp className="gs-nudge-scale h-4 w-4" /> Photos
          </Button>
          <Button variant="outline" size="sm" className="group h-9 sm:h-8" onClick={() => folderInputRef.current?.click()}>
            <FolderUp className="gs-nudge-up h-4 w-4" /> Folder
          </Button>
          <Button
            size="sm"
            className="group h-9 sm:h-8"
            data-tour="vault-upload"
            onClick={() => fileInputRef.current?.click()}
          >
            <UploadCloud className="gs-nudge-up h-4 w-4" /> Upload
          </Button>
        </div>
      </div>

      {/* Dismissible 3-Step Getting-Started Checklist */}
      {scope === "mesh" && !folder && !debouncedQuery && (
        <GettingStartedStrip
          totalFiles={totalFiles}
          onUploadClick={() => fileInputRef.current?.click()}
        />
      )}

      {/* Collapsible Nearby Devices Strip — defaults collapsed when 0 remote devices so Vault sits above the fold */}
      {nearbyExpanded ? (
        <NearbyDevicesStrip collapsible />
      ) : (
        <section
          aria-label="Nearby devices"
          data-tour="nearby-devices"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border/80 bg-card/60 px-3.5 py-2 sm:px-4"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setNearbyExpanded(true)}
              aria-expanded={false}
              className="inline-flex min-h-[36px] items-center gap-1.5 text-xs font-semibold tracking-tight text-foreground transition-transform duration-150 ease-out-quint active:scale-[0.98] sm:min-h-[28px]"
            >
              <Radio className="h-3.5 w-3.5 text-muted-foreground" />
              <span>Nearby Devices</span>
              <span className="font-mono text-[11px] font-normal text-muted-foreground tabular-nums">
                ({remoteDeviceCount})
              </span>
              <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
            </button>
            <DiscoveryStatusPill discovery={selfNode?.discovery} compact />
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-9 px-2.5 text-xs text-muted-foreground hover:text-foreground sm:h-7"
            onClick={() => setNearbyExpanded(true)}
          >
            Scan &amp; Pair
          </Button>
        </section>
      )}

      {/* Level 2: Borderless Filter, Sort & Breadcrumb Control Strip */}
      {showControlStrip && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-border/80 bg-secondary/40 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setScope("mesh")}
                className={cn(
                  "min-h-[38px] rounded-md px-3 py-1.5 font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:min-h-0 sm:px-2.5 sm:py-1",
                  scope === "mesh" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
                )}
              >
                All Devices
              </button>
              <button
                type="button"
                onClick={() => setScope("local")}
                className={cn(
                  "min-h-[38px] rounded-md px-3 py-1.5 font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:min-h-0 sm:px-2.5 sm:py-1",
                  scope === "local" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
                )}
              >
                This Device
              </button>
              <button
                type="button"
                onClick={() => setScope("trash")}
                className={cn(
                  "inline-flex min-h-[38px] items-center gap-1.5 rounded-md px-3 py-1.5 font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.97] sm:min-h-0 sm:px-2.5 sm:py-1",
                  scope === "trash" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
                )}
              >
                <Trash2 className="h-3 w-3" />
                Trash
                {trashFiles.length > 0 && (
                  <span className="font-mono text-[10px] tabular-nums opacity-75">{trashFiles.length}</span>
                )}
              </button>
            </div>

            {scope !== "trash" && folderSegments.length > 0 && (
              <nav
                aria-label="Folder breadcrumb"
                className="flex min-w-0 max-w-full items-center gap-1 overflow-hidden text-xs text-muted-foreground"
              >
                <button
                  type="button"
                  onClick={() => setFolder("")}
                  className="inline-flex min-h-[36px] shrink-0 items-center gap-1 rounded px-1.5 py-1 transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.97] sm:min-h-0"
                >
                  <Folder className="h-3.5 w-3.5" /> Root
                </button>

                {collapsedAncestors.length > 0 && (
                  <>
                    <ChevronRight className="h-3 w-3 shrink-0 opacity-50" />
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <button
                          type="button"
                          aria-label="Show parent folders"
                          className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.95] sm:h-7 sm:w-7"
                        >
                          <MoreHorizontal className="h-3.5 w-3.5" />
                        </button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="start">
                        <DropdownMenuLabel>Parent Folders</DropdownMenuLabel>
                        {collapsedAncestors.map((seg, idx) => {
                          const target = folderSegments.slice(0, idx + 1).join("/");
                          const displayName = idx === 0 ? formatFolderName(seg) : seg;
                          const segKind = idx === 0 ? formatFolderDisplay(seg).kind : "folder";
                          return (
                            <DropdownMenuItem key={target} onClick={() => setFolder(target)}>
                              <FolderKindIcon kind={segKind} className="h-3.5 w-3.5 text-muted-foreground" />
                              <span className={cn("max-w-[200px] truncate", privacyMode && "select-none blur-[4px]")}>
                                {displayName}
                              </span>
                            </DropdownMenuItem>
                          );
                        })}
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </>
                )}

                {visibleTrailSegments.map(({ seg, idx, target, last }) => {
                  const displayName = idx === 0 ? formatFolderName(seg) : seg;
                  const segKind = idx === 0 ? formatFolderDisplay(seg).kind : "folder";
                  return (
                    <React.Fragment key={target}>
                      <ChevronRight className="h-3 w-3 shrink-0 opacity-50" />
                      <button
                        type="button"
                        onClick={() => setFolder(target)}
                        className={cn(
                          "inline-flex min-h-[36px] max-w-[150px] items-center gap-1 rounded px-1.5 py-1 transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary active:scale-[0.97] sm:min-h-0 sm:max-w-[200px]",
                          last ? "font-medium text-foreground" : "hover:text-foreground",
                          privacyMode && "select-none blur-[4px]"
                        )}
                        title={privacyMode ? undefined : displayName}
                      >
                        {idx === 0 && segKind !== "folder" && (
                          <FolderKindIcon kind={segKind} className="opacity-75" />
                        )}
                        <span className="truncate">{displayName}</span>
                      </button>
                    </React.Fragment>
                  );
                })}
              </nav>
            )}
          </div>

          <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
            <div className="relative min-w-[140px] flex-1 sm:w-56 sm:flex-none">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                ref={searchInputRef}
                placeholder={scope === "trash" ? "Filter trash..." : "Filter files..."}
                enterKeyHint="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className="h-10 pl-8 pr-9 text-base sm:h-8 sm:pr-8 sm:text-xs"
              />
              {query.length > 0 ? (
                <button
                  type="button"
                  onClick={() => {
                    setQuery("");
                    searchInputRef.current?.focus();
                  }}
                  aria-label="Clear filter"
                  className="absolute right-0.5 top-1/2 flex h-9 w-9 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-[color,transform] duration-150 hover:text-foreground active:scale-95 sm:h-7 sm:w-7"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              ) : (
                <kbd
                  aria-hidden="true"
                  className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 rounded border border-border/80 bg-secondary/60 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground sm:inline-block"
                >
                  /
                </kbd>
              )}
            </div>

            {scope !== "trash" && (
              <>
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="outline"
                      size="sm"
                      className="h-10 shrink-0 gap-1.5 text-xs sm:h-8"
                      aria-label={`Sort files (${activeSortLabel})`}
                    >
                      <ArrowUpDown className="h-3.5 w-3.5" />
                      <span className="hidden md:inline">{activeSortLabel}</span>
                      <span className="md:hidden">Sort</span>
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuLabel>Sort Vault</DropdownMenuLabel>
                    {SORT_OPTIONS.map((opt) => {
                      const active = sortBy === opt.field && sortOrder === opt.order;
                      return (
                        <DropdownMenuItem
                          key={`${opt.field}:${opt.order}`}
                          onClick={() => {
                            setSortBy(opt.field);
                            setSortOrder(opt.order);
                          }}
                        >
                          <Check className={cn("h-3.5 w-3.5", active ? "opacity-100" : "opacity-0")} />
                          <span>{opt.label}</span>
                        </DropdownMenuItem>
                      );
                    })}
                  </DropdownMenuContent>
                </DropdownMenu>

                <div className="inline-flex shrink-0 rounded-lg border border-border/80 bg-secondary/40 p-0.5">
                  <button
                    type="button"
                    onClick={() => changeViewMode("list")}
                    title="List view"
                    aria-label="List view"
                    className={cn(
                      "flex h-9 w-9 items-center justify-center rounded-md transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.95] sm:h-7 sm:w-7",
                      viewMode === "list" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <ListIcon className="h-4 w-4 sm:h-3.5 sm:w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => changeViewMode("grid")}
                    title="Gallery grid view"
                    aria-label="Gallery grid view"
                    className={cn(
                      "flex h-9 w-9 items-center justify-center rounded-md transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.95] sm:h-7 sm:w-7",
                      viewMode === "grid" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    <LayoutGrid className="h-4 w-4 sm:h-3.5 sm:w-3.5" />
                  </button>
                </div>

                <Button
                  variant="outline"
                  size="sm"
                  className="h-10 shrink-0 text-xs sm:h-8"
                  onClick={handleDownloadZip}
                  disabled={files.length === 0}
                >
                  <Archive className="h-3.5 w-3.5" /> ZIP
                </Button>
              </>
            )}

            <Button
              variant="ghost"
              size="icon"
              className="h-10 w-10 shrink-0 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
              onClick={() => void loadFiles()}
              title="Refresh"
              aria-label="Refresh files"
            >
              <RefreshCw className={cn("h-4 w-4 sm:h-3.5 sm:w-3.5", loading && "animate-spin motion-reduce:animate-none")} />
            </Button>
          </div>
        </div>
      )}

      {/* Multi-Select Action Bar */}
      {selectedIds.size > 0 && scope !== "trash" && (
        <div className="gs-bar-enter flex flex-col gap-2.5 rounded-lg border border-border bg-secondary/70 px-3.5 py-2.5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-foreground tabular-nums">
              {selectedIds.size} selected · {formatBytes(selectedBytes)}
              {selectedIds.size === 1 && (
                <span className="ml-2 hidden font-normal text-muted-foreground sm:inline">
                  Press <kbd className="rounded border border-border bg-background px-1 font-mono text-[10px]">Space</kbd> to preview
                </span>
              )}
            </span>
            <Button
              variant="ghost"
              size="icon"
              className="h-9 w-9 sm:hidden"
              onClick={() => setSelectedIds(new Set())}
              title="Clear selection"
              aria-label="Clear selection"
            >
              <X className="h-4 w-4" />
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              className="h-10 text-xs sm:h-8"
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
                  <Button variant="outline" size="sm" className="h-10 text-xs sm:h-8">
                    <Send className="h-3.5 w-3.5" /> Send to Device
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuLabel>Send a copy to</DropdownMenuLabel>
                  <DropdownMenuItem onClick={handleBatchBroadcast}>
                    <Radio className="h-3.5 w-3.5 text-foreground" />
                    <span className="font-medium">All My Devices ({pairedPeers.length})</span>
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
              ariaLabel={`Hold to move ${selectedIds.size} selected file${selectedIds.size === 1 ? "" : "s"} to Trash`}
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
              className="hidden h-8 w-8 sm:inline-flex"
              onClick={() => setSelectedIds(new Set())}
              title="Clear selection (Esc)"
              aria-label="Clear selection"
            >
              <X className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}

      {/* Level 3: Primary File Surface */}
      {!loading && scope !== "trash" && files.length === 0 && !isFilteredEmpty ? (
        <div data-tour="vault-area" className="space-y-4">
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border/90 bg-card px-5 py-9 text-center">
            <UploadCloud className="h-8 w-8 text-foreground" />
            <h2 className="mt-3 font-display text-base font-semibold tracking-[-0.025em] text-foreground">
              Your private space is ready
            </h2>
            <p className="mt-1 max-w-sm text-xs leading-relaxed text-muted-foreground">
              Drop files or folders anywhere on this window to store them privately on your own Wi-Fi — or pick a file
              below.
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              <Button size="sm" className="h-11 sm:h-8" onClick={() => fileInputRef.current?.click()}>
                <UploadCloud className="h-3.5 w-3.5" /> Upload from this device
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="h-11 text-muted-foreground sm:h-8"
                onClick={() => folderInputRef.current?.click()}
              >
                <FolderUp className="h-3.5 w-3.5" /> or Upload Folder
              </Button>
            </div>
          </div>

          {/* 3 Calm Consumer Quick-Start Actions */}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <button
              type="button"
              onClick={() => {
                if (typeof window !== "undefined") {
                  window.dispatchEvent(new Event("goshare:open-connect-phone"));
                }
              }}
              className="group gs-interactive-card gs-stagger-item flex flex-col items-start gap-2 rounded-xl border border-border/80 bg-card p-4 text-left hover:border-foreground/35 hover:bg-secondary/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <span className="gs-nudge-scale flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                <Smartphone className="h-4 w-4" />
              </span>
              <span className="block">
                <span className="block text-xs font-semibold text-foreground">Scan QR to send from phone</span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-muted-foreground">
                  Scan a QR code with your phone camera to connect and send files in 1 tap.
                </span>
              </span>
            </button>

            <button
              type="button"
              onClick={() => setPhotoBackupOpen(true)}
              className="group gs-interactive-card gs-stagger-item flex flex-col items-start gap-2 rounded-xl border border-border/80 bg-card p-4 text-left hover:border-foreground/35 hover:bg-secondary/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <span className="gs-nudge-scale flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                <ImageUp className="h-4 w-4" />
              </span>
              <span className="block">
                <span className="block text-xs font-semibold text-foreground">Back up photos</span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-muted-foreground">
                  Skips duplicate photos automatically and only copies new photos &amp; videos over Wi-Fi.
                </span>
              </span>
            </button>

            <button
              type="button"
              onClick={() => {
                if (typeof window !== "undefined") {
                  window.dispatchEvent(new Event("goshare:start-tour"));
                }
              }}
              className="group gs-interactive-card gs-stagger-item flex flex-col items-start gap-2 rounded-xl border border-border/80 bg-card p-4 text-left hover:border-foreground/35 hover:bg-secondary/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <span className="gs-nudge-scale flex h-8 w-8 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                <Compass className="h-4 w-4" />
              </span>
              <span className="block">
                <span className="block text-xs font-semibold text-foreground">Take a 45-second tour</span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-muted-foreground">
                  See how to share with your phone, drop files with guests, and sync your clipboard.
                </span>
              </span>
            </button>
          </div>

          {/* Tucked Technical Mount / Terminal Disclosure */}
          <details className="rounded-xl border border-border/70 bg-card/60 px-4 py-2 text-xs">
            <summary className="flex min-h-[38px] cursor-pointer select-none items-center gap-2 font-medium text-muted-foreground hover:text-foreground sm:min-h-[32px]">
              <HardDrive className="h-3.5 w-3.5 shrink-0" />
              <span>Open as a computer drive or connect from terminal (advanced)</span>
            </summary>
            <div className="mt-2 space-y-2.5 border-t border-border/60 pb-2 pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  {quickConnectTab === "cli" ? (
                    <>
                      Sign in from the terminal as{" "}
                      <span
                        className={cn("break-all font-mono text-foreground", privacyMode && "select-none blur-[5px]")}
                        title={privacyMode ? undefined : userEmail}
                      >
                        {userEmail}
                      </span>
                    </>
                  ) : (
                    "Browse these files in Finder, Windows Explorer, or iPhone Files using your Go-Share email and password."
                  )}
                </p>
                <div className="inline-flex rounded-md border border-border/80 bg-secondary/40 p-0.5 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setQuickConnectTab("cli")}
                    className={cn(
                      "rounded px-2 py-0.5 font-medium transition-colors",
                      quickConnectTab === "cli" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground"
                    )}
                  >
                    Terminal
                  </button>
                  <button
                    type="button"
                    onClick={() => setQuickConnectTab("webdav")}
                    className={cn(
                      "rounded px-2 py-0.5 font-medium transition-colors",
                      quickConnectTab === "webdav" ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground"
                    )}
                  >
                    Computer Drive
                  </button>
                </div>
              </div>
              <div className="flex items-center justify-between gap-1.5 rounded-lg border border-border/70 bg-background/60 px-2.5 py-1.5">
                <code
                  className={cn(
                    "min-w-0 flex-1 break-all font-mono text-[10px] leading-relaxed text-foreground",
                    privacyMode && "select-none blur-[5px]"
                  )}
                >
                  {quickConnectTab === "cli" ? cliCommand : webdavURL}
                </code>
                <Button
                  type="button"
                  size="icon"
                  variant="ghost"
                  className="h-9 w-9 shrink-0 sm:h-7 sm:w-7"
                  onClick={() => {
                    const val = quickConnectTab === "cli" ? cliCommand : webdavURL;
                    void safeCopyText(val).then((ok) => {
                      if (ok) {
                        setCopiedQuickCmd(true);
                        toast.success(
                          quickConnectTab === "cli" ? "Copied terminal login command" : "Copied computer drive address"
                        );
                        window.setTimeout(() => setCopiedQuickCmd(false), 1600);
                      } else {
                        toast.error("Clipboard unavailable on this origin");
                      }
                    });
                  }}
                  aria-label={quickConnectTab === "cli" ? "Copy terminal login command" : "Copy computer drive address"}
                >
                  {copiedQuickCmd ? (
                    <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </Button>
              </div>
            </div>
          </details>
        </div>
      ) : (
      <div data-tour="vault-area" className="overflow-hidden rounded-xl border border-border/80 bg-card">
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
                Deleted files stay recoverable here for 7 days before disappearing.
              </p>
            </div>
          ) : filteredTrashFiles.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
              <Search className="h-7 w-7 text-muted-foreground/60" />
              <p className="mt-3 text-sm font-medium text-foreground">
                No trashed files match &ldquo;{debouncedQuery}&rdquo;
              </p>
              <p className="mt-1 max-w-xs text-xs text-muted-foreground">
                Try a different filename or clear the filter to view all {trashFiles.length} trashed items.
              </p>
              <Button variant="outline" size="sm" className="mt-4 h-9 sm:h-8" onClick={() => setQuery("")}>
                <X className="h-3.5 w-3.5" /> Clear filter
              </Button>
            </div>
          ) : (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 bg-secondary/30 px-4 py-2.5 text-xs text-muted-foreground">
                <span>Items in Trash are automatically purged after 7 days.</span>
                <HoldButton
                  onConfirm={handleEmptyTrash}
                  ariaLabel="Hold to permanently empty Trash"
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
                {filteredTrashFiles.map((f) => {
                  const folderDisplay = f.folder_path ? formatFolderDisplay(f.folder_path) : null;
                  return (
                    <div key={f.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 transition-colors duration-150 hover:bg-secondary/25">
                      <div className="flex min-w-0 flex-1 items-center gap-3">
                        <FileTypeIcon file={f} />
                        <div className="min-w-0 flex-1">
                          <div className={cn("text-sm font-medium text-foreground", privacyMode && "select-none blur-[5px]")}>
                            <MiddleTruncate text={f.name} tailLength={14} title={privacyMode ? undefined : f.name} />
                          </div>
                          <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground">
                            {folderDisplay?.label && (
                              <span
                                className={cn(
                                  "inline-flex max-w-[180px] items-center gap-1",
                                  privacyMode && "select-none blur-[4px]"
                                )}
                                title={privacyMode ? undefined : folderDisplay.label}
                              >
                                <FolderKindIcon kind={folderDisplay.kind} className="opacity-75" />
                                <span className="truncate">{folderDisplay.label}</span>
                              </span>
                            )}
                            <span className="truncate font-mono tabular-nums">
                              {formatBytes(f.size)}
                              {f.deleted_at ? ` · Trashed ${formatDateTime(f.deleted_at)}` : ""}
                            </span>
                          </div>
                        </div>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <Button variant="outline" size="sm" className="h-9 sm:h-8" onClick={() => handleRestoreFromTrash(f)}>
                          <RotateCcw className="h-3.5 w-3.5" /> Restore
                        </Button>
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-9 text-destructive hover:text-destructive sm:h-8"
                          onClick={() => setDeleteTarget(f)}
                        >
                          <Trash2 className="h-3.5 w-3.5" /> Delete Forever
                        </Button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )
        ) : files.length === 0 && isFilteredEmpty ? (
          <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
            <Search className="h-7 w-7 text-muted-foreground/60" />
            <p className="mt-3 text-sm font-medium text-foreground">
              {debouncedQuery
                ? `No files match “${debouncedQuery}”`
                : folder
                ? "This folder is empty"
                : "No files on this device yet"}
            </p>
            <p className="mt-1 max-w-sm text-xs text-muted-foreground">
              {debouncedQuery
                ? "No matches here. Try a shorter filename, clear your search, or switch to All Devices."
                : folder
                ? "Nothing in this folder yet. Drop files here to add them, or head back to all files."
                : "Files saved on your other devices appear under All Devices."}
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-2">
              {debouncedQuery && (
                <Button variant="outline" size="sm" className="h-9 sm:h-8" onClick={() => setQuery("")}>
                  <X className="h-3.5 w-3.5" /> Clear filter
                </Button>
              )}
              {folder && (
                <Button variant="outline" size="sm" className="h-9 sm:h-8" onClick={() => setFolder("")}>
                  <Folder className="h-3.5 w-3.5" /> Return to Root
                </Button>
              )}
              {scope === "local" && (
                <Button variant="outline" size="sm" className="h-9 sm:h-8" onClick={() => setScope("mesh")}>
                  Show All Devices
                </Button>
              )}
            </div>
          </div>
        ) : viewMode === "grid" ? (
          <div>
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
            {hasMoreFiles && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 bg-secondary/20 px-4 py-3 text-xs text-muted-foreground">
                <span className="tabular-nums">
                  Showing {files.length} of {totalFiles} items
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-10 sm:h-8"
                  disabled={loadingMore}
                  onClick={() => void handleLoadMore()}
                >
                  {loadingMore ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" /> Loading…
                    </>
                  ) : (
                    `Load more (${remainingCount} remaining)`
                  )}
                </Button>
              </div>
            )}
          </div>
        ) : (
          <div>
            <Table>
              <TableHeader>
                <TableRow className="border-border/60 hover:bg-transparent">
                  <TableHead className="w-11 p-0 pl-1 sm:w-10 sm:pl-2">
                    <label className="flex h-11 w-11 cursor-pointer items-center justify-center sm:h-8 sm:w-8">
                      <input
                        type="checkbox"
                        aria-label="Select all files"
                        checked={allSelected}
                        onChange={toggleSelectAll}
                        className="h-4 w-4 rounded border-input accent-foreground sm:h-3.5 sm:w-3.5"
                      />
                    </label>
                  </TableHead>
                  <TableHead
                    aria-sort={sortBy === "name" ? (sortOrder === "asc" ? "ascending" : "descending") : "none"}
                    className="w-full pl-1 text-[11px] font-medium uppercase tracking-wider text-muted-foreground sm:pl-2"
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort("name")}
                      className="inline-flex items-center gap-1 py-1 uppercase tracking-wider hover:text-foreground"
                    >
                      <span>Name</span>
                      {renderSortIcon("name")}
                    </button>
                  </TableHead>
                  <TableHead
                    aria-sort={sortBy === "size" ? (sortOrder === "asc" ? "ascending" : "descending") : "none"}
                    className="hidden whitespace-nowrap text-[11px] font-medium uppercase tracking-wider text-muted-foreground sm:table-cell"
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort("size")}
                      className="inline-flex items-center gap-1 py-1 uppercase tracking-wider hover:text-foreground"
                    >
                      <span>Size</span>
                      {renderSortIcon("size")}
                    </button>
                  </TableHead>
                  <TableHead className="hidden whitespace-nowrap text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:table-cell">
                    Security
                  </TableHead>
                  <TableHead className="hidden whitespace-nowrap text-[11px] font-medium uppercase tracking-wider text-muted-foreground sm:table-cell">
                    Location
                  </TableHead>
                  <TableHead
                    aria-sort={sortBy === "created_at" ? (sortOrder === "asc" ? "ascending" : "descending") : "none"}
                    className="hidden whitespace-nowrap text-[11px] font-medium uppercase tracking-wider text-muted-foreground lg:table-cell"
                  >
                    <button
                      type="button"
                      onClick={() => toggleSort("created_at")}
                      className="inline-flex items-center gap-1 py-1 uppercase tracking-wider hover:text-foreground"
                    >
                      <span>Modified</span>
                      {renderSortIcon("created_at")}
                    </button>
                  </TableHead>
                  <TableHead className="w-12 p-0 pr-2 text-right text-[11px] font-medium uppercase tracking-wider text-muted-foreground sm:w-auto sm:p-4">
                    <span className="sr-only sm:not-sr-only">Actions</span>
                  </TableHead>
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
            {hasMoreFiles && (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/60 bg-secondary/20 px-4 py-3 text-xs text-muted-foreground">
                <span className="tabular-nums">
                  Showing {files.length} of {totalFiles} items
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-10 sm:h-8"
                  disabled={loadingMore}
                  onClick={() => void handleLoadMore()}
                >
                  {loadingMore ? (
                    <>
                      <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" /> Loading…
                    </>
                  ) : (
                    `Load more (${remainingCount} remaining)`
                  )}
                </Button>
              </div>
            )}
          </div>
        )}
      </div>
      )}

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

      {/* Masked Zero-Knowledge Passphrase Download Dialog */}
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
            <DialogTitle className="flex items-center gap-2 py-0.5">
              <Lock className="h-4 w-4 shrink-0" />
              <span className="truncate">Unlock File</span>
            </DialogTitle>
            <DialogDescription className="break-words">
              Enter the passphrase used to lock &ldquo;{passphraseTarget?.name}&rdquo;.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handlePassphraseDownloadSubmit} className="space-y-4">
            <Input
              type="password"
              placeholder="Enter passphrase"
              enterKeyHint="go"
              className="h-11 text-base sm:h-9 sm:text-sm"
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
                {downloadingPassphrase ? "Unlocking..." : "Download"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={!!renameFile} onOpenChange={(o) => !o && setRenameFile(null)}>
        <DialogContent className="max-w-sm">
          <DialogHeader className="pr-6">
            <DialogTitle className="py-0.5">Rename File</DialogTitle>
          </DialogHeader>
          <Input
            maxLength={255}
            className="h-11 text-base sm:h-9 sm:text-sm"
            value={renameVal}
            onChange={(e) => setRenameVal(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && renameVal.trim() && void handleRename()}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setRenameFile(null)}>
              Cancel
            </Button>
            <Button disabled={!renameVal.trim()} onClick={() => void handleRename()}>
              Save
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!versionsFile} onOpenChange={(o) => !o && setVersionsFile(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle
              className="flex min-w-0 items-center gap-2 py-0.5"
              title={privacyMode ? undefined : versionsFile?.name}
            >
              <History className="h-4 w-4 shrink-0" />
              <span className="shrink-0">Versions ·</span>
              {versionsFile && (
                <MiddleTruncate
                  text={versionsFile.name}
                  tailLength={14}
                  className={cn(privacyMode && "select-none blur-[4px]")}
                />
              )}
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
                        className="h-9 text-xs sm:h-7"
                        onClick={() => handleDownloadVersion(versionsFile, ver)}
                        aria-label={`Download version ${ver.version || 1}`}
                      >
                        <Download className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                      </Button>
                    )}
                    {i > 0 && versionsFile && (
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-9 text-xs sm:h-7"
                        onClick={() => handleRestoreVersion(versionsFile, ver)}
                      >
                        <RotateCcw className="h-3.5 w-3.5 sm:h-3 sm:w-3" /> Restore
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
              This permanently deletes the file, turns off any share links, and removes copies from your other devices.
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
  return <FilesWorkspace />;
}
