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
  Lock,
  MoreHorizontal,
  Pencil,
  RefreshCw,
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, apiFetch, EncryptionMode, FileRecord, SyncPolicy } from "@/lib/api";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

function FileTypeIcon({ file }: { file: FileRecord }) {
  const kind = detectPreviewKind(file);
  if (kind === "image") return <FileImage className="h-4 w-4 shrink-0 text-sky-500" />;
  if (kind === "video") return <FileVideo className="h-4 w-4 shrink-0 text-violet-500" />;
  if (kind === "audio") return <FileAudio className="h-4 w-4 shrink-0 text-emerald-500" />;
  if (kind === "text") return <FileCode className="h-4 w-4 shrink-0 text-amber-500" />;
  return <FileIcon className="h-4 w-4 shrink-0 text-sky-500" />;
}

function FilesWorkspace() {
  const { selfNode, peers, eventTick, peerDisplayName, enqueueUploads } = useApp();
  const [files, setFiles] = React.useState<FileRecord[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [folder, setFolder] = React.useState("");
  const [scope, setScope] = React.useState<"mesh" | "local">("mesh");

  // Upload controls (compact by default; expandable options panel)
  const [encMode, setEncMode] = React.useState<EncryptionMode>("managed");
  const [passphrase, setPassphrase] = React.useState("");
  const [uploadDesc, setUploadDesc] = React.useState("");
  const [autoReplicate, setAutoReplicate] = React.useState(false);
  const [showUploadOpts, setShowUploadOpts] = React.useState(false);
  const [windowDragOver, setWindowDragOver] = React.useState(false);

  // Selection & Quick Look
  const [selectedIds, setSelectedIds] = React.useState<Set<string>>(new Set());
  const [quickLookIndex, setQuickLookIndex] = React.useState(-1);

  // Modals
  const [shareFile, setShareFile] = React.useState<FileRecord | null>(null);
  const [renameFile, setRenameFile] = React.useState<FileRecord | null>(null);
  const [renameVal, setRenameVal] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<FileRecord | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);
  const dragDepthRef = React.useRef(0);

  // Hydrate folder from ?folder= query parameter (e.g. from Cmd+K jump)
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const f = new URLSearchParams(window.location.search).get("folder");
    if (f) setFolder(f);
  }, []);

  const loadFiles = React.useCallback(async () => {
    setLoading(true);
    try {
      const page = await api.listFiles({ q: query.trim(), folder, scope, limit: 100 });
      setFiles(page.items || []);
      setSelectedIds(new Set());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to load files");
    } finally {
      setLoading(false);
    }
  }, [folder, query, scope]);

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

  // Window-wide drag-and-drop so users can drop files/folders anywhere on the viewport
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
      if (dragDepthRef.current === 0) {
        setWindowDragOver(false);
      }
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

  // Spacebar Finder-style Quick Look for the first selected file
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
        toast.success(`Downloaded "${f.name}" via peer ${peerDisplayName(servedBy)}`);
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
        toast.info(`Peer offline — queued "${f.name}" for automatic delivery to ${peerDisplayName(targetNodeId)}`);
      } else {
        toast.success(`Sent "${f.name}" to ${peerDisplayName(targetNodeId)} (ML-KEM-1024 verified)`);
        loadFiles();
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Push failed");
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
        // continue remaining files
      }
    }
    toast.success(`Pushed/queued ${sent} of ${picked.length} file(s) to ${peerDisplayName(targetNodeId)}`);
    setSelectedIds(new Set());
    loadFiles();
  };

  const handleBatchDelete = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    let deleted = 0;
    for (const id of ids) {
      try {
        await api.deleteFile(id);
        deleted++;
      } catch {
        // continue remaining
      }
    }
    toast.success(`Deleted ${deleted} file${deleted === 1 ? "" : "s"}`);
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

  return (
    <div className="space-y-4">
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

      {/* Full-Viewport Translucent Drop Overlay */}
      {windowDragOver && (
        <div className="glass-chrome fixed inset-0 z-50 flex items-center justify-center p-6">
          <div className="flex w-full max-w-md flex-col items-center rounded-2xl border-2 border-dashed border-sky-500 bg-sky-500/10 p-10 text-center shadow-2xl">
            <UploadCloud className="h-12 w-12 text-sky-500" />
            <p className="mt-3 text-lg font-semibold tracking-tight">
              Drop files or folders to encrypt &amp; upload
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Destination: /{folder || "root"} · {encMode} encryption{autoReplicate ? " · auto-replicate" : ""}
            </p>
          </div>
        </div>
      )}

      {/* Compact Top Action Bar (files stay front-and-center above the fold) */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Encrypted Vault</h1>
          <p className="text-xs text-muted-foreground">
            Drop files anywhere to upload · Click any file to Quick Look · AES-256-GCM + ML-DSA-87
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={() => fileInputRef.current?.click()}>
            <UploadCloud className="h-4 w-4" /> Upload Files
          </Button>
          <Button variant="outline" size="sm" onClick={() => folderInputRef.current?.click()}>
            <FolderUp className="h-4 w-4" /> Folder
          </Button>
          <Button
            variant={showUploadOpts ? "secondary" : "outline"}
            size="sm"
            onClick={() => setShowUploadOpts((v) => !v)}
          >
            <Settings2 className="h-4 w-4" />
            <span className="hidden sm:inline">Options</span>
            {(encMode !== "managed" || autoReplicate) && (
              <span className="h-1.5 w-1.5 rounded-full bg-sky-500" />
            )}
          </Button>
        </div>
      </div>

      {/* Collapsible Upload Encryption & Replication Settings */}
      {showUploadOpts && (
        <Card className="border-border/80 bg-muted/20">
          <CardContent className="grid grid-cols-1 gap-3 p-4 md:grid-cols-4">
            <Select value={encMode} onValueChange={(v) => setEncMode(v as EncryptionMode)}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="managed">Managed (AES-256-GCM)</SelectItem>
                <SelectItem value="passphrase">Passphrase (Zero-Knowledge)</SelectItem>
                <SelectItem value="none">Unencrypted</SelectItem>
              </SelectContent>
            </Select>

            {encMode === "passphrase" ? (
              <Input
                type="password"
                placeholder="Passphrase (min 8 chars)"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
              />
            ) : (
              <Input
                placeholder="Optional upload description"
                value={uploadDesc}
                onChange={(e) => setUploadDesc(e.target.value)}
              />
            )}

            <div className="flex items-center justify-between rounded-md border bg-background px-3 py-2 md:col-span-2">
              <div className="text-xs">
                <p className="font-medium">Auto-replicate to paired LAN nodes</p>
                <p className="text-muted-foreground">Uses ML-KEM-1024 HPKE &amp; offline queue</p>
              </div>
              <Switch checked={autoReplicate} onCheckedChange={setAutoReplicate} />
            </div>
          </CardContent>
        </Card>
      )}

      {/* Multi-Select Floating Batch Bar */}
      {selectedIds.size > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-sky-500/30 bg-sky-500/10 px-3.5 py-2">
          <span className="text-xs font-semibold text-foreground tabular-nums">
            {selectedIds.size} selected
            {selectedIds.size === 1 && (
              <span className="ml-2 hidden font-normal text-muted-foreground sm:inline">
                Press <kbd className="rounded border bg-background px-1 font-mono text-[10px]">Space</kbd> to Quick Look
              </span>
            )}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            {pairedPeers.length > 0 && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline" size="sm" className="h-8 text-xs">
                    <Send className="h-3.5 w-3.5 text-sky-500" /> Push to Node
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuLabel>Send Encrypted Replicas</DropdownMenuLabel>
                  {pairedPeers.map((p) => (
                    <DropdownMenuItem key={p.node_id} onClick={() => handleBatchPush(p.node_id)}>
                      <Send className="h-4 w-4 text-sky-500" />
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
              <X className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}

      {/* Unified Files & Folders Table */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1 text-sm">
              <Button variant={folder === "" ? "secondary" : "ghost"} size="sm" onClick={() => setFolder("")}>
                <Folder className="h-3.5 w-3.5 text-sky-500" /> Root
              </Button>
              {folderSegments.map((seg, idx) => {
                const target = folderSegments.slice(0, idx + 1).join("/");
                return (
                  <React.Fragment key={target}>
                    <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" />
                    <Button
                      variant={idx === folderSegments.length - 1 ? "secondary" : "ghost"}
                      size="sm"
                      onClick={() => setFolder(target)}
                    >
                      {seg}
                    </Button>
                  </React.Fragment>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-52">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search files..."
                  enterKeyHint="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="pl-8"
                />
              </div>

              <div className="inline-flex rounded-lg border bg-muted/40 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setScope("mesh")}
                  className={cn(
                    "rounded-md px-2.5 py-1 font-medium transition-[background-color,color] duration-150 ease-out-quint",
                    scope === "mesh" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground"
                  )}
                >
                  All Mesh
                </button>
                <button
                  type="button"
                  onClick={() => setScope("local")}
                  className={cn(
                    "rounded-md px-2.5 py-1 font-medium transition-[background-color,color] duration-150 ease-out-quint",
                    scope === "local" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground"
                  )}
                >
                  This Node
                </button>
              </div>

              <Button variant="outline" size="sm" onClick={handleDownloadZip} disabled={files.length === 0}>
                <Archive className="h-4 w-4" /> ZIP
              </Button>
              <Button variant="ghost" size="icon" onClick={loadFiles} title="Refresh">
                <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} />
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent>
          {loading ? (
            <div className="space-y-2.5">
              <Skeleton className="h-11 w-full" />
              <Skeleton className="h-11 w-full" />
              <Skeleton className="h-11 w-full" />
            </div>
          ) : files.length === 0 ? (
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="flex w-full flex-col items-center justify-center rounded-xl border-2 border-dashed border-border/70 bg-muted/15 py-14 text-center transition-[border-color,background-color] duration-150 ease-out-quint hover:border-sky-500/50 hover:bg-muted/30"
            >
              <UploadCloud className="h-10 w-10 text-sky-500/80" />
              <p className="mt-3 text-sm font-semibold">No files here yet</p>
              <p className="mt-1 max-w-sm text-xs text-muted-foreground">
                Drop files or folders anywhere on this window, or click here to upload into /{folder || "root"}.
              </p>
            </button>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-9 pr-0">
                    <input
                      type="checkbox"
                      aria-label="Select all files"
                      checked={allSelected}
                      onChange={toggleSelectAll}
                      className="h-4 w-4 rounded border-input accent-sky-500"
                    />
                  </TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead className="hidden sm:table-cell">Size</TableHead>
                  <TableHead className="hidden md:table-cell">Encryption</TableHead>
                  <TableHead className="hidden sm:table-cell">Location</TableHead>
                  <TableHead className="hidden lg:table-cell">Modified</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {files.map((f, idx) => {
                  const selfId = selfNode?.node_id || "";
                  const reps = f.replicas && f.replicas.length > 0 ? f.replicas : f.origin_node_id ? [f.origin_node_id] : [];
                  const isLocal = !selfId || reps.includes(selfId);
                  const pushTargets = isLocal ? pairedPeers.filter((p) => !reps.includes(p.node_id)) : [];
                  const isSelected = selectedIds.has(f.id);

                  return (
                    <TableRow key={f.id} data-state={isSelected ? "selected" : undefined}>
                      <TableCell className="w-9 pr-0">
                        <input
                          type="checkbox"
                          aria-label={`Select ${f.name}`}
                          checked={isSelected}
                          onChange={() => toggleSelect(f.id)}
                          className="h-4 w-4 rounded border-input accent-sky-500"
                        />
                      </TableCell>
                      <TableCell className="max-w-[200px] font-medium sm:max-w-xs">
                        <div className="flex items-center gap-2.5">
                          <FileTypeIcon file={f} />
                          <div className="min-w-0">
                            <button
                              type="button"
                              onClick={() => setQuickLookIndex(idx)}
                              className="block max-w-full truncate text-left hover:text-sky-500 hover:underline"
                              title="Quick Look preview"
                            >
                              {f.name}
                            </button>
                            <div className="flex items-center gap-2 text-[11px] text-muted-foreground">
                              {f.folder_path && (
                                <button
                                  type="button"
                                  onClick={() => setFolder(f.folder_path || "")}
                                  className="truncate hover:text-sky-500 hover:underline"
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
                      <TableCell className="hidden whitespace-nowrap font-mono text-xs tabular-nums sm:table-cell">
                        {formatBytes(f.size)}
                      </TableCell>
                      <TableCell className="hidden md:table-cell">
                        <Badge variant={f.encryption_mode === "none" ? "secondary" : "default"}>
                          {f.encryption_mode !== "none" && <Lock className="h-3 w-3" />}
                          {f.encryption_mode}
                        </Badge>
                      </TableCell>
                      <TableCell className="hidden sm:table-cell">
                        <Badge variant={isLocal ? "success" : "outline"}>
                          {isLocal && reps.length > 1
                            ? `This Node +${reps.length - 1}`
                            : isLocal
                            ? "This Node"
                            : peerDisplayName(reps[0] || f.origin_node_id)}
                        </Badge>
                      </TableCell>
                      <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground tabular-nums lg:table-cell">
                        {formatDateTime(f.updated_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center justify-end gap-0.5 sm:gap-1">
                          <Button
                            variant="ghost"
                            size="icon"
                            className="hidden h-8 w-8 sm:inline-flex"
                            onClick={() => setQuickLookIndex(idx)}
                            title="Quick Look"
                          >
                            <Eye className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => handleDownload(f)} title="Download">
                            <Download className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setShareFile(f)} title="Share & QR">
                            <Share2 className="h-4 w-4" />
                          </Button>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon" className="h-8 w-8" aria-label="More actions">
                                <MoreHorizontal className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onClick={() => setQuickLookIndex(idx)}>
                                <Eye className="h-4 w-4" /> Quick Look
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => handleDownload(f)}>
                                <Download className="h-4 w-4" /> Download
                              </DropdownMenuItem>
                              <DropdownMenuItem onClick={() => setShareFile(f)}>
                                <Share2 className="h-4 w-4" /> Share &amp; ML-DSA-87 Manifest
                              </DropdownMenuItem>
                              {pushTargets.length > 0 && (
                                <>
                                  <DropdownMenuSeparator />
                                  <DropdownMenuLabel>Push Encrypted Replica</DropdownMenuLabel>
                                  {pushTargets.map((p) => (
                                    <DropdownMenuItem key={p.node_id} onClick={() => handlePush(f, p.node_id)}>
                                      <Send className="h-4 w-4 text-sky-500" />
                                      Send → {p.name || p.hostname}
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
                                <Pencil className="h-4 w-4" /> Rename
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                className="text-destructive focus:text-destructive"
                                onClick={() => setDeleteTarget(f)}
                              >
                                <Trash2 className="h-4 w-4" /> Delete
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
        </CardContent>
      </Card>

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

      {/* Rename Dialog */}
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

      {/* Delete Confirmation */}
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
