"use client";

import * as React from "react";
import {
  Archive,
  ChevronRight,
  Download,
  File as FileIcon,
  Folder,
  FolderUp,
  Lock,
  MoreHorizontal,
  Pencil,
  RefreshCw,
  Search,
  Send,
  Share2,
  Trash2,
  UploadCloud,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, apiFetch, EncryptionMode, FileRecord, SyncPolicy } from "@/lib/api";
import { extractDroppedFiles } from "@/lib/uploader";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

function FilesWorkspace() {
  const { selfNode, peers, eventTick, peerDisplayName, enqueueUploads } = useApp();
  const [files, setFiles] = React.useState<FileRecord[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [query, setQuery] = React.useState("");
  const [folder, setFolder] = React.useState("");
  const [scope, setScope] = React.useState<"mesh" | "local">("mesh");

  // Upload controls
  const [encMode, setEncMode] = React.useState<EncryptionMode>("managed");
  const [passphrase, setPassphrase] = React.useState("");
  const [uploadDesc, setUploadDesc] = React.useState("");
  const [autoReplicate, setAutoReplicate] = React.useState(false);
  const [dragOver, setDragOver] = React.useState(false);

  // Modals
  const [shareFile, setShareFile] = React.useState<FileRecord | null>(null);
  const [renameFile, setRenameFile] = React.useState<FileRecord | null>(null);
  const [renameVal, setRenameVal] = React.useState("");
  const [deleteTarget, setDeleteTarget] = React.useState<FileRecord | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const folderInputRef = React.useRef<HTMLInputElement>(null);

  const loadFiles = React.useCallback(async () => {
    setLoading(true);
    try {
      const page = await api.listFiles({ q: query.trim(), folder, scope, limit: 100 });
      setFiles(page.items || []);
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

  const startUploadEntries = (entries: { file: File; relativeFolder: string }[]) => {
    if (entries.length === 0) return;
    if (encMode === "passphrase" && passphrase.length < 8) {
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
  };

  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    const entries = await extractDroppedFiles(e.dataTransfer);
    startUploadEntries(entries);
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

  const folderSegments = folder ? folder.split("/") : [];

  return (
    <div className="space-y-6">
      {/* Upload Dropzone Card */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle>Encrypted File &amp; Folder Upload</CardTitle>
              <CardDescription>
                Resumable 256 KiB chunks with CNSA 2.0 AES-256-GCM + HKDF-SHA384 encryption at rest
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" onClick={() => fileInputRef.current?.click()}>
                <UploadCloud className="h-4 w-4" /> Choose Files
              </Button>
              <Button variant="outline" size="sm" onClick={() => folderInputRef.current?.click()}>
                <FolderUp className="h-4 w-4" /> Upload Folder
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragOver(true);
            }}
            onDragLeave={() => setDragOver(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={cn(
              "flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors",
              dragOver
                ? "border-sky-500 bg-sky-500/10"
                : "border-border/80 bg-muted/20 hover:border-sky-500/50 hover:bg-muted/35"
            )}
          >
            <UploadCloud className="h-8 w-8 text-sky-500" />
            <p className="mt-2 text-sm font-medium">
              Drop files or entire folders here to upload{folder ? ` into /${folder}` : ""}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Supports pause/resume, multi-GB streaming, and nested directory hierarchies
            </p>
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
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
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
                placeholder="Optional description"
                value={uploadDesc}
                onChange={(e) => setUploadDesc(e.target.value)}
              />
            )}

            <div className="flex items-center justify-between rounded-md border px-3 py-2 md:col-span-2">
              <div className="text-xs">
                <p className="font-medium">Auto-replicate to paired LAN nodes</p>
                <p className="text-muted-foreground">Uses ML-KEM-1024 HPKE &amp; offline queue</p>
              </div>
              <Switch checked={autoReplicate} onCheckedChange={setAutoReplicate} />
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Unified Files & Folders Table */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5 text-sm">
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
              <div className="relative w-52">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
                <Input
                  placeholder="Search files..."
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
                    "rounded-md px-2.5 py-1 font-medium transition-colors",
                    scope === "mesh" ? "bg-background text-foreground shadow-sm" : "text-muted-foreground"
                  )}
                >
                  All Mesh
                </button>
                <button
                  type="button"
                  onClick={() => setScope("local")}
                  className={cn(
                    "rounded-md px-2.5 py-1 font-medium transition-colors",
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
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : files.length === 0 ? (
            <div className="py-12 text-center">
              <Folder className="mx-auto h-10 w-10 text-muted-foreground/50" />
              <p className="mt-3 text-sm font-medium">No files here yet</p>
              <p className="mt-1 text-xs text-muted-foreground">
                Drop a file or folder above—or pair another LAN node to browse its unified catalog.
              </p>
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>Encryption</TableHead>
                  <TableHead>Location</TableHead>
                  <TableHead className="hidden md:table-cell">Modified</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {files.map((f) => {
                  const selfId = selfNode?.node_id || "";
                  const reps = f.replicas && f.replicas.length > 0 ? f.replicas : f.origin_node_id ? [f.origin_node_id] : [];
                  const isLocal = !selfId || reps.includes(selfId);
                  const pushTargets = isLocal ? pairedPeers.filter((p) => !reps.includes(p.node_id)) : [];

                  return (
                    <TableRow key={f.id}>
                      <TableCell className="max-w-xs font-medium">
                        <div className="flex items-center gap-2.5">
                          <FileIcon className="h-4 w-4 shrink-0 text-sky-500" />
                          <div className="min-w-0">
                            <p className="truncate">{f.name}</p>
                            {f.folder_path && (
                              <button
                                type="button"
                                onClick={() => setFolder(f.folder_path || "")}
                                className="block truncate text-[11px] text-muted-foreground hover:text-sky-500 hover:underline"
                              >
                                /{f.folder_path}
                              </button>
                            )}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="whitespace-nowrap font-mono text-xs">{formatBytes(f.size)}</TableCell>
                      <TableCell>
                        <Badge variant={f.encryption_mode === "none" ? "secondary" : "default"}>
                          {f.encryption_mode !== "none" && <Lock className="h-3 w-3" />}
                          {f.encryption_mode}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <Badge variant={isLocal ? "success" : "outline"}>
                          {isLocal && reps.length > 1
                            ? `This Node +${reps.length - 1}`
                            : isLocal
                            ? "This Node"
                            : peerDisplayName(reps[0] || f.origin_node_id)}
                        </Badge>
                      </TableCell>
                      <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground md:table-cell">
                        {formatDateTime(f.updated_at)}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex items-center justify-end gap-1">
                          <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => handleDownload(f)} title="Download">
                            <Download className="h-4 w-4" />
                          </Button>
                          <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => setShareFile(f)} title="Share & Manifest">
                            <Share2 className="h-4 w-4" />
                          </Button>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button variant="ghost" size="icon" className="h-8 w-8">
                                <MoreHorizontal className="h-4 w-4" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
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
