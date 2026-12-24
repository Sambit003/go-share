"use client";

import * as React from "react";
import {
  Download,
  Eye,
  File as FileIcon,
  FileAudio,
  FileCode,
  FileImage,
  FileVideo,
  HardDrive,
  History,
  Lock,
  MoreHorizontal,
  Pencil,
  Play,
  Radio,
  Send,
  Share2,
  Trash2,
} from "lucide-react";
import { FileThumbnail } from "@/components/file-thumbnail";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { TableCell, TableRow } from "@/components/ui/table";
import type { FileRecord, NodeInfo } from "@/lib/api";
import { detectPreviewKind } from "@/lib/preview";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

export function FileTypeIcon({ file }: { file: FileRecord }) {
  const kind = detectPreviewKind(file);
  const cls = "h-4 w-4 shrink-0 text-muted-foreground";
  if (kind === "image") return <FileImage className={cls} />;
  if (kind === "video") return <FileVideo className={cls} />;
  if (kind === "audio") return <FileAudio className={cls} />;
  if (kind === "text") return <FileCode className={cls} />;
  return <FileIcon className={cls} />;
}

export interface FileItemCallbacks {
  onQuickLook: (index: number) => void;
  onToggleSelect: (id: string) => void;
  onDownload: (f: FileRecord) => void;
  onShare: (f: FileRecord) => void;
  onCopyStreamURL: (f: FileRecord) => void;
  onBroadcast: (f: FileRecord) => void;
  onPush: (f: FileRecord, targetNodeId: string) => void;
  onRenameOpen: (f: FileRecord) => void;
  onVersionsOpen: (f: FileRecord) => void;
  onEvictLocal: (f: FileRecord) => void;
  onMoveToTrash: (f: FileRecord) => void;
  onSelectFolder: (folder: string) => void;
}

interface FileItemProps extends FileItemCallbacks {
  file: FileRecord;
  index: number;
  selfId: string;
  pairedPeers: NodeInfo[];
  isSelected: boolean;
  privacyMode?: boolean;
  peerDisplayName: (nodeId?: string) => string;
}

function FileRowMenu({
  file,
  index,
  canStream,
  isLocal,
  hasRemoteCopy,
  pushTargets,
  onQuickLook,
  onCopyStreamURL,
  onDownload,
  onShare,
  onBroadcast,
  onPush,
  onRenameOpen,
  onVersionsOpen,
  onEvictLocal,
  onMoveToTrash,
  triggerSize = "h-8 w-8",
}: {
  file: FileRecord;
  index: number;
  canStream: boolean;
  isLocal: boolean;
  hasRemoteCopy: boolean;
  pushTargets: NodeInfo[];
  onQuickLook: (index: number) => void;
  onCopyStreamURL: (f: FileRecord) => void;
  onDownload: (f: FileRecord) => void;
  onShare: (f: FileRecord) => void;
  onBroadcast: (f: FileRecord) => void;
  onPush: (f: FileRecord, targetNodeId: string) => void;
  onRenameOpen: (f: FileRecord) => void;
  onVersionsOpen: (f: FileRecord) => void;
  onEvictLocal: (f: FileRecord) => void;
  onMoveToTrash: (f: FileRecord) => void;
  triggerSize?: string;
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className={cn(triggerSize, "shrink-0 text-muted-foreground hover:text-foreground")}
          aria-label={`More actions for ${file.name}`}
        >
          <MoreHorizontal className="h-3.5 w-3.5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onClick={() => onQuickLook(index)}>
          <Eye className="h-4 w-4 text-muted-foreground" /> Quick Look
        </DropdownMenuItem>
        {canStream && (
          <DropdownMenuItem onClick={() => onCopyStreamURL(file)}>
            <Play className="h-4 w-4 text-muted-foreground" /> Copy Stream URL (VLC)
          </DropdownMenuItem>
        )}
        <DropdownMenuItem onClick={() => onDownload(file)}>
          <Download className="h-4 w-4 text-muted-foreground" /> Download
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => onShare(file)}>
          <Share2 className="h-4 w-4 text-muted-foreground" /> Share &amp; QR
        </DropdownMenuItem>
        {pushTargets.length > 0 && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuLabel>Push to Peer</DropdownMenuLabel>
            <DropdownMenuItem onClick={() => onBroadcast(file)}>
              <Radio className="h-3.5 w-3.5 text-foreground" />
              <span className="font-medium">
                Broadcast to All{pushTargets.length > 1 ? ` (${pushTargets.length})` : ""}
              </span>
            </DropdownMenuItem>
            {pushTargets.map((p) => (
              <DropdownMenuItem key={p.node_id} onClick={() => onPush(file, p.node_id)}>
                <Send className="h-3.5 w-3.5 text-muted-foreground" />
                {p.name || p.hostname}
              </DropdownMenuItem>
            ))}
          </>
        )}
        <DropdownMenuSeparator />
        <DropdownMenuItem onClick={() => onRenameOpen(file)}>
          <Pencil className="h-3.5 w-3.5 text-muted-foreground" /> Rename
        </DropdownMenuItem>
        <DropdownMenuItem onClick={() => onVersionsOpen(file)}>
          <History className="h-3.5 w-3.5 text-muted-foreground" /> Version History
          {(file.version || 1) > 1 && (
            <span className="ml-auto font-mono text-[10px] text-muted-foreground">v{file.version}</span>
          )}
        </DropdownMenuItem>
        {isLocal && hasRemoteCopy && (
          <DropdownMenuItem onClick={() => onEvictLocal(file)}>
            <HardDrive className="h-3.5 w-3.5 text-muted-foreground" /> Evict Local Copy
          </DropdownMenuItem>
        )}
        <DropdownMenuItem className="text-destructive focus:text-destructive" onClick={() => onMoveToTrash(file)}>
          <Trash2 className="h-3.5 w-3.5" /> Move to Trash
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export const FileGridCard = React.memo(function FileGridCard({
  file,
  index,
  selfId,
  pairedPeers,
  isSelected,
  privacyMode,
  onQuickLook,
  onToggleSelect,
  onDownload,
  onShare,
  onCopyStreamURL,
  onBroadcast,
  onPush,
  onRenameOpen,
  onVersionsOpen,
  onEvictLocal,
  onMoveToTrash,
}: FileItemProps) {
  const reps = file.replicas && file.replicas.length > 0 ? file.replicas : file.origin_node_id ? [file.origin_node_id] : [];
  const isLocal = !selfId || reps.includes(selfId);
  const hasRemoteCopy = Boolean(selfId && reps.some((r) => r !== selfId));
  const pushTargets = React.useMemo(
    () => (isLocal ? pairedPeers.filter((p) => !reps.includes(p.node_id)) : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [isLocal, pairedPeers, file.id, file.replicas, file.origin_node_id]
  );
  const kind = detectPreviewKind(file);
  const canStream =
    (kind === "video" || kind === "audio") && (file.encryption_mode === "managed" || file.encryption_mode === "none");

  return (
    <div
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData("application/x-goshare-file-id", file.id);
        e.dataTransfer.setData("application/x-goshare-file-name", file.name);
        e.dataTransfer.effectAllowed = "copy";
      }}
      data-state={isSelected ? "selected" : undefined}
      className={cn(
        "group relative flex flex-col overflow-hidden rounded-xl border bg-background transition-[border-color,box-shadow] duration-150 ease-out-quint",
        isSelected ? "border-foreground ring-1 ring-foreground/20" : "border-border/80 hover:border-foreground/35"
      )}
    >
      <div className="relative">
        <button
          type="button"
          onClick={() => onQuickLook(index)}
          className={cn(
            "block w-full text-left transition-transform duration-150 ease-out-quint active:scale-[0.99]",
            privacyMode && "select-none blur-md"
          )}
          title="Quick Look preview"
        >
          <FileThumbnail file={file} isLocal={isLocal} />
        </button>
        {/* 36x36 visual / 44px touch-friendly hit area around checkbox */}
        <label className="absolute left-1 top-1 flex h-9 w-9 cursor-pointer items-center justify-center rounded-lg">
          <span className="flex h-6 w-6 items-center justify-center rounded-md bg-background/85 shadow-sm backdrop-blur-sm">
            <input
              type="checkbox"
              aria-label={`Select ${file.name}`}
              checked={isSelected}
              onChange={() => onToggleSelect(file.id)}
              className="h-3.5 w-3.5 rounded border-input accent-foreground"
            />
          </span>
        </label>
      </div>

      <div className="flex items-start justify-between gap-2 p-2.5">
        <div className="min-w-0 flex-1">
          <button
            type="button"
            onClick={() => onQuickLook(index)}
            className={cn(
              "block max-w-full truncate text-left text-xs font-medium text-foreground underline-offset-4 transition-transform duration-150 ease-out-quint hover:underline active:scale-[0.98]",
              privacyMode && "select-none blur-[5px]"
            )}
          >
            {file.name}
          </button>
          <p className="mt-0.5 flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground tabular-nums">
            <span className="truncate">{formatBytes(file.size)}</span>
            <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", isLocal ? "bg-emerald-500" : "bg-muted-foreground/50")} />
          </p>
        </div>
        <FileRowMenu
          file={file}
          index={index}
          canStream={canStream}
          isLocal={isLocal}
          hasRemoteCopy={hasRemoteCopy}
          pushTargets={pushTargets}
          onQuickLook={onQuickLook}
          onCopyStreamURL={onCopyStreamURL}
          onDownload={onDownload}
          onShare={onShare}
          onBroadcast={onBroadcast}
          onPush={onPush}
          onRenameOpen={onRenameOpen}
          onVersionsOpen={onVersionsOpen}
          onEvictLocal={onEvictLocal}
          onMoveToTrash={onMoveToTrash}
          triggerSize="h-7 w-7"
        />
      </div>
    </div>
  );
});

export const FileTableRow = React.memo(function FileTableRow({
  file,
  index,
  selfId,
  pairedPeers,
  isSelected,
  privacyMode,
  peerDisplayName,
  onQuickLook,
  onToggleSelect,
  onDownload,
  onShare,
  onCopyStreamURL,
  onBroadcast,
  onPush,
  onRenameOpen,
  onVersionsOpen,
  onEvictLocal,
  onMoveToTrash,
  onSelectFolder,
}: FileItemProps) {
  const reps = file.replicas && file.replicas.length > 0 ? file.replicas : file.origin_node_id ? [file.origin_node_id] : [];
  const isLocal = !selfId || reps.includes(selfId);
  const hasRemoteCopy = Boolean(selfId && reps.some((r) => r !== selfId));
  const pushTargets = React.useMemo(
    () => (isLocal ? pairedPeers.filter((p) => !reps.includes(p.node_id)) : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [isLocal, pairedPeers, file.id, file.replicas, file.origin_node_id]
  );
  const kind = detectPreviewKind(file);
  const canStream =
    (kind === "video" || kind === "audio") && (file.encryption_mode === "managed" || file.encryption_mode === "none");
  const locationLabel =
    isLocal && reps.length > 1
      ? `This Node +${reps.length - 1}`
      : isLocal
      ? "This Node"
      : peerDisplayName(reps[0] || file.origin_node_id);

  return (
    <TableRow
      draggable
      onDragStart={(e) => {
        e.dataTransfer.setData("application/x-goshare-file-id", file.id);
        e.dataTransfer.setData("application/x-goshare-file-name", file.name);
        e.dataTransfer.effectAllowed = "copy";
      }}
      data-state={isSelected ? "selected" : undefined}
      className="group border-border/50"
    >
      <TableCell className="w-9 pr-0">
        <input
          type="checkbox"
          aria-label={`Select ${file.name}`}
          checked={isSelected}
          onChange={() => onToggleSelect(file.id)}
          className="h-3.5 w-3.5 rounded border-input accent-foreground"
        />
      </TableCell>
      <TableCell className="max-w-[160px] py-3 sm:max-w-[260px] md:max-w-xs">
        <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
          <FileTypeIcon file={file} />
          <div className="min-w-0 flex-1">
            <button
              type="button"
              onClick={() => onQuickLook(index)}
              className="flex max-w-full items-center gap-1.5 text-left text-sm font-medium text-foreground underline-offset-4 transition-transform duration-150 ease-out-quint hover:underline active:scale-[0.98]"
              title="Quick Look preview"
            >
              <span className={cn("min-w-0 truncate", privacyMode && "select-none blur-[5px]")}>{file.name}</span>
              {(file.version || 1) > 1 && (
                <span className="shrink-0 rounded border border-border bg-secondary/70 px-1 py-0 font-mono text-[10px] font-normal text-muted-foreground">
                  v{file.version}
                </span>
              )}
            </button>
            <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground">
              {file.folder_path && (
                <button
                  type="button"
                  onClick={() => onSelectFolder(file.folder_path || "")}
                  className={cn("max-w-[120px] truncate hover:text-foreground hover:underline", privacyMode && "select-none blur-[4px]")}
                >
                  /{file.folder_path}
                </button>
              )}
              <span className="shrink-0 font-mono tabular-nums sm:hidden">{formatBytes(file.size)}</span>
              <span className="max-w-[100px] truncate sm:hidden">{locationLabel}</span>
            </div>
          </div>
        </div>
      </TableCell>
      <TableCell className="hidden whitespace-nowrap font-mono text-xs text-muted-foreground tabular-nums sm:table-cell">
        {formatBytes(file.size)}
      </TableCell>
      <TableCell className="hidden md:table-cell">
        <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
          {file.encryption_mode !== "none" && <Lock className="h-3 w-3 shrink-0" />}
          <span className="capitalize">{file.encryption_mode}</span>
        </span>
      </TableCell>
      <TableCell className="hidden max-w-[140px] sm:table-cell">
        <span className="inline-flex max-w-full items-center gap-1.5 text-xs text-muted-foreground">
          <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", isLocal ? "bg-emerald-500" : "bg-muted-foreground/50")} />
          <span className="truncate">{locationLabel}</span>
        </span>
      </TableCell>
      <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground tabular-nums lg:table-cell">
        {formatDateTime(file.updated_at)}
      </TableCell>
      <TableCell className="whitespace-nowrap text-right">
        <div className="inline-flex items-center justify-end gap-0.5 opacity-100 transition-opacity duration-150 [@media(hover:hover)]:opacity-80 [@media(hover:hover)]:group-hover:opacity-100">
          <Button
            variant="ghost"
            size="icon"
            className="hidden h-8 w-8 text-muted-foreground hover:text-foreground sm:inline-flex"
            onClick={() => onQuickLook(index)}
            title="Quick Look"
            aria-label={`Quick Look ${file.name}`}
          >
            <Eye className="h-3.5 w-3.5" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 text-muted-foreground hover:text-foreground"
            onClick={() => onDownload(file)}
            title="Download"
            aria-label={`Download ${file.name}`}
          >
            <Download className="h-3.5 w-3.5" />
          </Button>
          <Button
            variant="ghost"
            size="icon"
            className="h-8 w-8 text-muted-foreground hover:text-foreground"
            onClick={() => onShare(file)}
            title="Share & QR"
            aria-label={`Share ${file.name}`}
          >
            <Share2 className="h-3.5 w-3.5" />
          </Button>
          <FileRowMenu
            file={file}
            index={index}
            canStream={canStream}
            isLocal={isLocal}
            hasRemoteCopy={hasRemoteCopy}
            pushTargets={pushTargets}
            onQuickLook={onQuickLook}
            onCopyStreamURL={onCopyStreamURL}
            onDownload={onDownload}
            onShare={onShare}
            onBroadcast={onBroadcast}
            onPush={onPush}
            onRenameOpen={onRenameOpen}
            onVersionsOpen={onVersionsOpen}
            onEvictLocal={onEvictLocal}
            onMoveToTrash={onMoveToTrash}
          />
        </div>
      </TableCell>
    </TableRow>
  );
});
