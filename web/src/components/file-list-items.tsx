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
import { FolderKindIcon } from "@/components/folder-icon";
import { MiddleTruncate } from "@/components/middle-truncate";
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
import { formatFolderDisplay } from "@/lib/folder-labels";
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

function formatEncryptionMode(mode: string): string {
  switch (mode) {
    case "managed":
      return "Auto-Encrypted";
    case "passphrase":
      return "Passphrase-Locked";
    case "pqc":
      return "Quantum-Locked";
    case "none":
      return "Unencrypted";
    default:
      return mode;
  }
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
  triggerSize = "h-11 w-11 sm:h-8 sm:w-8",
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
          <MoreHorizontal className="h-4 w-4 sm:h-3.5 sm:w-3.5" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuItem onClick={() => onQuickLook(index)}>
          <Eye className="h-4 w-4 text-muted-foreground" /> Quick Look
        </DropdownMenuItem>
        {canStream && (
          <DropdownMenuItem onClick={() => onCopyStreamURL(file)}>
            <Play className="h-4 w-4 text-muted-foreground" /> Copy Video Link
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
            <DropdownMenuLabel>Send to Device</DropdownMenuLabel>
            <DropdownMenuItem onClick={() => onBroadcast(file)}>
              <Radio className="h-3.5 w-3.5 text-foreground" />
              <span className="font-medium">
                Send to All Devices{pushTargets.length > 1 ? ` (${pushTargets.length})` : ""}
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
            <HardDrive className="h-3.5 w-3.5 text-muted-foreground" /> Free Up Space Here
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
  const folderDisplay = file.folder_path ? formatFolderDisplay(file.folder_path) : null;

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
        "group gs-card-hover relative flex flex-col overflow-hidden rounded-xl border bg-background",
        isSelected
          ? "border-foreground ring-1 ring-foreground/20"
          : "border-border/80"
      )}
    >
      <div className="relative">
        <button
          type="button"
          onClick={() => onQuickLook(index)}
          className={cn(
            "block w-full text-left transition-transform duration-150 ease-out-quint active:scale-[0.99] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
            privacyMode && "select-none blur-md"
          )}
          title={privacyMode ? undefined : file.name}
        >
          <FileThumbnail file={file} isLocal={isLocal} />
        </button>
        {/* 44x44px touch-friendly hit area around checkbox on mobile; fades in on fine-pointer hover/focus or when selected */}
        <label
          className={cn(
            "absolute left-0.5 top-0.5 flex h-11 w-11 cursor-pointer items-center justify-center rounded-lg transition-opacity duration-150 sm:left-1 sm:top-1 sm:h-9 sm:w-9",
            isSelected
              ? "opacity-100"
              : "opacity-100 [@media(hover:hover)_and_(pointer:fine)]:opacity-0 [@media(hover:hover)_and_(pointer:fine)]:group-hover:opacity-100 [@media(hover:hover)_and_(pointer:fine)]:group-focus-within:opacity-100"
          )}
        >
          <span className="flex h-6 w-6 items-center justify-center rounded-md border border-border/80 bg-background/90 backdrop-blur-sm">
            <input
              type="checkbox"
              aria-label={`Select ${file.name}`}
              checked={isSelected}
              onChange={() => onToggleSelect(file.id)}
              className="h-4 w-4 rounded border-input accent-foreground sm:h-3.5 sm:w-3.5"
            />
          </span>
        </label>
      </div>

      <div className="flex items-start justify-between gap-1.5 p-2.5">
        <div className="min-w-0 flex-1">
          <button
            type="button"
            onClick={() => onQuickLook(index)}
            title={privacyMode ? undefined : file.name}
            className={cn(
              "block w-full max-w-full text-left text-xs font-medium text-foreground underline-offset-4 transition-transform duration-150 ease-out-quint hover:underline active:scale-[0.98]",
              privacyMode && "select-none blur-[5px]"
            )}
          >
            <MiddleTruncate text={file.name} tailLength={10} />
          </button>
          <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground tabular-nums">
            {formatBytes(file.size)}
          </p>
          {folderDisplay?.label && (
            <button
              type="button"
              onClick={() => onSelectFolder(file.folder_path || "")}
              title={privacyMode ? undefined : folderDisplay.label}
              className={cn(
                "mt-1 inline-flex max-w-full items-center gap-1 text-[11px] text-muted-foreground transition-colors hover:text-foreground",
                privacyMode && "select-none blur-[4px]"
              )}
            >
              <FolderKindIcon kind={folderDisplay.kind} className="opacity-75" />
              <span className="truncate">{folderDisplay.label}</span>
            </button>
          )}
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
          triggerSize="-mr-2 -mt-1.5 h-11 w-11 sm:mr-0 sm:mt-0 sm:h-7 sm:w-7"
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
  const folderDisplay = file.folder_path ? formatFolderDisplay(file.folder_path) : null;
  const locationLabel =
    isLocal && reps.length > 1
      ? `This Device +${reps.length - 1}`
      : isLocal
      ? "This Device"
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
      <TableCell className="w-11 p-0 pl-1 sm:w-10 sm:pl-2">
        <label className="flex h-11 w-11 cursor-pointer items-center justify-center sm:h-8 sm:w-8">
          <input
            type="checkbox"
            aria-label={`Select ${file.name}`}
            checked={isSelected}
            onChange={() => onToggleSelect(file.id)}
            className="h-4 w-4 rounded border-input accent-foreground sm:h-3.5 sm:w-3.5"
          />
        </label>
      </TableCell>
      <TableCell className="w-full max-w-0 py-2.5 pl-1 pr-2 sm:py-3 sm:pl-2 sm:pr-4">
        <div className="flex min-w-0 items-center gap-2 sm:gap-3">
          <FileTypeIcon file={file} />
          <div className="min-w-0 flex-1">
            <button
              type="button"
              onClick={() => onQuickLook(index)}
              className="flex w-full max-w-full items-center gap-1.5 text-left text-sm font-medium text-foreground underline-offset-4 transition-transform duration-150 ease-out-quint hover:underline active:scale-[0.98]"
              title={privacyMode ? undefined : file.name}
            >
              <MiddleTruncate
                text={file.name}
                tailLength={14}
                className={cn(privacyMode && "select-none blur-[5px]")}
              />
              {(file.version || 1) > 1 && (
                <span className="shrink-0 rounded border border-border bg-secondary/70 px-1 py-0 font-mono text-[10px] font-normal text-muted-foreground">
                  v{file.version}
                </span>
              )}
            </button>
            <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground">
              {folderDisplay?.label && (
                <button
                  type="button"
                  onClick={() => onSelectFolder(file.folder_path || "")}
                  className={cn(
                    "inline-flex max-w-[200px] items-center gap-1 transition-colors hover:text-foreground hover:underline sm:max-w-[280px]",
                    privacyMode && "select-none blur-[4px]"
                  )}
                  title={privacyMode ? undefined : folderDisplay.label}
                >
                  <FolderKindIcon kind={folderDisplay.kind} className="opacity-75" />
                  <span className="truncate">{folderDisplay.label}</span>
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
      <TableCell className="hidden whitespace-nowrap md:table-cell">
        <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
          {file.encryption_mode !== "none" && <Lock className="h-3 w-3 shrink-0" />}
          <span>{formatEncryptionMode(file.encryption_mode)}</span>
        </span>
      </TableCell>
      <TableCell className="hidden max-w-[140px] whitespace-nowrap sm:table-cell">
        <span
          className={cn(
            "block truncate font-mono text-xs",
            isLocal ? "text-foreground/80" : "text-muted-foreground"
          )}
        >
          {locationLabel}
        </span>
      </TableCell>
      <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground tabular-nums lg:table-cell">
        {formatDateTime(file.updated_at)}
      </TableCell>
      <TableCell className="w-12 whitespace-nowrap p-0 pr-1 text-right sm:w-auto sm:p-4">
        <div className="inline-flex items-center justify-end gap-0.5">
          <div className="hidden items-center gap-0.5 transition-[opacity,transform] duration-150 ease-out-quint motion-reduce:transform-none sm:inline-flex [@media(hover:hover)_and_(pointer:fine)]:translate-x-1 [@media(hover:hover)_and_(pointer:fine)]:opacity-0 [@media(hover:hover)_and_(pointer:fine)]:group-hover:translate-x-0 [@media(hover:hover)_and_(pointer:fine)]:group-hover:opacity-100 [@media(hover:hover)_and_(pointer:fine)]:group-focus-within:translate-x-0 [@media(hover:hover)_and_(pointer:fine)]:group-focus-within:opacity-100">
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 text-muted-foreground hover:text-foreground"
              onClick={() => onQuickLook(index)}
              title="Quick Look"
              aria-label={`Quick Look ${file.name}`}
            >
              <Eye className="gs-nudge-scale h-3.5 w-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 text-muted-foreground hover:text-foreground"
              onClick={() => onDownload(file)}
              title="Download"
              aria-label={`Download ${file.name}`}
            >
              <Download className="gs-nudge-down h-3.5 w-3.5" />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8 text-muted-foreground hover:text-foreground"
              onClick={() => onShare(file)}
              title="Share & QR"
              aria-label={`Share ${file.name}`}
            >
              <Share2 className="gs-nudge-diag h-3.5 w-3.5" />
            </Button>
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
            triggerSize="h-11 w-11 sm:h-8 sm:w-8"
          />
        </div>
      </TableCell>
    </TableRow>
  );
});
