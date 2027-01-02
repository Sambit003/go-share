"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  Check,
  Clipboard,
  Laptop,
  Loader2,
  LogOut,
  Pencil,
  Plus,
  Send,
  Smartphone,
  Tablet,
  UploadCloud,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { useDevices, useSecurityUX } from "@/components/providers";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { api, ConnectedDevice } from "@/lib/api";
import {
  MAX_DEVICE_LABEL_LENGTH,
  sanitizeDeviceLabel,
  setCustomDeviceName,
} from "@/lib/device-identity";
import { getDeviceDisplayMeta, getDeviceKind } from "@/lib/devices";
import { extractDroppedFiles, runResumableUpload } from "@/lib/uploader";
import { cn } from "@/lib/utils";

interface CardTransferState {
  percent: number;
  label: string;
  done?: boolean;
}

function DeviceGlyph({
  device,
  className = "h-4 w-4",
}: {
  device: ConnectedDevice;
  className?: string;
}) {
  const kind = getDeviceKind(device);
  if (kind === "phone") return <Smartphone className={className} />;
  if (kind === "tablet") return <Tablet className={className} />;
  return <Laptop className={className} />;
}

function isSupportedDrag(e: React.DragEvent): boolean {
  const types = Array.from(e.dataTransfer?.types || []);
  return types.includes("Files") || types.includes("application/x-goshare-file-id");
}

/**
 * Windows Phone Link-style Connected Phone Card(s) for the desktop sidebar.
 * Renders the quiet "Connect Phone" CTA when 0 other devices are live, and
 * morphs into interactive Obsidian/Graphite device cards with direct drag-drop
 * file beaming and 1-click quick actions as soon as a phone connects.
 */
export function SidebarPhoneSection({
  onConnectPhone,
}: {
  onConnectPhone: () => void;
}) {
  const { otherDevices, selfDeviceId, refreshConnectedDevices, patchConnectedDevice } = useDevices();
  const { privacyMode } = useSecurityUX();
  const router = useRouter();

  const [dragOverId, setDragOverId] = React.useState<string | null>(null);
  const [transfers, setTransfers] = React.useState<Record<string, CardTransferState>>({});
  const [revokingId, setRevokingId] = React.useState<string | null>(null);
  const [editingId, setEditingId] = React.useState<string | null>(null);
  const [draftName, setDraftName] = React.useState<string>("");
  const [renamingId, setRenamingId] = React.useState<string | null>(null);

  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const targetDeviceRef = React.useRef<ConnectedDevice | null>(null);
  const clearTimersRef = React.useRef<Record<string, number>>({});

  React.useEffect(() => {
    const timers = clearTimersRef.current;
    return () => {
      for (const timer of Object.values(timers)) {
        window.clearTimeout(timer);
      }
    };
  }, []);

  const scheduleTransferClear = React.useCallback((devId: string, delayMs: number) => {
    if (clearTimersRef.current[devId]) {
      window.clearTimeout(clearTimersRef.current[devId]);
    }
    clearTimersRef.current[devId] = window.setTimeout(() => {
      delete clearTimersRef.current[devId];
      setTransfers((prev) => {
        if (!prev[devId]) return prev;
        const next = { ...prev };
        delete next[devId];
        return next;
      });
    }, delayMs);
  }, []);

  const beamVaultFileToDevice = React.useCallback(
    async (dev: ConnectedDevice, fileId: string, fileName: string) => {
      const devId = dev.device_id || dev.id || "";
      if (!devId) return;
      const targetLabel = privacyMode ? "device" : getDeviceDisplayMeta(dev).title;
      const fileLabel = privacyMode ? "file" : `"${fileName}"`;

      if (clearTimersRef.current[devId]) {
        window.clearTimeout(clearTimersRef.current[devId]);
        delete clearTimersRef.current[devId];
      }
      setTransfers((prev) => ({
        ...prev,
        [devId]: { percent: 45, label: fileName },
      }));
      const toastId = toast.loading(`Sending ${fileLabel} to ${targetLabel}…`);
      try {
        await api.beamFileToDevice(devId, fileId);
        setTransfers((prev) => ({
          ...prev,
          [devId]: { percent: 100, label: "Sent", done: true },
        }));
        toast.success(`Sent ${fileLabel} to ${targetLabel}`, { id: toastId });
        scheduleTransferClear(devId, 1600);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : `Could not send to ${targetLabel}`, {
          id: toastId,
        });
        scheduleTransferClear(devId, 300);
      }
    },
    [privacyMode, scheduleTransferClear]
  );

  const uploadAndBeamFiles = React.useCallback(
    async (dev: ConnectedDevice, files: File[]) => {
      const devId = dev.device_id || dev.id || "";
      if (!devId || files.length === 0) return;

      const targetLabel = privacyMode ? "device" : getDeviceDisplayMeta(dev).title;
      const totalBytes = files.reduce((acc, f) => acc + Math.max(f.size, 1), 0);
      let completedBytes = 0;

      if (clearTimersRef.current[devId]) {
        window.clearTimeout(clearTimersRef.current[devId]);
        delete clearTimersRef.current[devId];
      }
      setTransfers((prev) => ({
        ...prev,
        [devId]: {
          percent: 6,
          label: files.length === 1 ? files[0].name : `${files.length} files`,
        },
      }));

      const toastId = toast.loading(
        `Sending ${files.length === 1 && !privacyMode ? `"${files[0].name}"` : `${files.length} file${files.length === 1 ? "" : "s"}`} to ${targetLabel}…`
      );

      let sent = 0;
      try {
        for (const file of files) {
          setTransfers((prev) => ({
            ...prev,
            [devId]: {
              percent: Math.max(6, Math.min(92, (completedBytes / totalBytes) * 92)),
              label: file.name,
            },
          }));
          const uploaded = await runResumableUpload(
            {
              clientId: `sidebar-beam-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
              file,
              fileName: file.name,
              folderPath: "Sent to Devices",
              description: `Sent to ${dev.device_name || "Phone"}`,
              encryptionMode: "managed",
              passphrase: "",
              syncPolicy: "local",
              offset: 0,
              totalSize: file.size,
              speedBps: 0,
              status: "uploading",
            },
            () => false,
            () => false,
            (patch) => {
              if (typeof patch.offset === "number") {
                const pct = Math.max(
                  6,
                  Math.min(95, ((completedBytes + patch.offset) / totalBytes) * 95)
                );
                setTransfers((prev) => ({
                  ...prev,
                  [devId]: { percent: pct, label: file.name },
                }));
              }
            }
          );
          completedBytes += Math.max(file.size, 1);
          if (!uploaded?.id) continue;
          await api.beamFileToDevice(devId, uploaded.id);
          sent += 1;
        }

        if (sent > 0) {
          setTransfers((prev) => ({
            ...prev,
            [devId]: {
              percent: 100,
              label: sent === 1 ? "Sent to phone" : `Sent ${sent} files`,
              done: true,
            },
          }));
          toast.success(
            sent === 1 && !privacyMode
              ? `Sent "${files[0].name}" to ${targetLabel}`
              : `Sent ${sent} file${sent === 1 ? "" : "s"} to ${targetLabel}`,
            { id: toastId }
          );
          scheduleTransferClear(devId, 1800);
        } else {
          toast.dismiss(toastId);
          scheduleTransferClear(devId, 200);
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : `Could not send file to ${targetLabel}`, {
          id: toastId,
        });
        scheduleTransferClear(devId, 300);
      }
    },
    [privacyMode, scheduleTransferClear]
  );

  const handlePickFiles = (dev: ConnectedDevice) => {
    targetDeviceRef.current = dev;
    fileInputRef.current?.click();
  };

  const handleDropOnCard = async (e: React.DragEvent, dev: ConnectedDevice) => {
    e.preventDefault();
    e.stopPropagation();
    e.nativeEvent.stopPropagation();
    setDragOverId(null);

    const vaultFileId = e.dataTransfer.getData("application/x-goshare-file-id");
    const vaultFileName = e.dataTransfer.getData("application/x-goshare-file-name") || "file";
    if (vaultFileId) {
      await beamVaultFileToDevice(dev, vaultFileId, vaultFileName);
      return;
    }

    if (e.dataTransfer) {
      const entries = await extractDroppedFiles(e.dataTransfer);
      if (entries.length > 0) {
        await uploadAndBeamFiles(
          dev,
          entries.map((entry) => entry.file)
        );
      }
    }
  };

  const handleSignOutDevice = async (dev: ConnectedDevice) => {
    const devId = dev.device_id || dev.id || "";
    if (!devId) return;
    setRevokingId(devId);
    const label = privacyMode ? "device" : getDeviceDisplayMeta(dev).title;
    try {
      await api.disconnectDevice(devId);
      toast.success(`Signed out ${label}`);
      await refreshConnectedDevices();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Could not sign out ${label}`);
    } finally {
      setRevokingId(null);
    }
  };

  const startRename = (dev: ConnectedDevice) => {
    const devId = dev.device_id || dev.id || "";
    if (!devId) return;
    setEditingId(devId);
    setDraftName(getDeviceDisplayMeta(dev).title);
  };

  const cancelRename = () => {
    setEditingId(null);
    setDraftName("");
  };

  const submitRename = async (e: React.FormEvent, dev: ConnectedDevice) => {
    e.preventDefault();
    const devId = dev.device_id || dev.id || "";
    if (!devId) return;
    const cleaned = sanitizeDeviceLabel(draftName);
    if (!cleaned) {
      toast.error("Enter a name for this device");
      return;
    }
    const currentTitle = getDeviceDisplayMeta(dev).title;
    if (cleaned === currentTitle) {
      cancelRename();
      return;
    }
    setRenamingId(devId);
    try {
      const updated = await api.renameDevice(devId, cleaned);
      patchConnectedDevice(
        updated?.device_id ? updated : { ...dev, device_id: devId, device_name: cleaned }
      );
      if (devId === selfDeviceId) {
        setCustomDeviceName(cleaned);
      }
      toast.success(privacyMode ? "Device renamed" : `Renamed to "${cleaned}"`);
      cancelRename();
      void refreshConnectedDevices();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not rename device");
    } finally {
      setRenamingId(null);
    }
  };

  if (otherDevices.length === 0) {
    return (
      <div className="pt-4" data-tour="connect-phone-desktop">
        <button
          type="button"
          onClick={onConnectPhone}
          className="group gs-interactive-card flex w-full items-center gap-2.5 rounded-lg border border-border/80 bg-card px-2.5 py-2 text-[13px] font-medium text-foreground hover:bg-secondary/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <Smartphone className="gs-nudge-scale h-4 w-4 text-muted-foreground group-hover:text-foreground" />
          <span>Connect Phone</span>
        </button>
      </div>
    );
  }

  return (
    <div className="pt-4" data-tour="connect-phone-desktop">
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          const picked = Array.from(e.target.files || []);
          const target = targetDeviceRef.current;
          e.target.value = "";
          targetDeviceRef.current = null;
          if (target && picked.length > 0) {
            void uploadAndBeamFiles(target, picked);
          }
        }}
      />

      <div className="mb-2 flex items-center justify-between px-1">
        <span className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
          {otherDevices.length === 1 ? "Connected Device" : "Connected Devices"}
        </span>
        <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
          {otherDevices.length}
        </span>
      </div>

      <div
        className={cn(
          "space-y-2",
          otherDevices.length > 2 && "-mx-0.5 -my-1 max-h-[240px] overflow-y-auto overscroll-contain px-0.5 py-1"
        )}
      >
        {otherDevices.map((dev) => {
          const devId = dev.device_id || dev.id || "";
          const display = getDeviceDisplayMeta(dev);
          const isEditing = editingId === devId;
          const isRenaming = renamingId === devId;
          const isDragOver = dragOverId === devId;
          const transfer = transfers[devId];
          const isBusy = Boolean(transfer && !transfer.done) || revokingId === devId || isRenaming;

          return (
            <div
              key={devId}
              data-device-drop-target="true"
              data-drag-over={isDragOver ? "true" : undefined}
              onDragEnter={(e) => {
                if (!isSupportedDrag(e)) return;
                e.preventDefault();
                e.stopPropagation();
                if (dragOverId !== devId) setDragOverId(devId);
              }}
              onDragOver={(e) => {
                if (!isSupportedDrag(e)) return;
                e.preventDefault();
                e.stopPropagation();
                e.dataTransfer.dropEffect = "copy";
                if (dragOverId !== devId) setDragOverId(devId);
              }}
              onDragLeave={(e) => {
                if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
                  if (dragOverId === devId) setDragOverId(null);
                }
              }}
              onDrop={(e) => void handleDropOnCard(e, dev)}
              className={cn(
                "gs-bar-enter gs-card-hover relative overflow-hidden rounded-xl border bg-card p-2.5",
                isDragOver
                  ? "border-signal bg-signal/10 ring-1 ring-signal/40"
                  : "border-border/80"
              )}
            >
              {/* Identity Row: Icon + Name + Model + Inline Rename */}
              <div className="flex items-start gap-2.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border/70 bg-secondary/70 text-foreground">
                  <DeviceGlyph device={dev} className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1">
                  {isEditing ? (
                    <form
                      onSubmit={(e) => void submitRename(e, dev)}
                      className="flex items-center gap-1"
                    >
                      <input
                        type="text"
                        autoFocus
                        maxLength={MAX_DEVICE_LABEL_LENGTH}
                        enterKeyHint="done"
                        disabled={isRenaming}
                        aria-label="Device name"
                        placeholder="e.g. Sambit's Phone"
                        value={draftName}
                        onChange={(e) => setDraftName(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            e.preventDefault();
                            cancelRename();
                          }
                        }}
                        className="h-7 min-w-0 flex-1 rounded-md border border-border bg-background px-2 text-base font-medium text-foreground outline-none transition-[border-color] duration-150 focus:border-foreground/40 sm:text-xs"
                      />
                      <button
                        type="submit"
                        disabled={isRenaming || !draftName.trim()}
                        aria-label="Save device name"
                        className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-signal text-signal-foreground transition-[opacity,transform] duration-150 ease-out-quint hover:bg-signal/90 active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50"
                      >
                        {isRenaming ? (
                          <Loader2 className="h-3 w-3 animate-spin motion-reduce:animate-none" />
                        ) : (
                          <Check className="h-3.5 w-3.5" />
                        )}
                      </button>
                      <button
                        type="button"
                        disabled={isRenaming}
                        aria-label="Cancel rename"
                        onClick={cancelRename}
                        className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/70 bg-background text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.97]"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </form>
                  ) : (
                    <div className="flex items-start justify-between gap-1">
                      <div className="min-w-0 flex-1">
                        <p
                          className={cn(
                            "truncate text-xs font-semibold leading-tight text-foreground",
                            privacyMode && "select-none blur-[4px]"
                          )}
                          title={privacyMode ? undefined : display.title}
                        >
                          {display.title}
                        </p>
                        <p className="mt-0.5 flex items-center gap-1 truncate font-mono text-[10px] leading-tight text-muted-foreground">
                          <span
                            className={cn(
                              "truncate text-foreground/80",
                              privacyMode && "select-none blur-[4px]"
                            )}
                            title={privacyMode ? undefined : display.subtitle}
                          >
                            {display.subtitle}
                          </span>
                          <span aria-hidden="true">·</span>
                          {dev.ip ? (
                            <span
                              className={cn("shrink-0", privacyMode && "select-none blur-[4px]")}
                              title={privacyMode ? undefined : dev.ip}
                            >
                              {dev.ip}
                            </span>
                          ) : (
                            <span className="shrink-0">Connected</span>
                          )}
                        </p>
                      </div>
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => startRename(dev)}
                            aria-label={privacyMode ? "Rename device" : `Rename ${display.title}`}
                            className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-muted-foreground/70 transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.95] disabled:pointer-events-none disabled:opacity-40"
                          >
                            <Pencil className="h-3 w-3" />
                          </button>
                        </TooltipTrigger>
                        <TooltipContent side="top">Rename device</TooltipContent>
                      </Tooltip>
                    </div>
                  )}
                </div>
              </div>

              {/* Inline Beaming Progress Bar */}
              {transfer && (
                <div className="mt-2 space-y-1">
                  <div className="flex items-center justify-between gap-1.5 text-[10px]">
                    <span
                      className={cn(
                        "flex min-w-0 items-center gap-1 truncate font-medium",
                        transfer.done
                          ? "text-signal-ink"
                          : "text-muted-foreground"
                      )}
                    >
                      {transfer.done ? (
                        <Check className="gs-check-pop h-3 w-3 shrink-0 text-signal-ink" />
                      ) : (
                        <Loader2 className="h-3 w-3 shrink-0 animate-spin text-signal-ink motion-reduce:animate-none" />
                      )}
                      <span className={cn("truncate", privacyMode && !transfer.done && "blur-[4px]")}>
                        {transfer.label}
                      </span>
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                      {Math.round(transfer.percent)}%
                    </span>
                  </div>
                  <div className="h-1 w-full overflow-hidden rounded-full bg-secondary">
                    <div
                      className="h-full w-full origin-left bg-signal transition-transform duration-150 ease-out"
                      style={{
                        transform: `scaleX(${Math.max(0.04, Math.min(1, transfer.percent / 100))})`,
                      }}
                    />
                  </div>
                </div>
              )}

              {/* Compact 1-Click Quick Actions Strip */}
              <div className="mt-2.5 flex items-center gap-1 border-t border-border/50 pt-2">
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={() => handlePickFiles(dev)}
                  className="group inline-flex h-7 min-w-0 flex-1 items-center justify-center gap-1.5 rounded-md bg-secondary/80 px-2 text-[11px] font-medium text-foreground transition-[background-color,transform] duration-150 ease-out-quint hover:bg-secondary active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50"
                >
                  <Send className="gs-nudge-diag h-3 w-3 shrink-0 text-muted-foreground group-hover:text-foreground" />
                  <span className="truncate">
                    {transfer && !transfer.done ? "Sending…" : "Send File"}
                  </span>
                </button>

                <Tooltip>
                  <TooltipTrigger asChild>
                    <button
                      type="button"
                      onClick={() => router.push("/clipboard")}
                      aria-label="Open Clipboard"
                      className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/70 bg-background/50 text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.97]"
                    >
                      <Clipboard className="h-3.5 w-3.5" />
                    </button>
                  </TooltipTrigger>
                  <TooltipContent side="top">Clipboard</TooltipContent>
                </Tooltip>

                <span className="mx-0.5 h-4 w-px shrink-0 bg-border/70" aria-hidden="true" />

                <Tooltip>
                  <TooltipTrigger asChild>
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => void handleSignOutDevice(dev)}
                      aria-label={privacyMode ? "Sign out device" : `Sign out ${display.title}`}
                      className={cn(
                        "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-destructive/10 hover:text-destructive active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50",
                        revokingId === devId && "opacity-50"
                      )}
                    >
                      <LogOut className="h-3.5 w-3.5" />
                    </button>
                  </TooltipTrigger>
                  <TooltipContent side="top">Sign out device</TooltipContent>
                </Tooltip>
              </div>

              {/* Direct Drag-and-Drop Overlay (pointer-events-none prevents child-hover flicker) */}
              {isDragOver && (
                <div className="gs-bar-enter pointer-events-none absolute inset-0 z-10 flex flex-col items-center justify-center gap-1 rounded-xl bg-card/95 px-3 text-center backdrop-blur-[2px]">
                  <UploadCloud className="h-4 w-4 text-signal-ink" />
                  <p className="max-w-full truncate text-[11px] font-semibold text-signal-ink">
                    Drop to send to {privacyMode ? "device" : display.title}
                  </p>
                </div>
              )}
            </div>
          );
        })}
      </div>

      <button
        type="button"
        onClick={onConnectPhone}
        className="mt-2 flex w-full items-center justify-center gap-1.5 rounded-lg border border-dashed border-border/80 bg-transparent px-2.5 py-1.5 text-[11px] font-medium text-muted-foreground transition-[background-color,border-color,color,transform] duration-150 ease-out-quint hover:border-foreground/30 hover:bg-secondary/50 hover:text-foreground active:scale-[0.98]"
      >
        <Plus className="h-3.5 w-3.5" />
        <span>Connect another phone</span>
      </button>
    </div>
  );
}
