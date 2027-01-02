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
  X,
} from "lucide-react";
import { toast } from "sonner";
import { useDevices, useSecurityUX } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api, ConnectedDevice } from "@/lib/api";
import {
  MAX_DEVICE_LABEL_LENGTH,
  sanitizeDeviceLabel,
  setCustomDeviceName,
} from "@/lib/device-identity";
import { getDeviceDisplayMeta, getDeviceKind } from "@/lib/devices";
import { runResumableUpload } from "@/lib/uploader";
import { cn } from "@/lib/utils";

function DeviceIcon({ device, className = "h-4 w-4" }: { device: ConnectedDevice; className?: string }) {
  const kind = getDeviceKind(device);
  if (kind === "phone") return <Smartphone className={className} />;
  if (kind === "tablet") return <Tablet className={className} />;
  return <Laptop className={className} />;
}

export function ConnectedDevicesPopover({
  onConnectPhone,
  className,
}: {
  onConnectPhone: () => void;
  className?: string;
}) {
  const { otherDevices: remoteDevices, selfDeviceId, refreshConnectedDevices, patchConnectedDevice } = useDevices();
  const { privacyMode } = useSecurityUX();
  const router = useRouter();
  const [open, setOpen] = React.useState(false);
  const [sendingTo, setSendingTo] = React.useState<string | null>(null);
  const [busyId, setBusyId] = React.useState<string | null>(null);
  const [editingId, setEditingId] = React.useState<string | null>(null);
  const [draftName, setDraftName] = React.useState("");
  const [renamingId, setRenamingId] = React.useState<string | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const targetDeviceRef = React.useRef<ConnectedDevice | null>(null);

  const mobileCount = remoteDevices.length;

  React.useEffect(() => {
    if (!open) {
      setEditingId(null);
      setDraftName("");
    }
  }, [open]);

  const triggerSendFile = (dev: ConnectedDevice) => {
    targetDeviceRef.current = dev;
    fileInputRef.current?.click();
  };

  const handlePickedFile = async (file: File) => {
    const dev = targetDeviceRef.current;
    if (!dev) return;
    const devId = dev.device_id || dev.id || "";
    if (!devId) return;

    setSendingTo(devId);
    const targetLabel = privacyMode ? "device" : getDeviceDisplayMeta(dev).title;
    const fileLabel = privacyMode ? "file" : `"${file.name}"`;
    const toastId = toast.loading(`Sending ${fileLabel} to ${targetLabel}…`);
    try {
      const uploaded = await runResumableUpload(
        {
          clientId: `beam-${Date.now()}`,
          file,
          fileName: file.name,
          folderPath: "Sent to Devices",
          description: `Sent to ${getDeviceDisplayMeta(dev).title}`,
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
        () => {}
      );
      if (uploaded?.id) {
        await api.beamFileToDevice(devId, uploaded.id);
        toast.success(`Sent ${fileLabel} to ${targetLabel}`, { id: toastId });
      } else {
        toast.dismiss(toastId);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not send file to device", { id: toastId });
    } finally {
      setSendingTo(null);
      targetDeviceRef.current = null;
    }
  };

  const handleSignOutDevice = async (dev: ConnectedDevice) => {
    const devId = dev.device_id || dev.id || "";
    if (!devId) return;
    setBusyId(devId);
    const label = privacyMode ? "device" : getDeviceDisplayMeta(dev).title;
    try {
      await api.disconnectDevice(devId);
      toast.success(`Signed out ${label}`);
      await refreshConnectedDevices();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not sign out device");
    } finally {
      setBusyId(null);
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

  if (mobileCount === 0) {
    return null;
  }

  const firstTitle = getDeviceDisplayMeta(remoteDevices[0]).title;
  const desktopLabel = privacyMode
    ? `${mobileCount} ${mobileCount === 1 ? "Device" : "Devices"} Connected`
    : mobileCount === 1
    ? firstTitle || "1 Device Connected"
    : `${mobileCount} Devices Connected`;
  const mobileLabel = privacyMode
    ? `${mobileCount} live`
    : mobileCount === 1
    ? firstTitle || "1 live"
    : `${mobileCount} live`;

  return (
    <>
      <input
        ref={fileInputRef}
        type="file"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void handlePickedFile(f);
          e.target.value = "";
        }}
      />

      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            className={cn(
              "inline-flex h-9 min-w-0 max-w-[116px] items-center gap-1.5 rounded-lg border border-border bg-card px-2.5 text-xs font-medium text-foreground transition-[background-color,border-color,transform] duration-150 ease-out-quint hover:bg-secondary/60 active:scale-[0.97] sm:h-8 sm:max-w-[196px]",
              className
            )}
            title={privacyMode ? undefined : desktopLabel}
          >
            <Smartphone className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
            <span className="truncate sm:hidden">{mobileLabel}</span>
            <span className="hidden truncate sm:inline">{desktopLabel}</span>
          </button>
        </PopoverTrigger>
        <PopoverContent
          align="end"
          collisionPadding={12}
          className="w-[min(20rem,calc(100vw-1.5rem))] space-y-3 p-3.5"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-xs font-semibold text-foreground">Connected Devices</p>
              <p className="text-[11px] text-muted-foreground">Devices signed into your account right now</p>
            </div>
            <span className="shrink-0 font-mono text-[11px] text-signal-ink tabular-nums">
              {mobileCount} live
            </span>
          </div>

          <div className="max-h-[min(22rem,52dvh)] divide-y divide-border/60 overflow-y-auto overscroll-contain rounded-lg border border-border/80 bg-background/50">
            {remoteDevices.map((dev) => {
              const devId = dev.device_id || dev.id || "";
              const isEditing = editingId === devId;
              const isRenaming = renamingId === devId;
              const isBusy = busyId === devId || sendingTo === devId || isRenaming;
              const display = getDeviceDisplayMeta(dev);
              const metaText = `${display.subtitle}${dev.ip ? ` · ${dev.ip}` : ""}`;
              return (
                <div key={devId} className="space-y-2 p-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 flex-1 items-start gap-2">
                      <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-secondary text-foreground">
                        <DeviceIcon device={dev} className="h-3.5 w-3.5" />
                      </span>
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
                              className="h-9 min-w-0 flex-1 rounded-md border border-border bg-background px-2 text-base font-medium text-foreground outline-none transition-[border-color] duration-150 focus:border-foreground/40 sm:h-7 sm:text-xs"
                            />
                            <button
                              type="submit"
                              disabled={isRenaming || !draftName.trim()}
                              aria-label="Save device name"
                              className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md bg-signal text-signal-foreground transition-[opacity,transform] duration-150 ease-out-quint hover:bg-signal/90 active:scale-[0.97] disabled:pointer-events-none disabled:opacity-50 sm:h-7 sm:w-7"
                            >
                              {isRenaming ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" />
                              ) : (
                                <Check className="h-3.5 w-3.5" />
                              )}
                            </button>
                            <button
                              type="button"
                              disabled={isRenaming}
                              aria-label="Cancel rename"
                              onClick={cancelRename}
                              className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-border/70 bg-background text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.97] sm:h-7 sm:w-7"
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          </form>
                        ) : (
                          <>
                            <p
                              className={cn(
                                "truncate text-xs font-medium text-foreground",
                                privacyMode && "select-none blur-[4px]"
                              )}
                              title={privacyMode ? undefined : display.title}
                            >
                              {display.title}
                            </p>
                            <p
                              className={cn(
                                "truncate font-mono text-[10px] text-muted-foreground",
                                privacyMode && "select-none blur-[4px]"
                              )}
                              title={privacyMode ? undefined : metaText}
                            >
                              {metaText}
                            </p>
                          </>
                        )}
                      </div>
                    </div>
                    {!isEditing && (
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={isBusy}
                        onClick={() => startRename(dev)}
                        title="Rename device"
                        aria-label={privacyMode ? "Rename device" : `Rename ${display.title}`}
                        className="h-8 w-8 shrink-0 px-0 text-muted-foreground hover:bg-secondary hover:text-foreground sm:h-6 sm:w-6"
                      >
                        <Pencil className="h-3 w-3" />
                      </Button>
                    )}
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      className="h-9 flex-1 gap-1 px-2.5 text-xs sm:h-7 sm:px-2 sm:text-[11px]"
                      disabled={isBusy}
                      onClick={() => triggerSendFile(dev)}
                    >
                      <Send className="h-3 w-3" /> {sendingTo === devId ? "Sending…" : "Send File"}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-9 gap-1 px-2.5 text-xs sm:h-7 sm:px-2 sm:text-[11px]"
                      onClick={() => {
                        setOpen(false);
                        router.push("/clipboard");
                      }}
                    >
                      <Clipboard className="h-3 w-3" /> Clipboard
                    </Button>
                    <span className="mx-0.5 h-5 w-px shrink-0 bg-border/70 sm:h-4" aria-hidden="true" />
                    <Button
                      size="sm"
                      variant="ghost"
                      className={cn(
                        "h-9 w-9 shrink-0 px-0 text-muted-foreground hover:bg-destructive/10 hover:text-destructive sm:h-7 sm:w-7",
                        busyId === devId && "opacity-50"
                      )}
                      disabled={isBusy}
                      title={privacyMode ? "Sign out this device" : `Sign out ${display.title}`}
                      aria-label={privacyMode ? "Sign out device" : `Sign out ${display.title}`}
                      onClick={() => void handleSignOutDevice(dev)}
                    >
                      <LogOut className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>

          <Button
            size="sm"
            variant="outline"
            className="h-9 w-full gap-1.5 text-xs sm:h-8"
            onClick={() => {
              setOpen(false);
              onConnectPhone();
            }}
          >
            <Plus className="h-3.5 w-3.5" /> Connect Another Phone
          </Button>
        </PopoverContent>
      </Popover>
    </>
  );
}
