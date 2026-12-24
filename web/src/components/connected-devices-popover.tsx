"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  Clipboard,
  Laptop,
  LogOut,
  Plus,
  Send,
  Smartphone,
  Tablet,
} from "lucide-react";
import { toast } from "sonner";
import { useDevices } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api, ConnectedDevice } from "@/lib/api";
import { runResumableUpload } from "@/lib/uploader";
import { cn } from "@/lib/utils";

function DeviceIcon({ platform, className = "h-4 w-4" }: { platform?: string; className?: string }) {
  const p = (platform || "").toLowerCase();
  if (p === "ios" || p === "android") return <Smartphone className={className} />;
  if (p === "ipad" || p === "tablet") return <Tablet className={className} />;
  return <Laptop className={className} />;
}

export function ConnectedDevicesPopover({
  onConnectPhone,
}: {
  onConnectPhone: () => void;
}) {
  const { connectedDevices, selfDeviceId, refreshConnectedDevices } = useDevices();
  const router = useRouter();
  const [open, setOpen] = React.useState(false);
  const [sendingTo, setSendingTo] = React.useState<string | null>(null);
  const [busyId, setBusyId] = React.useState<string | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const targetDeviceRef = React.useRef<ConnectedDevice | null>(null);

  const remoteDevices = React.useMemo(
    () =>
      connectedDevices.filter((d) => {
        const id = d.device_id || d.id || "";
        return id && id !== selfDeviceId;
      }),
    [connectedDevices, selfDeviceId]
  );

  const mobileCount = remoteDevices.length;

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
    const toastId = toast.loading(`Sending "${file.name}" to ${dev.device_name}…`);
    try {
      const uploaded = await runResumableUpload(
        {
          clientId: `beam-${Date.now()}`,
          file,
          fileName: file.name,
          folderPath: "Beamed",
          description: `Beamed to ${dev.device_name}`,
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
        toast.success(`Offered "${file.name}" to ${dev.device_name}`, { id: toastId });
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
    try {
      await api.disconnectDevice(devId);
      toast.success(`Signed out ${dev.device_name}`);
      await refreshConnectedDevices();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Could not sign out device");
    } finally {
      setBusyId(null);
    }
  };

  if (mobileCount === 0) {
    return null;
  }

  const label =
    mobileCount === 1
      ? remoteDevices[0].device_name || "1 Device Connected"
      : `${mobileCount} Devices Connected`;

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
            className="inline-flex h-8 max-w-[190px] items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 text-xs font-medium text-emerald-700 transition-[background-color,transform] duration-150 ease-out-quint hover:bg-emerald-500/15 active:scale-[0.97] dark:text-emerald-400"
            title="View live connected devices"
          >
            <span className="h-2 w-2 shrink-0 rounded-full bg-emerald-500" />
            <span className="truncate">{label}</span>
          </button>
        </PopoverTrigger>
        <PopoverContent align="end" className="w-80 space-y-3 p-3.5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-xs font-semibold text-foreground">Connected Devices</p>
              <p className="text-[11px] text-muted-foreground">Live SSE sessions signed into your vault</p>
            </div>
            <span className="font-mono text-[11px] text-emerald-600 tabular-nums dark:text-emerald-400">
              {mobileCount} live
            </span>
          </div>

          <div className="divide-y divide-border/60 overflow-hidden rounded-lg border border-border/80 bg-background/50">
            {remoteDevices.map((dev) => {
              const devId = dev.device_id || dev.id || "";
              const isBusy = busyId === devId || sendingTo === devId;
              return (
                <div key={devId} className="space-y-2 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-secondary text-foreground">
                        <DeviceIcon platform={dev.platform} className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0">
                        <p className="flex items-center gap-1.5 truncate text-xs font-medium text-foreground">
                          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                          <span className="truncate">{dev.device_name || "Connected Device"}</span>
                        </p>
                        <p className="truncate font-mono text-[10px] text-muted-foreground">
                          {dev.platform}
                          {dev.ip ? ` · ${dev.ip}` : ""}
                        </p>
                      </div>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      className="h-7 flex-1 gap-1 px-2 text-[11px]"
                      disabled={isBusy}
                      onClick={() => triggerSendFile(dev)}
                    >
                      <Send className="h-3 w-3" /> {sendingTo === devId ? "Sending…" : "Send File"}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 gap-1 px-2 text-[11px]"
                      onClick={() => {
                        setOpen(false);
                        router.push("/clipboard");
                      }}
                    >
                      <Clipboard className="h-3 w-3" /> Clipboard
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      className={cn(
                        "h-7 w-7 px-0 text-muted-foreground hover:text-destructive",
                        busyId === devId && "opacity-50"
                      )}
                      disabled={isBusy}
                      title="Sign out this device"
                      aria-label={`Sign out ${dev.device_name}`}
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
            className="w-full gap-1.5 text-xs"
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
