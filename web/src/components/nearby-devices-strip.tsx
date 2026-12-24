"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  Clipboard,
  Copy,
  ExternalLink,
  File as FileIcon,
  FolderOpen,
  Globe,
  KeyRound,
  Laptop,
  Loader2,
  LogOut,
  Plus,
  Radio,
  RefreshCw,
  Send,
  Smartphone,
  Wifi,
} from "lucide-react";
import { toast } from "sonner";
import { useDevices, useMesh, useSSE } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api, APIError, DiscoveryTelemetry, FileRecord, NearbyDevice } from "@/lib/api";
import { isSafeHTTPURL, safeCopyText } from "@/lib/preview";
import { extractDroppedFiles, runResumableUpload } from "@/lib/uploader";
import { cn, formatBytes } from "@/lib/utils";

function formatBackendLabel(backend?: string): string {
  const b = (backend || "").toLowerCase();
  if (b === "bonjour") return "Bonjour";
  if (b === "multicast") return "mDNS";
  if (b === "off") return "Off";
  return backend || "mDNS";
}

export function DiscoveryStatusPill({
  discovery,
  compact = false,
}: {
  discovery?: DiscoveryTelemetry | null;
  compact?: boolean;
}) {
  if (!discovery) {
    return (
      <span className="inline-flex max-w-full items-center gap-1.5 whitespace-nowrap rounded-full border border-border/80 bg-secondary/40 px-2.5 py-0.5 text-[11px] text-muted-foreground">
        <Wifi className="h-3 w-3 shrink-0" />
        <span className="truncate">Checking LAN…</span>
      </span>
    );
  }
  if (discovery.mdns_active) {
    const parts = [discovery.interface, discovery.ip, formatBackendLabel(discovery.backend)].filter(Boolean);
    const fullLabel = parts.length > 0 ? `Visible on LAN (${parts.join(" · ")})` : "Visible on LAN";
    return (
      <span
        className="inline-flex max-w-full items-center gap-1.5 rounded-full border border-emerald-500/25 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400"
        title={discovery.hostname ? `Advertising ${discovery.hostname} · ${fullLabel}` : fullLabel}
      >
        <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
        <span className="truncate">
          Visible on LAN
          {!compact && parts.length > 0 ? (
            <span className="hidden sm:inline"> ({parts.join(" · ")})</span>
          ) : null}
        </span>
      </span>
    );
  }
  return (
    <span
      className="inline-flex max-w-full items-center gap-1.5 whitespace-nowrap rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400"
      title={discovery.last_error || "LAN mDNS advertisement is inactive"}
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
      <span className="truncate">Not Discoverable</span>
    </span>
  );
}

function CircularProgressRing({ pct }: { pct: number }) {
  const radius = 22;
  const circ = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, pct));
  const rounded = Math.round(clamped);
  const offset = circ - (clamped / 100) * circ;
  const completed = clamped >= 100;
  return (
    <div
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={rounded}
      aria-label={completed ? "Transfer complete" : `Sending ${rounded}%`}
      className="pointer-events-none absolute -inset-1 flex items-center justify-center"
    >
      <svg className="h-[52px] w-[52px] -rotate-90" viewBox="0 0 52 52" aria-hidden="true">
        <circle
          cx="26"
          cy="26"
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          className="text-emerald-500/20"
        />
        <circle
          cx="26"
          cy="26"
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          className="text-emerald-500 transition-[stroke-dashoffset] duration-150"
        />
      </svg>
      {completed && (
        <span className="gs-check-pop absolute inset-1 flex items-center justify-center rounded-full bg-emerald-500/95 text-white shadow-sm">
          <Check className="h-5 w-5 stroke-[2.5]" />
        </span>
      )}
    </div>
  );
}

function DeviceTile({
  device,
  dragTarget,
  progressPct,
  onDragOverTile,
  onDragLeaveTile,
  onDropFiles,
  onSendPickedFiles,
  onSendVaultFileToLocalSend,
  onPairNode,
  onDisconnectDevice,
  onOpenClipboard,
  onBeamUrl,
}: {
  device: NearbyDevice;
  dragTarget: boolean;
  progressPct: number | null;
  onDragOverTile: (e: React.DragEvent<HTMLButtonElement>) => void;
  onDragLeaveTile: (e: React.DragEvent<HTMLButtonElement>) => void;
  onDropFiles: (e: React.DragEvent<HTMLButtonElement>, dev: NearbyDevice) => void;
  onSendPickedFiles: (dev: NearbyDevice, files: File[]) => void;
  onSendVaultFileToLocalSend: (dev: NearbyDevice, fileId: string, fileName: string) => Promise<void>;
  onPairNode: (dev: NearbyDevice, code: string) => Promise<void>;
  onDisconnectDevice: (dev: NearbyDevice) => Promise<void>;
  onOpenClipboard: () => void;
  onBeamUrl: (dev: NearbyDevice, url: string) => Promise<void>;
}) {
  const [open, setOpen] = React.useState(false);
  const [pairCode, setPairCode] = React.useState("");
  const [pairing, setPairing] = React.useState(false);
  const [beamInput, setBeamInput] = React.useState("");
  const [beaming, setBeaming] = React.useState(false);
  const [vaultPickerOpen, setVaultPickerOpen] = React.useState(false);
  const [vaultFiles, setVaultFiles] = React.useState<FileRecord[]>([]);
  const [loadingVaultFiles, setLoadingVaultFiles] = React.useState(false);
  const [copiedFqdn, setCopiedFqdn] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);

  const plat = (device.platform || device.os || "").toLowerCase();
  const isPhone =
    device.kind === "client_device"
      ? !["macos", "windows", "linux", "desktop"].includes(plat)
      : device.kind === "localsend_device"
      ? !["macos", "windows", "linux", "desktop", "server", "headless"].includes(plat)
      : ["ios", "android", "mobile"].includes(plat);

  const canDrop =
    device.online &&
    (device.kind === "client_device" ||
      device.kind === "localsend_device" ||
      (device.kind === "mesh_node" && Boolean(device.paired)));

  const statusText =
    device.kind === "client_device"
      ? "Connected"
      : device.kind === "localsend_device"
      ? "LocalSend"
      : device.paired
      ? device.online
        ? "Paired"
        : "Offline"
      : "Tap to Pair";

  const normalizedTransport = (device.transport || "").toLowerCase();
  const transportKind: "lan" | "overlay" | null =
    device.kind === "mesh_node" && device.online
      ? normalizedTransport === "overlay" || normalizedTransport === "wan_overlay"
        ? "overlay"
        : normalizedTransport === "lan" || normalizedTransport === "lan_direct"
        ? "lan"
        : null
      : null;

  React.useEffect(() => {
    if (!open) {
      setVaultPickerOpen(false);
    }
  }, [open]);

  const handleOpenVaultPicker = async () => {
    if (vaultPickerOpen) {
      setVaultPickerOpen(false);
      return;
    }
    setVaultPickerOpen(true);
    setLoadingVaultFiles(true);
    try {
      const page = await api.listFiles({ limit: 8 });
      setVaultFiles(page.items || []);
    } catch {
      toast.error("Could not load Vault files");
    } finally {
      setLoadingVaultFiles(false);
    }
  };

  const handlePair = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pairCode.trim().length !== 6) {
      toast.error("Enter the 6-digit pairing code shown on the other node");
      return;
    }
    setPairing(true);
    try {
      await onPairNode(device, pairCode.trim());
      setPairCode("");
      setOpen(false);
    } finally {
      setPairing(false);
    }
  };

  const handleBeam = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!beamInput.trim()) return;
    setBeaming(true);
    try {
      await onBeamUrl(device, beamInput.trim());
      setBeamInput("");
      setOpen(false);
    } finally {
      setBeaming(false);
    }
  };

  return (
    <>
      <input
        ref={inputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          const picked = Array.from(e.target.files || []);
          if (picked.length > 0) {
            setOpen(false);
            onSendPickedFiles(device, picked);
          }
          e.target.value = "";
        }}
      />

      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            onDragOver={canDrop ? onDragOverTile : undefined}
            onDragLeave={canDrop ? onDragLeaveTile : undefined}
            onDrop={canDrop ? (e) => onDropFiles(e, device) : undefined}
            className={cn(
              "group flex h-[128px] w-[112px] shrink-0 snap-start flex-col items-center justify-between rounded-xl border px-2.5 py-3 text-center transition-[border-color,background-color,transform,box-shadow] duration-150 ease-out-quint active:scale-[0.97]",
              dragTarget
                ? "scale-[1.03] border-emerald-500 bg-emerald-500/10 shadow-md ring-2 ring-emerald-500/25"
                : "border-border/80 bg-card hover:border-foreground/30 hover:bg-secondary/35"
            )}
          >
            <div className="relative flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-border/80 bg-secondary/70 text-foreground">
              {progressPct !== null && <CircularProgressRing pct={progressPct} />}
              {isPhone ? <Smartphone className="h-5 w-5" /> : <Laptop className="h-5 w-5" />}
              <span
                className={cn(
                  "absolute -bottom-0.5 -right-0.5 h-3 w-3 rounded-full border-2 border-card",
                  device.online ? "bg-emerald-500" : "bg-muted-foreground/40"
                )}
              />
            </div>

            <div className="flex w-full min-w-0 flex-col items-center gap-0.5">
              <p className="w-full truncate text-xs font-medium text-foreground" title={device.name}>
                {device.name}
              </p>
              <div className="flex min-h-[30px] w-full flex-col items-center justify-start gap-0.5">
                {dragTarget || progressPct !== null || device.kind !== "localsend_device" ? (
                  <p className="w-full truncate text-[10px] leading-tight text-muted-foreground">
                    {dragTarget
                      ? "Drop to send"
                      : progressPct !== null
                      ? progressPct >= 100
                        ? "Sent"
                        : `Sending ${Math.round(progressPct)}%`
                      : statusText}
                  </p>
                ) : (
                  <span className="inline-flex items-center rounded-full border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0 font-mono text-[9px] font-medium text-emerald-700 dark:text-emerald-400">
                    LocalSend
                  </span>
                )}
                {transportKind === "lan" && (
                  <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0 font-mono text-[9px] font-medium text-emerald-700 dark:text-emerald-400">
                    <span className="h-1 w-1 shrink-0 rounded-full bg-emerald-500" />
                    LAN Direct
                  </span>
                )}
                {transportKind === "overlay" && (
                  <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-sky-500/35 bg-sky-500/10 px-1.5 py-0 font-mono text-[9px] font-medium text-sky-700 dark:text-sky-400">
                    <Globe className="h-2.5 w-2.5 shrink-0" />
                    WAN Overlay
                  </span>
                )}
              </div>
            </div>
          </button>
        </PopoverTrigger>

        <PopoverContent
          align="start"
          collisionPadding={{ top: 64, bottom: 80, left: 12, right: 12 }}
          className="w-[min(18rem,calc(100vw-1.5rem))] max-h-[min(24rem,calc(100dvh-9rem))] space-y-3 overflow-y-auto overscroll-contain p-3.5"
        >
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold text-foreground" title={device.name}>
                {device.name}
              </p>
              <p className="truncate font-mono text-[11px] text-muted-foreground">
                {device.platform || device.os || device.kind}
                {device.ip ? ` · ${device.ip}` : ""}
              </p>
            </div>
            <div className="flex shrink-0 flex-col items-end gap-1">
              <Badge variant={device.online ? "success" : "secondary"}>
                {statusText}
              </Badge>
              {transportKind === "lan" && (
                <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-emerald-700 dark:text-emerald-400">
                  <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                  LAN Direct
                </span>
              )}
              {transportKind === "overlay" && (
                <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-full border border-sky-500/35 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-400">
                  <Globe className="h-2.5 w-2.5 shrink-0" />
                  WAN Overlay
                </span>
              )}
            </div>
          </div>

          {device.kind === "mesh_node" && device.overlay_fqdn && (
            <div className="flex items-center justify-between gap-2 rounded-lg border border-sky-500/25 bg-sky-500/5 px-2.5 py-1.5">
              <div className="min-w-0">
                <p className="text-[10px] font-medium uppercase tracking-wider text-sky-700/80 dark:text-sky-400/80">
                  Overlay FQDN
                </p>
                <p
                  className="truncate font-mono text-[11px] text-foreground"
                  title={device.overlay_fqdn}
                >
                  {device.overlay_fqdn}
                </p>
              </div>
              <Button
                type="button"
                size="icon"
                variant="ghost"
                className="h-9 w-9 shrink-0 sm:h-7 sm:w-7"
                aria-label="Copy overlay FQDN"
                onClick={() => {
                  void safeCopyText(device.overlay_fqdn!).then((ok) => {
                    if (!ok) {
                      toast.error("Clipboard unavailable on this origin");
                      return;
                    }
                    setCopiedFqdn(true);
                    toast.success("Copied overlay FQDN");
                    window.setTimeout(() => setCopiedFqdn(false), 1500);
                  });
                }}
              >
                {copiedFqdn ? (
                  <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500 sm:h-3 sm:w-3" />
                ) : (
                  <Copy className="h-3.5 w-3.5 sm:h-3 sm:w-3" />
                )}
              </Button>
            </div>
          )}

          {device.kind === "client_device" && (
            <div className="space-y-1.5">
              <Button size="sm" className="w-full justify-start gap-2 text-xs" onClick={() => inputRef.current?.click()}>
                <Send className="h-3.5 w-3.5" /> Send File(s) to Phone
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="w-full justify-start gap-2 text-xs"
                onClick={() => {
                  setOpen(false);
                  onOpenClipboard();
                }}
              >
                <Clipboard className="h-3.5 w-3.5" /> Open Clipboard
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="w-full justify-start gap-2 text-xs text-destructive hover:text-destructive"
                onClick={() => {
                  setOpen(false);
                  void onDisconnectDevice(device);
                }}
              >
                <LogOut className="h-3.5 w-3.5" /> Sign Out Device
              </Button>
            </div>
          )}

          {device.kind === "mesh_node" && device.paired && (
            <div className="space-y-2.5">
              <Button size="sm" className="w-full justify-start gap-2 text-xs" onClick={() => inputRef.current?.click()}>
                <Send className="h-3.5 w-3.5" />
                {device.online ? "Send File(s) via ML-KEM" : "Queue File(s) for Sync"}
              </Button>
              <div className="space-y-1">
                <form className="flex gap-1.5" onSubmit={(e) => void handleBeam(e)}>
                  <Input
                    disabled={!device.online}
                    enterKeyHint="send"
                    placeholder={device.online ? "Beam URL or note…" : "Node offline"}
                    className="h-9 text-base sm:h-8 sm:text-xs"
                    value={beamInput}
                    onChange={(e) => setBeamInput(e.target.value)}
                  />
                  <Button
                    size="sm"
                    variant="secondary"
                    className="h-9 shrink-0 px-2.5 text-xs sm:h-8"
                    disabled={!device.online || beaming || !beamInput.trim()}
                  >
                    Beam
                  </Button>
                </form>
                {!device.online && (
                  <p className="text-[11px] text-muted-foreground">
                    Node offline — Beam requires an online peer. Queued files sync automatically when it reconnects.
                  </p>
                )}
              </div>
              {isSafeHTTPURL(device.url) && (
                <Button size="sm" variant="outline" className="w-full justify-start gap-2 text-xs" asChild>
                  <a href={device.url} target="_blank" rel="noopener noreferrer">
                    <ExternalLink className="h-3.5 w-3.5" /> Open Node Web UI
                  </a>
                </Button>
              )}
            </div>
          )}

          {device.kind === "mesh_node" && !device.paired && (
            <form className="space-y-2" onSubmit={(e) => void handlePair(e)}>
              <p className="text-[11px] leading-relaxed text-muted-foreground">
                1-Tap Pair: open <strong>Host a Pairing Code</strong> on {device.name} and enter the 6-digit code below.
              </p>
              <div className="flex gap-1.5">
                <Input
                  maxLength={6}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  enterKeyHint="go"
                  placeholder="6-digit code"
                  className="h-9 font-mono text-base tracking-widest tabular-nums sm:h-8 sm:text-xs"
                  value={pairCode}
                  onChange={(e) => setPairCode(e.target.value.replace(/\D/g, ""))}
                />
                <Button size="sm" className="h-9 shrink-0 gap-1 text-xs sm:h-8" disabled={pairing || pairCode.length !== 6}>
                  <KeyRound className="h-3 w-3" /> Pair
                </Button>
              </div>
            </form>
          )}

          {device.kind === "localsend_device" && (
            <div className="space-y-2">
              <Button
                size="sm"
                className="w-full justify-start gap-2 text-xs"
                onClick={() => inputRef.current?.click()}
              >
                <Send className="h-3.5 w-3.5" /> Send File(s) via LocalSend
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="w-full justify-start gap-2 text-xs"
                onClick={() => void handleOpenVaultPicker()}
              >
                <FolderOpen className="h-3.5 w-3.5" />
                {vaultPickerOpen ? "Hide Vault Files" : "Send Existing Vault File"}
              </Button>

              {vaultPickerOpen && (
                <div className="max-h-44 divide-y divide-border/60 overflow-y-auto rounded-lg border border-border/80 bg-background/60">
                  {loadingVaultFiles ? (
                    <div className="flex items-center justify-center gap-1.5 py-4 text-[11px] text-muted-foreground">
                      <Loader2 className="h-3 w-3 animate-spin motion-reduce:animate-none" /> Loading Vault…
                    </div>
                  ) : vaultFiles.length === 0 ? (
                    <p className="px-3 py-4 text-center text-[11px] text-muted-foreground">
                      No Vault files found yet.
                    </p>
                  ) : (
                    vaultFiles.map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => {
                          setOpen(false);
                          void onSendVaultFileToLocalSend(device, f.id, f.name);
                        }}
                        className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-left text-[11px] transition-colors hover:bg-secondary/60"
                      >
                        <span className="flex min-w-0 items-center gap-1.5">
                          <FileIcon className="h-3 w-3 shrink-0 text-muted-foreground" />
                          <span className="truncate font-medium text-foreground">{f.name}</span>
                        </span>
                        <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                          {formatBytes(f.size)}
                        </span>
                      </button>
                    ))
                  )}
                </div>
              )}

              <p className="text-[11px] leading-relaxed text-muted-foreground">
                Drag OS files or Vault rows directly onto this tile to beam over LocalSend v2.
              </p>
            </div>
          )}
        </PopoverContent>
      </Popover>
    </>
  );
}

export function NearbyDevicesStrip({
  collapsible = false,
  onConnectPhone,
  className,
}: {
  collapsible?: boolean;
  onConnectPhone?: () => void;
  className?: string;
}) {
  const { selfNode, refreshPeers } = useMesh();
  const { selfDeviceId, refreshConnectedDevices } = useDevices();
  const { eventTick } = useSSE();
  const router = useRouter();

  const [collapsed, setCollapsed] = React.useState(false);
  const [devices, setDevices] = React.useState<NearbyDevice[]>([]);
  const [discovery, setDiscovery] = React.useState<DiscoveryTelemetry | null>(selfNode?.discovery || null);
  const [scanning, setScanning] = React.useState(false);
  const [dragTargetId, setDragTargetId] = React.useState<string | null>(null);
  const [progressById, setProgressById] = React.useState<Record<string, number>>({});
  const [copiedLAN, setCopiedLAN] = React.useState(false);
  const [macChecklistOpen, setMacChecklistOpen] = React.useState(false);

  // PIN prompt state for remote LocalSend peers returning 401 PIN required
  const [pinPrompt, setPinPrompt] = React.useState<{
    open: boolean;
    peerName: string;
    message: string;
  }>({ open: false, peerName: "", message: "" });
  const [pinValue, setPinValue] = React.useState("");
  const pinResolverRef = React.useRef<((pin: string | null) => void) | null>(null);

  React.useEffect(() => {
    return () => {
      if (pinResolverRef.current) {
        pinResolverRef.current(null);
        pinResolverRef.current = null;
      }
    };
  }, []);

  const requestLocalSendPin = React.useCallback(
    (peerName: string, message: string): Promise<string | null> => {
      if (pinResolverRef.current) {
        pinResolverRef.current(null);
        pinResolverRef.current = null;
      }
      setPinValue("");
      return new Promise<string | null>((resolve) => {
        pinResolverRef.current = resolve;
        setPinPrompt({ open: true, peerName, message });
      });
    },
    []
  );

  const handlePinSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = pinValue.trim();
    if (!cleaned) return;
    setPinPrompt({ open: false, peerName: "", message: "" });
    const resolve = pinResolverRef.current;
    pinResolverRef.current = null;
    setPinValue("");
    resolve?.(cleaned);
  };

  const handlePinCancel = () => {
    setPinPrompt({ open: false, peerName: "", message: "" });
    const resolve = pinResolverRef.current;
    pinResolverRef.current = null;
    setPinValue("");
    resolve?.(null);
  };

  const sendToLocalSendWithPinRetry = React.useCallback(
    async (
      dev: NearbyDevice,
      fileId: string,
      initialPin?: string
    ): Promise<{ sent: boolean; pinUsed?: string }> => {
      let currentPin = initialPin;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          await api.sendToLocalSendPeer(dev.id, fileId, currentPin);
          return { sent: true, pinUsed: currentPin };
        } catch (err) {
          const isPinRequired = err instanceof APIError && err.code === "pin_required";
          if (!isPinRequired) throw err;
          const entered = await requestLocalSendPin(
            dev.name,
            currentPin
              ? "Incorrect PIN — please enter the PIN shown in the LocalSend app."
              : `${dev.name} requires a PIN to receive files over LocalSend.`
          );
          if (entered === null) {
            return { sent: false };
          }
          currentPin = entered;
        }
      }
      throw new Error(`PIN rejected by ${dev.name}`);
    },
    [requestLocalSendPin]
  );

  const loadNearby = React.useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await api.getNearby(signal);
      if (signal?.aborted) return;
      setDevices(res.devices || []);
      if (res.discovery) setDiscovery(res.discovery);
    } catch {
      // Fallback gracefully when backend nearby endpoint is still warming up
    }
  }, []);

  const deviceTick =
    (eventTick["device.connected"] || 0) +
    (eventTick["device.disconnected"] || 0) +
    (eventTick["device.updated"] || 0) +
    (eventTick["mesh.peer_online"] || 0) +
    (eventTick["mesh.peer_offline"] || 0) +
    (eventTick["mesh.peer_updated"] || 0) +
    (eventTick["localsend.peers_updated"] || 0);

  React.useEffect(() => {
    const ctrl = new AbortController();
    void loadNearby(ctrl.signal);
    return () => ctrl.abort();
  }, [loadNearby, deviceTick]);

  React.useEffect(() => {
    if (selfNode?.discovery && !discovery) {
      setDiscovery(selfNode.discovery);
    }
  }, [selfNode?.discovery, discovery]);

  const visibleDevices = React.useMemo(
    () => devices.filter((d) => !(d.kind === "client_device" && d.id === selfDeviceId)),
    [devices, selfDeviceId]
  );

  const handleScanNow = async () => {
    setScanning(true);
    try {
      const res = await api.scanNearby();
      setDevices(res.devices || []);
      if (res.discovery) setDiscovery(res.discovery);
      void refreshPeers();
      void refreshConnectedDevices();
      toast.success("Scanned LAN for nearby devices");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Nearby scan failed");
    } finally {
      setScanning(false);
    }
  };

  const sendFilesToDevice = React.useCallback(
    async (dev: NearbyDevice, files: File[]) => {
      if (files.length === 0) return;
      const totalBytes = files.reduce((acc, f) => acc + f.size, 0) || 1;
      let completedBytes = 0;
      setProgressById((p) => ({ ...p, [dev.id]: 5 }));
      const toastId = toast.loading(`Sending ${files.length} file${files.length > 1 ? "s" : ""} to ${dev.name}…`);
      let sent = 0;
      let batchPin: string | undefined;
      let cancelledByUser = false;

      try {
        for (const file of files) {
          const uploaded = await runResumableUpload(
            {
              clientId: `nearby-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
              file,
              fileName: file.name,
              folderPath:
                dev.kind === "client_device"
                  ? "Sent to Devices"
                  : dev.kind === "localsend_device"
                  ? "LocalSend Outbox"
                  : "",
              description: `Sent to ${dev.name}`,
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
                const pct = Math.min(95, ((completedBytes + patch.offset) / totalBytes) * 95);
                setProgressById((p) => ({ ...p, [dev.id]: pct }));
              }
            }
          );
          completedBytes += file.size;
          if (!uploaded?.id) continue;
          if (dev.kind === "client_device") {
            await api.beamFileToDevice(dev.id, uploaded.id);
          } else if (dev.kind === "mesh_node") {
            await api.pushFile(uploaded.id, dev.id);
          } else if (dev.kind === "localsend_device") {
            const res = await sendToLocalSendWithPinRetry(dev, uploaded.id, batchPin);
            if (!res.sent) {
              cancelledByUser = true;
              break;
            }
            batchPin = res.pinUsed;
          }
          sent++;
        }
        if (cancelledByUser) {
          toast.info(
            sent > 0
              ? `Sent ${sent} file${sent === 1 ? "" : "s"} to ${dev.name}; remaining cancelled`
              : `Cancelled sending to ${dev.name}`,
            { id: toastId }
          );
        } else {
          setProgressById((p) => ({ ...p, [dev.id]: 100 }));
          toast.success(
            dev.kind === "client_device"
              ? `Offered ${sent} file${sent === 1 ? "" : "s"} to ${dev.name}`
              : dev.kind === "localsend_device"
              ? `Sent ${sent} file${sent === 1 ? "" : "s"} to ${dev.name} via LocalSend`
              : `Sent ${sent} file${sent === 1 ? "" : "s"} to ${dev.name}`,
            { id: toastId }
          );
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : `Failed to send to ${dev.name}`, { id: toastId });
      } finally {
        window.setTimeout(() => {
          setProgressById((p) => {
            const next = { ...p };
            delete next[dev.id];
            return next;
          });
        }, 800);
      }
    },
    [sendToLocalSendWithPinRetry]
  );

  const handleSendVaultFileToLocalSend = React.useCallback(
    async (dev: NearbyDevice, fileId: string, fileName: string) => {
      setProgressById((p) => ({ ...p, [dev.id]: 40 }));
      const toastId = toast.loading(`Sending "${fileName}" to ${dev.name} via LocalSend…`);
      try {
        const res = await sendToLocalSendWithPinRetry(dev, fileId);
        if (!res.sent) {
          toast.info(`Cancelled sending "${fileName}" to ${dev.name}`, { id: toastId });
          return;
        }
        setProgressById((p) => ({ ...p, [dev.id]: 100 }));
        toast.success(`Sent "${fileName}" to ${dev.name} via LocalSend`, { id: toastId });
      } catch (err) {
        toast.error(err instanceof Error ? err.message : `Send to ${dev.name} failed`, { id: toastId });
      } finally {
        window.setTimeout(() => {
          setProgressById((p) => {
            const next = { ...p };
            delete next[dev.id];
            return next;
          });
        }, 700);
      }
    },
    [sendToLocalSendWithPinRetry]
  );

  const handleDropOnTile = React.useCallback(
    async (e: React.DragEvent, dev: NearbyDevice) => {
      e.preventDefault();
      e.stopPropagation();
      setDragTargetId(null);

      // 1. Check if user dragged an existing Vault file row
      const vaultFileId = e.dataTransfer.getData("application/x-goshare-file-id");
      const vaultFileName = e.dataTransfer.getData("application/x-goshare-file-name") || "file";
      if (vaultFileId) {
        if (dev.kind === "localsend_device") {
          await handleSendVaultFileToLocalSend(dev, vaultFileId, vaultFileName);
          return;
        }
        setProgressById((p) => ({ ...p, [dev.id]: 40 }));
        const toastId = toast.loading(`Sending "${vaultFileName}" to ${dev.name}…`);
        try {
          if (dev.kind === "client_device") {
            await api.beamFileToDevice(dev.id, vaultFileId);
            toast.success(`Offered "${vaultFileName}" to ${dev.name}`, { id: toastId });
          } else if (dev.kind === "mesh_node") {
            const res = await api.pushFile(vaultFileId, dev.id);
            toast.success(
              res.queued ? `Queued "${vaultFileName}" for ${dev.name}` : `Sent "${vaultFileName}" to ${dev.name}`,
              { id: toastId }
            );
          }
          setProgressById((p) => ({ ...p, [dev.id]: 100 }));
        } catch (err) {
          toast.error(err instanceof Error ? err.message : `Send to ${dev.name} failed`, { id: toastId });
        } finally {
          window.setTimeout(() => {
            setProgressById((p) => {
              const next = { ...p };
              delete next[dev.id];
              return next;
            });
          }, 700);
        }
        return;
      }

      // 2. Otherwise extract OS files dropped onto the device tile
      if (e.dataTransfer) {
        const entries = await extractDroppedFiles(e.dataTransfer);
        if (entries.length > 0) {
          await sendFilesToDevice(
            dev,
            entries.map((it) => it.file)
          );
        }
      }
    },
    [sendFilesToDevice, handleSendVaultFileToLocalSend]
  );

  const handlePairNode = React.useCallback(
    async (dev: NearbyDevice, code: string) => {
      const targetURL = dev.url || (dev.ip ? `https://${dev.ip}:8443` : "");
      if (!isSafeHTTPURL(targetURL)) {
        toast.error("Node does not advertise a valid URL to pair with");
        return;
      }
      try {
        await api.acceptPairing(targetURL, code);
        toast.success(`Paired with ${dev.name}`);
        await Promise.all([loadNearby(), refreshPeers()]);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Pairing failed");
      }
    },
    [loadNearby, refreshPeers]
  );

  const handleDisconnectDevice = React.useCallback(
    async (dev: NearbyDevice) => {
      try {
        await api.disconnectDevice(dev.id);
        toast.success(`Signed out ${dev.name}`);
        await Promise.all([loadNearby(), refreshConnectedDevices()]);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Could not sign out device");
      }
    },
    [loadNearby, refreshConnectedDevices]
  );

  const handleBeamUrl = React.useCallback(async (dev: NearbyDevice, raw: string) => {
    try {
      const isUrl = isSafeHTTPURL(raw);
      await api.beamToNodes({
        url: isUrl ? raw : undefined,
        note: isUrl ? undefined : raw,
        target_node_id: dev.id,
      });
      toast.success(`Beamed to ${dev.name}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Beam failed");
    }
  }, []);

  const selfLANURL = React.useMemo(() => {
    const urls = selfNode?.urls || [];
    const direct = urls.find((u) => isSafeHTTPURL(u) && !u.includes(".local") && !u.includes("127.0.0.1") && !u.includes("localhost"));
    return direct || (typeof window !== "undefined" ? window.location.origin : "");
  }, [selfNode?.urls]);

  const handleCopyLAN = async () => {
    if (!selfLANURL) return;
    const ok = await safeCopyText(selfLANURL);
    if (ok) {
      setCopiedLAN(true);
      toast.success("Copied direct LAN URL");
      window.setTimeout(() => setCopiedLAN(false), 1500);
    }
  };

  const handleConnectClick = () => {
    if (onConnectPhone) {
      onConnectPhone();
    } else if (typeof window !== "undefined") {
      window.dispatchEvent(new Event("goshare:open-connect-phone"));
    }
  };

  const mdnsInactive = Boolean(discovery && !discovery.mdns_active);
  const showEmptyTip = !mdnsInactive && visibleDevices.length === 0;

  return (
    <section
      aria-label="Nearby devices"
      className={cn("rounded-xl border border-border/80 bg-card/60 p-3.5 sm:p-4", className)}
    >
      {/* Non-wrapping header row: Scan Now stays pinned top-right at all viewports */}
      <div className="flex items-center justify-between gap-2">
        <div className="flex min-w-0 flex-1 items-center gap-2">
          {collapsible ? (
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              className="inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold tracking-tight text-foreground"
            >
              <Radio className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
              <span>Nearby Devices</span>
              <span className="font-mono text-[11px] font-normal text-muted-foreground tabular-nums">
                ({visibleDevices.length})
              </span>
              <ChevronDown
                className={cn(
                  "h-3.5 w-3.5 text-muted-foreground transition-transform duration-150",
                  collapsed && "-rotate-90"
                )}
              />
            </button>
          ) : (
            <div className="inline-flex shrink-0 items-center gap-1.5 text-xs font-semibold tracking-tight text-foreground">
              <Radio className="h-3.5 w-3.5 shrink-0 text-emerald-500" />
              <span>Nearby Devices</span>
              <span className="font-mono text-[11px] font-normal text-muted-foreground tabular-nums">
                ({visibleDevices.length})
              </span>
            </div>
          )}

          <div className="hidden min-w-0 md:inline-flex">
            <DiscoveryStatusPill discovery={discovery} />
          </div>
        </div>

        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-8 shrink-0 gap-1.5 px-2 text-xs text-muted-foreground hover:text-foreground sm:h-7"
          disabled={scanning}
          onClick={() => void handleScanNow()}
        >
          <RefreshCw className={cn("h-3 w-3 shrink-0", scanning && "animate-spin motion-reduce:animate-none")} />
          <span>{scanning ? "Scanning…" : "Scan Now"}</span>
        </Button>
      </div>

      {/* Compact discovery pill below header on mobile/tablet so Scan Now never wraps */}
      {!collapsed && (
        <div className="mt-1.5 md:hidden">
          <DiscoveryStatusPill discovery={discovery} compact />
        </div>
      )}

      {!collapsed && (
        <div className="mt-3 space-y-3">
          <div className="relative">
            <div className="no-scrollbar flex snap-x snap-mandatory scroll-px-1 items-stretch gap-2.5 overflow-x-auto overscroll-x-contain pb-1 pr-6">
              {visibleDevices.map((dev) => (
                <DeviceTile
                  key={`${dev.kind}:${dev.id}`}
                  device={dev}
                  dragTarget={dragTargetId === dev.id}
                  progressPct={typeof progressById[dev.id] === "number" ? progressById[dev.id] : null}
                  onDragOverTile={(e) => {
                    e.preventDefault();
                    e.stopPropagation();
                    if (dragTargetId !== dev.id) setDragTargetId(dev.id);
                  }}
                  onDragLeaveTile={(e) => {
                    if (!e.currentTarget.contains(e.relatedTarget as Node)) {
                      if (dragTargetId === dev.id) setDragTargetId(null);
                    }
                  }}
                  onDropFiles={(e, d) => void handleDropOnTile(e, d)}
                  onSendPickedFiles={(d, picked) => void sendFilesToDevice(d, picked)}
                  onSendVaultFileToLocalSend={handleSendVaultFileToLocalSend}
                  onPairNode={handlePairNode}
                  onDisconnectDevice={handleDisconnectDevice}
                  onOpenClipboard={() => router.push("/clipboard")}
                  onBeamUrl={handleBeamUrl}
                />
              ))}

              {/* + Connect Phone chip (matched 128px height & slot alignment) */}
              <button
                type="button"
                onClick={handleConnectClick}
                className="flex h-[128px] w-[112px] shrink-0 snap-start flex-col items-center justify-between rounded-xl border border-dashed border-border/90 bg-background/40 px-2.5 py-3 text-center transition-[border-color,background-color,transform] duration-150 ease-out-quint hover:border-foreground/40 hover:bg-secondary/40 active:scale-[0.97]"
              >
                <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-dashed border-border text-muted-foreground">
                  <Plus className="h-5 w-5" />
                </span>
                <div className="flex w-full flex-col items-center gap-0.5">
                  <span className="w-full truncate text-xs font-medium text-foreground">Connect Phone</span>
                  <div className="flex min-h-[30px] items-start justify-center">
                    <span className="text-[10px] leading-tight text-muted-foreground">1-scan QR</span>
                  </div>
                </div>
              </button>
            </div>
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-y-0 right-0 w-8 bg-gradient-to-l from-card/90 to-transparent"
            />
          </div>

          {mdnsInactive && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-[11px] text-muted-foreground">
              <div className="flex min-w-0 flex-1 items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-500" />
                <div className="min-w-0 space-y-0.5 leading-relaxed">
                  {discovery?.last_error && (
                    <p className="break-words font-medium text-amber-700 dark:text-amber-400">
                      {discovery.last_error}
                    </p>
                  )}
                  <p>
                    On macOS, check System Settings → Privacy &amp; Security → Local Network and Network → Firewall →
                    Options (allow go-share).
                  </p>
                </div>
              </div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-8 shrink-0 gap-1.5 px-2.5 text-[11px] sm:h-7"
                onClick={() => void handleCopyLAN()}
              >
                {copiedLAN ? <Check className="gs-check-pop h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                Copy Direct LAN URL
              </Button>
            </div>
          )}

          {showEmptyTip && (
            <div className="space-y-2 rounded-lg border border-border/60 bg-background/50 px-3 py-2 text-[11px] text-muted-foreground">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-2">
                  <Wifi className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                  <p className="min-w-0 leading-relaxed">
                    Drag files onto any phone, paired node, or LocalSend tile to beam directly.
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <button
                    type="button"
                    aria-expanded={macChecklistOpen}
                    onClick={() => setMacChecklistOpen((v) => !v)}
                    className="inline-flex h-8 items-center gap-1 rounded-md px-2 text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground sm:h-7"
                  >
                    <span>Not seeing a Mac?</span>
                    <ChevronDown
                      className={cn(
                        "h-3 w-3 transition-transform duration-150",
                        macChecklistOpen && "rotate-180"
                      )}
                    />
                  </button>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-8 shrink-0 gap-1.5 px-2.5 text-[11px] sm:h-7"
                    onClick={() => void handleCopyLAN()}
                  >
                    {copiedLAN ? (
                      <Check className="gs-check-pop h-3 w-3 text-emerald-500" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    Copy LAN URL
                  </Button>
                </div>
              </div>
              {macChecklistOpen && (
                <p className="border-t border-border/60 pt-2 leading-relaxed">
                  On macOS, allow Go-Share in <strong>System Settings → Privacy &amp; Security → Local Network</strong>{" "}
                  and <strong>Network → Firewall → Options</strong> (disable Stealth Mode if blocked).
                </p>
              )}
            </div>
          )}
        </div>
      )}

      {/* LocalSend Remote PIN Dialog (triggered cleanly when peer responds 401 PIN required) */}
      <Dialog open={pinPrompt.open} onOpenChange={(o) => !o && handlePinCancel()}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-base">
              <KeyRound className="h-4 w-4 text-emerald-500" /> LocalSend PIN Required
            </DialogTitle>
            <DialogDescription className="text-xs">
              {pinPrompt.message}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handlePinSubmit} className="space-y-4">
            <Input
              autoFocus
              type="password"
              autoComplete="one-time-code"
              enterKeyHint="send"
              placeholder={`Enter PIN for ${pinPrompt.peerName}`}
              className="font-mono text-base tracking-widest sm:text-sm"
              value={pinValue}
              onChange={(e) => setPinValue(e.target.value)}
            />
            <DialogFooter>
              <Button type="button" variant="outline" size="sm" onClick={handlePinCancel}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={!pinValue.trim()}>
                Send with PIN
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </section>
  );
}
