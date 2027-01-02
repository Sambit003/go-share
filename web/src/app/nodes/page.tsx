"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import {
  Camera,
  Check,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Link2Off,
  Pencil,
  RefreshCw,
  Send,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { DiscoveryStatusPill } from "@/components/nearby-devices-strip";
import { useAuth, useMesh, useSecurityUX, useSSE } from "@/components/providers";
import { RenameDeviceDialog } from "@/components/rename-device-dialog";
import { SoftwareUpdatesCard } from "@/components/software-updates-card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, DiscoveryTelemetry, MeshPKIStatus, MeshTransferJob, NearbyDevice, NodeInfo, PairingOffer } from "@/lib/api";
import { isSafeHTTPURL, safeCopyText } from "@/lib/preview";
import { cn, formatDateTime, truncateHash } from "@/lib/utils";

const QRScannerDialog = dynamic(
  () => import("@/components/qr-scanner-dialog").then((m) => m.QRScannerDialog),
  { ssr: false }
);

const MAX_DISPLAY_TRANSFERS = 50;

function directLANURL(urls?: string[]): string {
  if (!urls || urls.length === 0) return "";
  const safe = urls.filter((u) => isSafeHTTPURL(u));
  if (safe.length === 0) return "";
  const direct = safe.find((u) => !u.includes(".local") && !u.includes("127.0.0.1") && !u.includes("localhost"));
  return direct || safe[0];
}

function normalizeTransport(raw?: string): "lan" | "overlay" | null {
  const t = (raw || "").toLowerCase();
  if (t === "overlay" || t === "wan_overlay") return "overlay";
  if (t === "lan" || t === "lan_direct") return "lan";
  return null;
}

function MeshNodesWorkspace() {
  const { isAdmin, setupStatus } = useAuth();
  const { selfNode, peers, refreshPeers, peerDisplayName } = useMesh();
  const { eventTick } = useSSE();
  const { privacyMode, requestSudo } = useSecurityUX();
  const [offer, setOffer] = React.useState<PairingOffer | null>(null);
  const [offerRevealed, setOfferRevealed] = React.useState(!privacyMode);
  const [offerSecsLeft, setOfferSecsLeft] = React.useState(0);
  const [discovery, setDiscovery] = React.useState<DiscoveryTelemetry | null>(selfNode?.discovery || null);
  const [nearbyMetaById, setNearbyMetaById] = React.useState<Record<string, { transport?: string; overlay_fqdn?: string }>>({});
  const [scanningNow, setScanningNow] = React.useState(false);
  const [cancellingOffer, setCancellingOffer] = React.useState(false);
  const [peerURL, setPeerURL] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const [expectedFP, setExpectedFP] = React.useState("");
  const [expectedRootCAFP, setExpectedRootCAFP] = React.useState("");
  const [pkiStatus, setPkiStatus] = React.useState<MeshPKIStatus | null>(null);
  const [scannerOpen, setScannerOpen] = React.useState(false);
  const [transfers, setTransfers] = React.useState<MeshTransferJob[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [beamOpen, setBeamOpen] = React.useState(false);
  const [beamTargetId, setBeamTargetId] = React.useState<string>("*");
  const [beamURL, setBeamURL] = React.useState("");
  const [beamNote, setBeamNote] = React.useState("");
  const [beamBusy, setBeamBusy] = React.useState(false);
  const [renameTarget, setRenameTarget] = React.useState<NodeInfo | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const loadTransfers = React.useCallback(async () => {
    try {
      const res = await api.listTransfers();
      setTransfers(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  const syncNearbyMeta = React.useCallback((devs?: NearbyDevice[]) => {
    if (!devs) return;
    const next: Record<string, { transport?: string; overlay_fqdn?: string }> = {};
    for (const d of devs) {
      if (d.kind === "mesh_node") {
        next[d.id] = { transport: d.transport, overlay_fqdn: d.overlay_fqdn };
      }
    }
    setNearbyMetaById(next);
  }, []);

  const loadPKI = React.useCallback(async () => {
    if (setupStatus?.tls_mode === "off") {
      setPkiStatus(null);
      return;
    }
    try {
      const st = await api.getPKIStatus();
      setPkiStatus(st);
    } catch {
      // ignore if TLS/PKI unavailable
    }
  }, [setupStatus?.tls_mode]);

  // Initial load on mount
  React.useEffect(() => {
    void refreshPeers();
    void loadTransfers();
    void loadPKI();
    api
      .getNearby()
      .then((res) => {
        if (res.discovery) setDiscovery(res.discovery);
        syncNearbyMeta(res.devices);
      })
      .catch(() => {});
  }, [refreshPeers, loadTransfers, loadPKI, syncNearbyMeta]);

  React.useEffect(() => {
    if (selfNode?.discovery) setDiscovery(selfNode.discovery);
  }, [selfNode?.discovery]);

  // Only refresh transfers on transfer_progress (providers.tsx already refreshes peers on mesh.peer_online)
  const transferTick = eventTick["mesh.transfer_progress"] || 0;
  React.useEffect(() => {
    if (transferTick > 0) {
      void loadTransfers();
    }
  }, [transferTick, loadTransfers]);

  // Clear one-time pairing offer automatically once expired + tick live countdown
  React.useEffect(() => {
    if (!offer?.expires_at) {
      setOfferSecsLeft(0);
      setOfferRevealed(!privacyMode);
      return;
    }
    setOfferRevealed(!privacyMode);
    const expiresMs = Date.parse(offer.expires_at);
    if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
      setOffer(null);
      return;
    }
    const updateLeft = () => {
      const secs = Math.max(0, Math.ceil((expiresMs - Date.now()) / 1000));
      setOfferSecsLeft(secs);
      if (secs <= 0) {
        setOffer(null);
      }
    };
    updateLeft();
    const interval = window.setInterval(updateLeft, 1000);
    return () => window.clearInterval(interval);
  }, [offer?.expires_at, privacyMode]);

  React.useEffect(() => {
    setOfferRevealed(!privacyMode);
  }, [privacyMode]);

  const offerQRSrc = React.useMemo(
    () => (offer?.qr_svg ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(offer.qr_svg)}` : ""),
    [offer?.qr_svg]
  );

  const copyValue = React.useCallback((key: string, val: string, label: string) => {
    if (!val) return;
    void safeCopyText(val).then((ok) => {
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
      setCopiedKey(key);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1500);
      toast.success(`${label} copied`);
    });
  }, []);

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      const [nearbyRes] = await Promise.all([
        api.getNearby().catch(() => null),
        refreshPeers(),
        loadTransfers(),
      ]);
      if (nearbyRes?.discovery) setDiscovery(nearbyRes.discovery);
      syncNearbyMeta(nearbyRes?.devices);
    } finally {
      setRefreshing(false);
    }
  };

  const handleScanNow = async () => {
    setScanningNow(true);
    try {
      const res = await api.scanNearby();
      if (res.discovery) setDiscovery(res.discovery);
      syncNearbyMeta(res.devices);
      await refreshPeers();
      toast.success("Scanned LAN for Go-Share peers");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "LAN scan failed");
    } finally {
      setScanningNow(false);
    }
  };

  const handleStartPairing = async () => {
    const sudoToken = await requestSudo({
      title: "Confirm Password to Show Pairing Code",
      description:
        "Anyone who enters this 6-digit code can connect their device and sync with your account.",
    });
    if (!sudoToken) return;
    setBusy(true);
    try {
      const res = await api.startPairing(300, sudoToken);
      setOffer(res);
      setOfferRevealed(!privacyMode);
      toast.success("6-digit pairing window opened");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to start pairing");
    } finally {
      setBusy(false);
    }
  };

  const handleCancelPairing = async () => {
    setCancellingOffer(true);
    try {
      await api.cancelPairing();
      setOffer(null);
      setOfferRevealed(false);
      toast.success("Pairing offer revoked immediately");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to revoke pairing offer");
    } finally {
      setCancellingOffer(false);
    }
  };

  const handleAcceptPairing = async () => {
    const targetURL = peerURL.trim();
    const targetCode = pairCode.trim();
    const targetFP = expectedFP.trim();
    const targetCAFP = expectedRootCAFP.trim();
    if (!isSafeHTTPURL(targetURL) || targetCode.length !== 6) {
      toast.error("Enter a valid http(s) peer URL and 6-digit pairing code");
      return;
    }
    setBusy(true);
    try {
      const paired = await api.acceptPairing(
        targetURL,
        targetCode,
        targetFP || undefined,
        targetCAFP || undefined
      );
      setPairCode("");
      setPeerURL("");
      setExpectedFP("");
      setExpectedRootCAFP("");
      toast.success(`Connected to ${paired.name || paired.node_id}`);
      await Promise.all([refreshPeers(), loadPKI()]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Pairing failed");
    } finally {
      setBusy(false);
    }
  };

  // Fill pairing fields from QR (including root_ca_fp & pqc_fp pins) and let the user confirm with "Pair Node"
  const handleScannedPairingQR = React.useCallback((raw: string) => {
    try {
      const parsed = JSON.parse(raw) as { url?: string; code?: string; pqc_fp?: string; root_ca_fp?: string };
      if (isSafeHTTPURL(parsed.url) && parsed.code && /^\d{6}$/.test(parsed.code)) {
        setPeerURL(parsed.url);
        setPairCode(parsed.code);
        setExpectedFP(typeof parsed.pqc_fp === "string" ? parsed.pqc_fp : "");
        setExpectedRootCAFP(typeof parsed.root_ca_fp === "string" ? parsed.root_ca_fp : "");
        toast.info(`Scanned pinned pairing QR for ${parsed.url} — review and tap "Pair Node" to confirm`);
        return;
      }
    } catch {
      // Not JSON; check if it's a direct LAN URL
    }
    if (isSafeHTTPURL(raw)) {
      setPeerURL(raw.trim());
      toast.info("Filled peer URL from QR — enter its 6-digit code");
      return;
    }
    toast.error("Unrecognized pairing QR code");
  }, []);

  const handleRenameSave = async (name: string) => {
    const target = renameTarget;
    if (!target) return;
    const updated = await api.renameMeshPeer(target.node_id, name, false);
    toast.success(privacyMode ? "Device renamed" : `Renamed to "${updated?.name || name}"`);
    await refreshPeers();
  };

  const handleRenameReset = async () => {
    const target = renameTarget;
    if (!target) return;
    const updated = await api.renameMeshPeer(target.node_id, "", true);
    const fallbackLabel = updated?.name || target.hostname || target.node_id;
    toast.success(privacyMode ? "Device name reset" : `Reset to "${fallbackLabel}"`);
    await refreshPeers();
  };

  const handleUnpair = React.useCallback(
    async (nodeId: string, name: string) => {
      const sudoToken = await requestSudo({
        title: `Confirm Password to Disconnect ${name}`,
        description: "Disconnecting this device stops syncing files and clipboard with it.",
      });
      if (!sudoToken) return;
      try {
        await api.unpairPeer(nodeId, sudoToken);
        toast.success(`Unpaired ${name}`);
        await refreshPeers();
        await loadTransfers();
      } catch (err) {
        toast.error(err instanceof Error ? err.message : "Unpair failed");
      }
    },
    [refreshPeers, loadTransfers, requestSudo]
  );

  const handleCancelTransfer = async (id: string) => {
    try {
      await api.cancelTransfer(id);
      toast.success("Transfer cancelled");
      await loadTransfers();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Cancel failed");
    }
  };

  const openBeamModal = (targetId: string) => {
    setBeamTargetId(targetId);
    setBeamOpen(true);
  };

  const handleBeamSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const raw = beamURL.trim();
    const note = beamNote.trim();
    if (!raw && !note) {
      toast.error("Enter a URL (https://...) or note to beam");
      return;
    }
    if (raw && !isSafeHTTPURL(raw)) {
      toast.error("URL must start with http:// or https://");
      return;
    }
    setBeamBusy(true);
    try {
      const res = await api.beamToNodes({
        url: raw || undefined,
        note: note || undefined,
        target_node_id: beamTargetId === "*" ? undefined : beamTargetId,
        all: beamTargetId === "*",
      });
      if (res.delivered.length > 0) {
        toast.success(
          `Sent to ${res.delivered.length} device${res.delivered.length === 1 ? "" : "s"}`
        );
        setBeamURL("");
        setBeamNote("");
        setBeamOpen(false);
      } else {
        toast.error(res.failed[0]?.error || "None of your other devices are reachable right now");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Beam failed");
    } finally {
      setBeamBusy(false);
    }
  };

  const pairedPeers = React.useMemo(() => peers.filter((p) => p.paired), [peers]);
  const nearbyUnpairedPeers = React.useMemo(() => peers.filter((p) => !p.paired), [peers]);
  const selfLANURL = directLANURL(selfNode?.urls) || (typeof window !== "undefined" ? window.location.origin : "");
  const visibleTransfers = React.useMemo(() => transfers.slice(0, MAX_DISPLAY_TRANSFERS), [transfers]);

  return (
    <div className="space-y-10">
      {/* Canvas Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-[-0.03em]">My Devices</h1>
          <p className="mt-1 truncate text-sm text-muted-foreground">
            {selfNode?.name || "This Device"} · {selfNode?.os}/{selfNode?.arch} · {selfNode?.version || "dev"}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {pairedPeers.length > 0 && (
            <Button size="sm" onClick={() => openBeamModal("*")}>
              <Send className="h-3.5 w-3.5" /> Send Link
            </Button>
          )}
          <Button variant="outline" size="sm" disabled={refreshing} onClick={() => void handleManualRefresh()}>
            <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin motion-reduce:animate-none")} /> Refresh
          </Button>
        </div>
      </div>

      {/* Borderless Hairline Identity Strip */}
      <div className="space-y-4 border-b border-border/60 pb-8">
        <dl className="grid grid-cols-1 gap-6 sm:grid-cols-3">
          <div className="min-w-0 space-y-1">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Wi-Fi Address</dt>
            <dd className="flex items-center gap-1.5">
              <span className="min-w-0 truncate font-mono text-sm font-medium text-foreground">{selfLANURL || "—"}</span>
              <Button
                variant="ghost"
                size="icon"
                className="h-8 w-8 shrink-0 text-muted-foreground hover:text-foreground"
                aria-label="Copy Wi-Fi address"
                title="Copy Wi-Fi address"
                onClick={() => copyValue("self-url", selfLANURL, "Wi-Fi address")}
              >
                {copiedKey === "self-url" ? (
                  <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                ) : (
                  <Copy className="h-3.5 w-3.5" />
                )}
              </Button>
            </dd>
            <p className="truncate font-mono text-xs text-muted-foreground">{selfNode?.hostname || "—"}</p>
          </div>

          <div className="min-w-0 space-y-1">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">This Device</dt>
            <dd className="flex flex-wrap items-center gap-2">
              <span className="truncate text-sm font-medium text-foreground">{selfNode?.name || "This Device"}</span>
              {pkiStatus && (
                <Badge variant={pkiStatus.role === "founder" ? "default" : pkiStatus.role === "standby" ? "success" : "secondary"}>
                  {pkiStatus.role === "founder" ? "Primary" : pkiStatus.role === "standby" ? "Backup" : "Device"}
                </Badge>
              )}
            </dd>
            <div className="pt-0.5">
              <DiscoveryStatusPill discovery={discovery} />
            </div>
          </div>

          <div className="min-w-0 space-y-1">
            <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Device Identity</dt>
            <dd className="text-sm font-medium text-foreground">Verified &amp; tamper-checked</dd>
            <p className="text-xs text-muted-foreground">Protected across your Wi-Fi</p>
          </div>
        </dl>

        <details className="group border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
          <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
            <span>Technical details</span>
            <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
            <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
          </summary>
          <dl className="mt-2 grid grid-cols-1 gap-2 pb-1 font-mono text-[11px] sm:grid-cols-2">
            <div className="flex items-center justify-between gap-2 rounded-md border border-border/60 bg-card/50 px-2.5 py-1.5">
              <dt className="shrink-0 text-muted-foreground">Node ID</dt>
              <dd className="min-w-0 truncate text-foreground">{selfNode?.node_id || "—"}</dd>
            </div>
            <div className="flex items-center justify-between gap-2 rounded-md border border-border/60 bg-card/50 px-2.5 py-1.5">
              <dt className="shrink-0 text-muted-foreground">ML-DSA-87 Key</dt>
              <dd className="flex min-w-0 items-center gap-1">
                <span className="min-w-0 truncate text-foreground">{truncateHash(selfNode?.signing_key_fp, 10, 6)}</span>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 shrink-0 text-muted-foreground hover:text-foreground"
                  aria-label="Copy ML-DSA-87 Fingerprint"
                  title="Copy FIPS 204 ML-DSA-87 Fingerprint"
                  onClick={() => copyValue("self-fp", selfNode?.signing_key_fp || "", "Fingerprint")}
                >
                  {copiedKey === "self-fp" ? (
                    <Check className="gs-check-pop h-3 w-3 text-signal-ink" />
                  ) : (
                    <Copy className="h-3 w-3" />
                  )}
                </Button>
              </dd>
            </div>
          </dl>
        </details>
      </div>

      {/* Connected Devices Section (paired only) */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-sm font-semibold tracking-[-0.025em] text-foreground">
            Connected Devices <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">{pairedPeers.length}</span>
          </h2>
          <p className="text-xs text-muted-foreground">Devices that share your files and clipboard</p>
        </div>

        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {pairedPeers.length === 0 ? (
            <div className="space-y-1 px-6 py-8 text-center">
              <p className="text-sm font-medium text-foreground">No connected devices yet</p>
              <p className="mx-auto max-w-md text-xs leading-relaxed text-muted-foreground">
                Pair a device from Nearby on Wi-Fi below, or use Show Pairing Code / Connect Another Device.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-border/60">
              {pairedPeers.map((p) => {
                const lanURL = directLANURL(p.urls);
                const mdnsURL = p.urls?.find((u) => isSafeHTTPURL(u) && u.includes(".local"));
                const peerMeta = nearbyMetaById[p.node_id];
                const rawTransport = peerMeta?.transport || (p as { transport?: string }).transport;
                const transportKind = p.online ? normalizeTransport(rawTransport) : null;
                const peerLabel = p.name || p.hostname || p.node_id;
                return (
                  <div
                    key={p.node_id}
                    className="flex flex-col justify-between gap-3 px-4 py-4 transition-colors duration-150 hover:bg-secondary/25 sm:flex-row sm:items-center sm:px-5"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className="min-w-0 max-w-full truncate text-sm font-medium text-foreground"
                          title={peerLabel}
                        >
                          {peerLabel}
                        </span>
                        <Badge variant="default">Paired</Badge>
                        <span
                          className={cn(
                            "shrink-0 font-mono text-xs",
                            p.online ? "text-foreground/80" : "text-muted-foreground"
                          )}
                        >
                          {p.online ? "Online" : "Offline"}
                        </span>
                        {transportKind === "lan" && (
                          <Badge variant="outline" className="text-[10px]">
                            Same Wi-Fi
                          </Badge>
                        )}
                        {transportKind === "overlay" && (
                          <Badge variant="outline" className="text-[10px]">
                            <Globe className="h-2.5 w-2.5 shrink-0" />
                            Private VPN
                          </Badge>
                        )}
                      </div>

                      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-xs text-muted-foreground">
                        {lanURL ? (
                          <a
                            href={lanURL}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={cn(
                              "inline-flex max-w-full items-center gap-1 text-foreground/80 underline-offset-4 hover:text-foreground hover:underline",
                              privacyMode && "select-none blur-[4px]"
                            )}
                          >
                            <span className="min-w-0 truncate">{lanURL}</span>
                            <ExternalLink className="h-3 w-3 shrink-0 opacity-60" />
                          </a>
                        ) : (
                          <span>No reachable URL</span>
                        )}
                        {mdnsURL && mdnsURL !== lanURL && (
                          <span className={cn("max-w-full truncate", privacyMode && "select-none blur-[4px]")}>
                            {mdnsURL}
                          </span>
                        )}
                        <span className="shrink-0">
                          {p.os}/{p.arch}
                          {p.version ? ` · ${p.version}` : ""}
                        </span>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      {isAdmin && (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => setRenameTarget(p)}
                          title={privacyMode ? "Rename device" : `Rename ${peerLabel}`}
                        >
                          <Pencil className="h-3.5 w-3.5" /> Rename
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => openBeamModal(p.node_id)}
                        title={`Send a link or note to ${p.name || p.node_id}`}
                      >
                        <Send className="h-3.5 w-3.5" /> Send Link
                      </Button>
                      <HoldButton
                        onConfirm={() => handleUnpair(p.node_id, p.name || p.node_id)}
                        holdingLabel={
                          <>
                            <Link2Off className="h-3.5 w-3.5" /> Unpairing...
                          </>
                        }
                      >
                        <Link2Off className="h-3.5 w-3.5" /> Hold to Unpair
                      </HoldButton>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Nearby on Wi-Fi (unpaired discovered devices) */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-sm font-semibold tracking-[-0.025em] text-foreground">
            Nearby on Wi-Fi <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">{nearbyUnpairedPeers.length}</span>
          </h2>
          <p className="text-xs text-muted-foreground">Ready to pair</p>
        </div>

        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {nearbyUnpairedPeers.length === 0 ? (
            <div className="space-y-4 px-6 py-10 text-center">
              <div className="space-y-1">
                <p className="text-sm font-medium text-foreground">No other Go-Share devices discovered on this Wi-Fi yet</p>
                <p className="mx-auto max-w-md text-xs leading-relaxed text-muted-foreground">
                  Not seeing a Mac or nearby computer? Check the quick checklist below, scan again, or connect directly
                  with its Wi-Fi address.
                </p>
              </div>
              <ol className="mx-auto max-w-md list-decimal space-y-1 rounded-lg border border-border/60 bg-background/50 px-5 py-3 text-left text-xs text-muted-foreground">
                <li>
                  <strong className="text-foreground">macOS Local Network Privacy:</strong> System Settings → Privacy &amp;
                  Security → Local Network → allow Go-Share / your terminal.
                </li>
                <li>
                  <strong className="text-foreground">Firewall:</strong> Network → Firewall → Options → allow incoming
                  connections for <code className="font-mono">go-share</code>.
                </li>
                <li>
                  <strong className="text-foreground">Same Wi-Fi network:</strong> Ensure guest Wi-Fi client isolation is
                  disabled.
                </li>
              </ol>
              <div className="flex flex-wrap items-center justify-center gap-2">
                <Button size="sm" variant="default" disabled={scanningNow} onClick={() => void handleScanNow()}>
                  <RefreshCw className={cn("h-3.5 w-3.5", scanningNow && "animate-spin motion-reduce:animate-none")} />
                  {scanningNow ? "Scanning…" : "Scan Now"}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => copyValue("self-url-empty", selfLANURL, "Direct Wi-Fi address")}
                >
                  {copiedKey === "self-url-empty" ? (
                    <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  Copy Wi-Fi Address
                </Button>
              </div>
            </div>
          ) : (
            <div className="divide-y divide-border/60">
              {nearbyUnpairedPeers.map((p) => {
                const lanURL = directLANURL(p.urls);
                const mdnsURL = p.urls?.find((u) => isSafeHTTPURL(u) && u.includes(".local"));
                const peerMeta = nearbyMetaById[p.node_id];
                const rawTransport = peerMeta?.transport || (p as { transport?: string }).transport;
                const transportKind = p.online ? normalizeTransport(rawTransport) : null;
                const peerLabel = p.name || p.hostname || p.node_id;
                return (
                  <div
                    key={p.node_id}
                    className="flex flex-col justify-between gap-3 px-4 py-4 transition-colors duration-150 hover:bg-secondary/25 sm:flex-row sm:items-center sm:px-5"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className="min-w-0 max-w-full truncate text-sm font-medium text-foreground"
                          title={peerLabel}
                        >
                          {peerLabel}
                        </span>
                        <Badge variant="outline">Ready to pair</Badge>
                        {transportKind === "lan" && (
                          <Badge variant="outline" className="text-[10px]">
                            Same Wi-Fi
                          </Badge>
                        )}
                        {transportKind === "overlay" && (
                          <Badge variant="outline" className="text-[10px]">
                            <Globe className="h-2.5 w-2.5 shrink-0" />
                            Private VPN
                          </Badge>
                        )}
                      </div>

                      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-xs text-muted-foreground">
                        {lanURL ? (
                          <a
                            href={lanURL}
                            target="_blank"
                            rel="noopener noreferrer"
                            className={cn(
                              "inline-flex max-w-full items-center gap-1 text-foreground/80 underline-offset-4 hover:text-foreground hover:underline",
                              privacyMode && "select-none blur-[4px]"
                            )}
                          >
                            <span className="min-w-0 truncate">{lanURL}</span>
                            <ExternalLink className="h-3 w-3 shrink-0 opacity-60" />
                          </a>
                        ) : (
                          <span>No reachable URL</span>
                        )}
                        {mdnsURL && mdnsURL !== lanURL && (
                          <span className={cn("max-w-full truncate", privacyMode && "select-none blur-[4px]")}>
                            {mdnsURL}
                          </span>
                        )}
                        <span className="shrink-0">
                          {p.os}/{p.arch}
                          {p.version ? ` · ${p.version}` : ""}
                        </span>
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-2">
                      {lanURL && (
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => {
                            setPeerURL(lanURL);
                            toast.info(`Filled ${lanURL} — enter its 6-digit code below`);
                          }}
                        >
                          Pair
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Pairing Workspace */}
      <section className="grid grid-cols-1 gap-8 border-t border-border/60 pt-8 lg:grid-cols-2 lg:gap-12">
        <div className="min-w-0 space-y-4">
          <div>
            <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">Show Pairing Code</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Open a 5-minute one-time code to connect another computer or device.
            </p>
          </div>
          <Button variant="outline" size="sm" onClick={handleStartPairing} disabled={busy}>
            <KeyRound className="h-3.5 w-3.5" /> Generate 6-Digit Code
          </Button>
          {offer && (
            <div className="gs-bar-enter flex flex-col items-center gap-3 rounded-xl border border-border bg-card p-5 text-center">
              {offerQRSrc && (
                <div className="relative">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={offerQRSrc}
                    alt="Device pairing QR code"
                    className={cn(
                      "h-36 w-36 rounded-lg border border-border bg-white p-2 transition-[filter] duration-150",
                      (!offerRevealed || privacyMode) && "select-none blur-md"
                    )}
                  />
                  {(!offerRevealed || privacyMode) && (
                    <button
                      type="button"
                      disabled={privacyMode}
                      onClick={() => setOfferRevealed(true)}
                      className="absolute inset-0 flex flex-col items-center justify-center gap-1 rounded-lg bg-background/60 text-xs font-medium text-foreground backdrop-blur-[2px] disabled:cursor-not-allowed"
                    >
                      <Eye className="h-4 w-4" />
                      <span>{privacyMode ? "Masked" : "Reveal Code & QR"}</span>
                    </button>
                  )}
                </div>
              )}
              <div className="w-full space-y-2">
                <div className="flex items-center justify-center gap-2">
                  <p className="font-pixel text-3xl font-semibold tracking-[0.14em] text-foreground tabular-nums">
                    {offerRevealed && !privacyMode
                      ? `${offer.code.slice(0, 3)} ${offer.code.slice(3)}`
                      : "••• •••"}
                  </p>
                  {!privacyMode && (
                    <Button
                      variant="ghost"
                      size="icon"
                      className="h-8 w-8 shrink-0"
                      onClick={() => setOfferRevealed((v) => !v)}
                      aria-label={offerRevealed ? "Hide pairing code & QR" : "Reveal pairing code & QR"}
                      title={offerRevealed ? "Hide pairing code & QR" : "Reveal pairing code & QR"}
                    >
                      {offerRevealed ? (
                        <EyeOff className="h-4 w-4 text-muted-foreground" />
                      ) : (
                        <Eye className="h-4 w-4 text-muted-foreground" />
                      )}
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-8 w-8 shrink-0"
                    onClick={() => copyValue("offer-code", offer.code, "Pairing code")}
                    aria-label="Copy pairing code"
                    title="Copy pairing code (without revealing)"
                  >
                    {copiedKey === "offer-code" ? (
                      <Check className="gs-check-pop h-4 w-4 text-signal-ink" />
                    ) : (
                      <Copy className="h-4 w-4 text-muted-foreground" />
                    )}
                  </Button>
                </div>
                <p className={cn("break-all font-mono text-xs text-muted-foreground", privacyMode && "select-none blur-[4px]")}>
                  {offer.url || selfLANURL}
                </p>
                {offer.root_ca_fingerprint_short && (
                  <p className="font-mono text-[11px] text-muted-foreground">
                    Safety code: <span className="text-foreground">{offer.root_ca_fingerprint_short}</span>
                  </p>
                )}
                <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                  <p className="text-[11px] text-muted-foreground tabular-nums">
                    Expires in {Math.floor(offerSecsLeft / 60)}m {String(offerSecsLeft % 60).padStart(2, "0")}s
                  </p>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    className="h-7 gap-1 px-2 text-xs text-destructive hover:text-destructive"
                    disabled={cancellingOffer}
                    onClick={() => void handleCancelPairing()}
                  >
                    <XCircle className="h-3.5 w-3.5" />
                    {cancellingOffer ? "Revoking..." : "Cancel Offer"}
                  </Button>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="min-w-0 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">Connect Another Device</h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Scan the other device&apos;s QR code or enter its Wi-Fi address and 6-digit code.
              </p>
            </div>
            <Button variant="outline" size="sm" className="shrink-0" onClick={() => setScannerOpen(true)}>
              <Camera className="h-3.5 w-3.5" /> Scan QR
            </Button>
          </div>
          <div className="space-y-2.5">
            <Input
              type="url"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              placeholder="https://192.168.0.129:8443"
              className="text-base sm:text-sm"
              value={peerURL}
              onChange={(e) => setPeerURL(e.target.value)}
            />
            <div className="flex gap-2">
              <Input
                maxLength={6}
                inputMode="numeric"
                autoComplete="one-time-code"
                enterKeyHint="go"
                placeholder="6-digit code"
                className="min-w-0 flex-1 font-mono text-base tracking-widest tabular-nums sm:text-sm"
                value={pairCode}
                onChange={(e) => setPairCode(e.target.value.replace(/\D/g, ""))}
                onKeyDown={(e) => e.key === "Enter" && handleAcceptPairing()}
              />
              <Button onClick={() => handleAcceptPairing()} disabled={busy} className="shrink-0">
                Connect
              </Button>
            </div>
            {(expectedRootCAFP || expectedFP) && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-signal/30 bg-signal/10 px-3 py-1.5 text-[11px] text-signal-ink">
                <span className="truncate font-medium">Safety code verified</span>
                <button
                  type="button"
                  className="underline underline-offset-2 hover:opacity-80"
                  onClick={() => {
                    setExpectedFP("");
                    setExpectedRootCAFP("");
                  }}
                >
                  Clear pin
                </button>
              </div>
            )}
            <details className="group border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
              <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
                <span>Technical details (Safety code)</span>
                <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
                <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
              </summary>
              <div className="mt-2 space-y-2 pb-1">
                {(expectedRootCAFP || expectedFP) && (
                  <p className="break-all font-mono text-[11px] text-foreground/80">
                    Pinned{expectedRootCAFP ? ` CA:${expectedRootCAFP.slice(0, 8)}…` : ""}
                    {expectedFP ? ` PQC:${expectedFP.slice(0, 8)}…` : ""}
                  </p>
                )}
                <div className="space-y-1.5">
                  <label className="block text-[11px] text-muted-foreground">
                    Extra safety code (optional)
                  </label>
                  <Input
                    autoCapitalize="none"
                    autoCorrect="off"
                    placeholder="SHA-256 prefix from the other device"
                    className="font-mono text-base sm:text-xs"
                    value={expectedRootCAFP}
                    onChange={(e) => setExpectedRootCAFP(e.target.value)}
                  />
                </div>
              </div>
            </details>
          </div>
        </div>
      </section>

      {/* Software Updates */}
      <section id="software-updates" className="scroll-mt-20 border-t border-border/60 pt-8">
        <SoftwareUpdatesCard pairedCount={pairedPeers.length} />
      </section>

      {/* Transfer Queue */}
      <section className="space-y-3 border-t border-border/60 pt-8">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">
            Transfer Queue{" "}
            <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">
              {transfers.length}
            </span>
          </h2>
          <p className="text-xs text-muted-foreground">Resumes automatically when offline devices return</p>
        </div>

        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {visibleTransfers.length === 0 ? (
            <p className="px-6 py-8 text-center text-xs text-muted-foreground">No pending or recent device transfers.</p>
          ) : (
            <>
              {/* Stacked mobile cards so Cancel & last_error never clip off-screen at 320px–390px */}
              <div className="divide-y divide-border/60 sm:hidden">
                {visibleTransfers.map((j) => {
                  const fileLabel = j.file_name || j.file_id.slice(0, 8);
                  const targetLabel = peerDisplayName(j.target_node_id);
                  const statusVariant =
                    j.status === "completed"
                      ? "success"
                      : j.status === "failed"
                      ? "destructive"
                      : j.status === "cancelled"
                      ? "secondary"
                      : "warning";
                  const canCancel = j.status === "pending" || j.status === "failed";
                  return (
                    <div key={j.id} className="space-y-2 px-4 py-3.5 transition-colors duration-150 hover:bg-secondary/25">
                      <div className="flex items-start justify-between gap-2">
                        <p
                          className="min-w-0 flex-1 break-words line-clamp-2 text-sm font-medium text-foreground [overflow-wrap:anywhere]"
                          title={fileLabel}
                        >
                          {fileLabel}
                        </p>
                        <Badge variant={statusVariant}>{j.status}</Badge>
                      </div>
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                        <span className="min-w-0 truncate" title={targetLabel}>
                          To <span className="font-medium text-foreground/90">{targetLabel}</span>
                        </span>
                        <span className="shrink-0 font-mono text-[11px] tabular-nums">
                          {j.attempts} attempt{j.attempts === 1 ? "" : "s"}
                        </span>
                      </div>
                      {j.last_error && (
                        <p className="break-words rounded-md border border-destructive/20 bg-destructive/5 px-2.5 py-1.5 text-xs leading-relaxed text-destructive [overflow-wrap:anywhere]">
                          {j.last_error}
                        </p>
                      )}
                      {canCancel && (
                        <div className="flex justify-end pt-0.5">
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-9 gap-1.5 text-xs text-destructive hover:text-destructive"
                            onClick={() => handleCancelTransfer(j.id)}
                          >
                            <XCircle className="h-3.5 w-3.5" /> Cancel Transfer
                          </Button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Desktop table */}
              <div className="hidden sm:block">
                <Table>
                  <TableHeader>
                    <TableRow className="border-border/60 hover:bg-transparent">
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">File</TableHead>
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Target</TableHead>
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Status</TableHead>
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Attempts</TableHead>
                      <TableHead className="text-right text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {visibleTransfers.map((j) => (
                      <TableRow key={j.id} className="border-border/50">
                        <TableCell className="max-w-[220px] truncate text-sm font-medium" title={j.file_name || j.file_id}>
                          {j.file_name || j.file_id.slice(0, 8)}
                        </TableCell>
                        <TableCell className="max-w-[160px] truncate text-xs text-muted-foreground" title={peerDisplayName(j.target_node_id)}>
                          {peerDisplayName(j.target_node_id)}
                        </TableCell>
                        <TableCell>
                          <Badge
                            variant={
                              j.status === "completed"
                                ? "success"
                                : j.status === "failed"
                                ? "destructive"
                                : j.status === "cancelled"
                                ? "secondary"
                                : "warning"
                            }
                          >
                            {j.status}
                          </Badge>
                          {j.last_error && (
                            <p className="mt-1 max-w-xs break-words text-[11px] text-muted-foreground" title={j.last_error}>
                              {j.last_error}
                            </p>
                          )}
                        </TableCell>
                        <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">
                          {j.attempts}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right">
                          {(j.status === "pending" || j.status === "failed") && (
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-7 text-xs text-destructive hover:text-destructive"
                              onClick={() => handleCancelTransfer(j.id)}
                            >
                              <XCircle className="h-3.5 w-3.5" /> Cancel
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </>
          )}
        </div>
      </section>

      {scannerOpen && (
        <QRScannerDialog
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          title="Scan Device Pairing QR"
          description="Point your camera at the 6-digit pairing QR shown on the other Go-Share device."
          onScan={handleScannedPairingQR}
        />
      )}

      <Dialog open={beamOpen} onOpenChange={setBeamOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader className="min-w-0 pr-6">
            <DialogTitle className="truncate">
              Send Link to {beamTargetId === "*" ? `All Devices (${pairedPeers.length})` : peerDisplayName(beamTargetId)}
            </DialogTitle>
            <DialogDescription>
              Sends a verified link or note that pops up on the other device right away.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleBeamSubmit} className="space-y-3">
            <Input
              type="url"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              placeholder="https://example.com/article"
              className="text-base sm:text-sm"
              value={beamURL}
              onChange={(e) => setBeamURL(e.target.value)}
            />
            <Input
              enterKeyHint="send"
              placeholder="Optional note or label"
              className="text-base sm:text-sm"
              value={beamNote}
              onChange={(e) => setBeamNote(e.target.value)}
            />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setBeamOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={beamBusy || (!beamURL.trim() && !beamNote.trim())}>
                <Send className="h-3.5 w-3.5" /> {beamBusy ? "Beaming..." : "Beam Now"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      <RenameDeviceDialog
        open={Boolean(renameTarget)}
        onOpenChange={(open) => {
          if (!open) setRenameTarget(null);
        }}
        title="Rename device"
        description="Give this computer a friendly name so it's easy to spot when sending files."
        currentName={
          renameTarget ? renameTarget.name || renameTarget.hostname || renameTarget.node_id : ""
        }
        placeholder={renameTarget?.hostname || "e.g. Studio MacBook"}
        canReset={Boolean(renameTarget?.custom_name)}
        onSave={handleRenameSave}
        onReset={handleRenameReset}
      />
    </div>
  );
}

export default function NodesPage() {
  return <MeshNodesWorkspace />;
}
