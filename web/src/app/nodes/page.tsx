"use client";

import * as React from "react";
import {
  Camera,
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Link2Off,
  RefreshCw,
  Send,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
import { QRScannerDialog } from "@/components/qr-scanner-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, MeshTransferJob, PairingOffer } from "@/lib/api";
import { cn, formatDateTime, truncateHash } from "@/lib/utils";

function directLANURL(urls?: string[]): string {
  if (!urls || urls.length === 0) return "";
  const direct = urls.find((u) => !u.includes(".local") && !u.includes("127.0.0.1") && !u.includes("localhost"));
  return direct || urls[0];
}

function MeshNodesWorkspace() {
  const { selfNode, peers, refreshPeers, peerDisplayName, eventTick } = useApp();
  const [offer, setOffer] = React.useState<PairingOffer | null>(null);
  const [peerURL, setPeerURL] = React.useState("");
  const [pairCode, setPairCode] = React.useState("");
  const [expectedFP, setExpectedFP] = React.useState("");
  const [scannerOpen, setScannerOpen] = React.useState(false);
  const [transfers, setTransfers] = React.useState<MeshTransferJob[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const [beamOpen, setBeamOpen] = React.useState(false);
  const [beamTargetId, setBeamTargetId] = React.useState<string>("*");
  const [beamURL, setBeamURL] = React.useState("");
  const [beamNote, setBeamNote] = React.useState("");
  const [beamBusy, setBeamBusy] = React.useState(false);

  const loadTransfers = React.useCallback(async () => {
    try {
      const res = await api.listTransfers();
      setTransfers(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  React.useEffect(() => {
    refreshPeers();
    loadTransfers();
  }, [refreshPeers, loadTransfers, eventTick["mesh.peer_online"], eventTick["mesh.transfer_progress"]]);

  const copyValue = (key: string, val: string, label: string) => {
    if (!val) return;
    navigator.clipboard.writeText(val).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500);
    toast.success(`${label} copied`);
  };

  const handleStartPairing = async () => {
    setBusy(true);
    try {
      const res = await api.startPairing(300);
      setOffer(res);
      toast.success("6-digit mutual ML-DSA-87 pairing window opened");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to start pairing");
    } finally {
      setBusy(false);
    }
  };

  const handleAcceptPairing = async (overrideURL?: string, overrideCode?: string, overrideFP?: string) => {
    const targetURL = (overrideURL ?? peerURL).trim();
    const targetCode = (overrideCode ?? pairCode).trim();
    const targetFP = (overrideFP ?? expectedFP).trim();
    if (!targetURL || targetCode.length !== 6) {
      toast.error("Enter a valid peer URL and 6-digit pairing code");
      return;
    }
    setBusy(true);
    try {
      const paired = await api.acceptPairing(targetURL, targetCode, targetFP || undefined);
      setPairCode("");
      setPeerURL("");
      setExpectedFP("");
      toast.success(`Paired with ${paired.name || paired.node_id}`);
      await refreshPeers();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Pairing failed");
    } finally {
      setBusy(false);
    }
  };

  const handleScannedPairingQR = (raw: string) => {
    try {
      const parsed = JSON.parse(raw) as { url?: string; code?: string; pqc_fp?: string };
      if (parsed.url && parsed.code && parsed.code.length === 6) {
        setPeerURL(parsed.url);
        setPairCode(parsed.code);
        setExpectedFP(parsed.pqc_fp || "");
        toast.info(`Scanned pairing QR for ${parsed.url} — verifying ML-DSA-87 handshake…`);
        void handleAcceptPairing(parsed.url, parsed.code, parsed.pqc_fp || "");
        return;
      }
    } catch {
      // Not JSON; check if it's a direct LAN URL
    }
    if (/^https?:\/\//i.test(raw)) {
      setPeerURL(raw);
      toast.info("Filled peer URL from QR — enter its 6-digit code");
      return;
    }
    toast.error("Unrecognized pairing QR code");
  };

  const handleUnpair = async (nodeId: string, name: string) => {
    try {
      await api.unpairPeer(nodeId);
      toast.success(`Unpaired ${name}`);
      await refreshPeers();
      await loadTransfers();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Unpair failed");
    }
  };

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
          `Beamed to ${res.delivered.length} paired node${res.delivered.length === 1 ? "" : "s"}`
        );
        setBeamURL("");
        setBeamNote("");
        setBeamOpen(false);
      } else {
        toast.error(res.failed[0]?.error || "No paired nodes reachable to receive beam");
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Beam failed");
    } finally {
      setBeamBusy(false);
    }
  };

  const pairedPeers = React.useMemo(() => peers.filter((p) => p.paired), [peers]);
  const selfLANURL = directLANURL(selfNode?.urls) || (typeof window !== "undefined" ? window.location.origin : "");

  return (
    <div className="space-y-10">
      {/* Canvas Page Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">LAN Mesh</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {selfNode?.name || "This Node"} · {selfNode?.os}/{selfNode?.arch} · {selfNode?.version || "dev"}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {pairedPeers.length > 0 && (
            <Button size="sm" onClick={() => openBeamModal("*")}>
              <Send className="h-3.5 w-3.5" /> Beam URL
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              refreshPeers();
              loadTransfers();
            }}
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </Button>
        </div>
      </div>

      {/* Borderless Hairline Identity Strip (zero nested cards) */}
      <dl className="grid grid-cols-1 gap-6 border-b border-border/60 pb-8 sm:grid-cols-3">
        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Direct LAN</dt>
          <dd className="flex items-center gap-1.5">
            <span className="truncate font-mono text-sm font-medium text-foreground">{selfLANURL || "—"}</span>
            <Button
              variant="ghost"
              size="icon"
              className="h-6 w-6 shrink-0 text-muted-foreground hover:text-foreground"
              onClick={() => copyValue("self-url", selfLANURL, "Direct LAN URL")}
            >
              {copiedKey === "self-url" ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            </Button>
          </dd>
          <p className="truncate font-mono text-xs text-muted-foreground">{selfNode?.hostname || "—"}</p>
        </div>

        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Node ID</dt>
          <dd className="truncate font-mono text-sm font-medium text-foreground">{selfNode?.node_id || "—"}</dd>
          <p className="text-xs text-muted-foreground">mDNS + direct HTTP liveness</p>
        </div>

        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">ML-DSA-87 Key</dt>
          <dd className="flex items-center gap-1.5">
            <span className="truncate font-mono text-sm font-medium text-foreground">
              {truncateHash(selfNode?.signing_key_fp, 12, 8)}
            </span>
            <Button
              variant="ghost"
              size="icon"
              className="h-6 w-6 shrink-0 text-muted-foreground hover:text-foreground"
              onClick={() => copyValue("self-fp", selfNode?.signing_key_fp || "", "Fingerprint")}
            >
              {copiedKey === "self-fp" ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            </Button>
          </dd>
          <p className="text-xs text-muted-foreground">FIPS 204 verified identity</p>
        </div>
      </dl>

      {/* Peers Section — single clean bordered list */}
      <section className="space-y-3">
        <div className="flex items-baseline justify-between">
          <h2 className="text-sm font-semibold tracking-tight text-foreground">
            Peers <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">{peers.length}</span>
          </h2>
          <p className="text-xs text-muted-foreground">Shared accounts, catalogs &amp; encrypted pushes</p>
        </div>

        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {peers.length === 0 ? (
            <p className="px-6 py-12 text-center text-sm text-muted-foreground">
              No other Go-Share nodes discovered on this LAN yet.
            </p>
          ) : (
            <div className="divide-y divide-border/60">
              {peers.map((p) => {
                const lanURL = directLANURL(p.urls);
                const mdnsURL = p.urls?.find((u) => u.includes(".local"));
                return (
                  <div
                    key={p.node_id}
                    className="flex flex-col justify-between gap-3 px-5 py-4 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={cn(
                            "h-2 w-2 shrink-0 rounded-full",
                            p.online ? "bg-emerald-500" : "bg-muted-foreground/35"
                          )}
                        />
                        <span className="truncate text-sm font-medium text-foreground">
                          {p.name || p.hostname || p.node_id}
                        </span>
                        {p.paired && <Badge variant="default">Paired</Badge>}
                        <span className="text-xs text-muted-foreground">
                          {p.online ? "Online" : "Offline"}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 pl-4.5 font-mono text-xs text-muted-foreground">
                        {lanURL ? (
                          <a
                            href={lanURL}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-foreground/80 hover:text-foreground hover:underline underline-offset-4"
                          >
                            {lanURL} <ExternalLink className="h-3 w-3 shrink-0 opacity-60" />
                          </a>
                        ) : (
                          <span>No reachable URL</span>
                        )}
                        {mdnsURL && mdnsURL !== lanURL && <span className="truncate">{mdnsURL}</span>}
                        <span>
                          {p.os}/{p.arch}
                          {p.version ? ` · ${p.version}` : ""}
                        </span>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-2">
                      {p.paired ? (
                        <>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => openBeamModal(p.node_id)}
                            title={`Beam a URL or note to ${p.name || p.node_id}`}
                          >
                            <Send className="h-3.5 w-3.5" /> Beam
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
                        </>
                      ) : (
                        lanURL && (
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
                        )
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Pairing Workspace — clean 2-column hairline layout directly on canvas */}
      <section className="grid grid-cols-1 gap-8 border-t border-border/60 pt-8 lg:grid-cols-2 lg:gap-12">
        <div className="space-y-4">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">Host a Pairing Code</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Open a 5-minute one-time pairing window on this machine.
            </p>
          </div>
          <Button variant="outline" size="sm" onClick={handleStartPairing} disabled={busy}>
            <KeyRound className="h-3.5 w-3.5" /> Generate 6-Digit Code
          </Button>
          {offer && (
            <div className="flex flex-col items-center gap-3 rounded-xl border border-border bg-card p-5 text-center">
              {offer.qr_svg && (
                /* eslint-disable-next-line @next/next/no-img-element */
                <img
                  src={`data:image/svg+xml;charset=utf-8,${encodeURIComponent(offer.qr_svg)}`}
                  alt="Node pairing QR code"
                  className="h-36 w-36 rounded-lg border border-border bg-white p-2"
                />
              )}
              <div>
                <p className="font-mono text-3xl font-semibold tracking-[0.3em] text-foreground tabular-nums">
                  {offer.code.slice(0, 3)} {offer.code.slice(3)}
                </p>
                <p className="mt-2 font-mono text-xs text-muted-foreground">{offer.url || selfLANURL}</p>
                <p className="mt-1 text-[11px] text-muted-foreground tabular-nums">
                  Expires {formatDateTime(offer.expires_at)}
                </p>
              </div>
            </div>
          )}
        </div>

        <div className="space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold tracking-tight">Pair With Another Node</h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Scan the other node&apos;s QR code or enter its LAN URL and 6-digit code.
              </p>
            </div>
            <Button variant="outline" size="sm" onClick={() => setScannerOpen(true)}>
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
                className="font-mono tracking-widest tabular-nums"
                value={pairCode}
                onChange={(e) => setPairCode(e.target.value.replace(/\D/g, ""))}
                onKeyDown={(e) => e.key === "Enter" && handleAcceptPairing()}
              />
              <Button onClick={() => handleAcceptPairing()} disabled={busy}>
                Pair Node
              </Button>
            </div>
          </div>
        </div>
      </section>

      {/* Transfer Queue */}
      <section className="space-y-3 border-t border-border/60 pt-8">
        <div className="flex items-baseline justify-between">
          <h2 className="text-sm font-semibold tracking-tight">
            Transfer Queue{" "}
            <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">
              {transfers.length}
            </span>
          </h2>
          <p className="text-xs text-muted-foreground">Resumes automatically when offline peers return</p>
        </div>

        <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
          {transfers.length === 0 ? (
            <p className="px-6 py-8 text-center text-xs text-muted-foreground">No pending or recent peer transfers.</p>
          ) : (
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
                {transfers.map((j) => (
                  <TableRow key={j.id} className="border-border/50">
                    <TableCell className="text-sm font-medium">{j.file_name || j.file_id.slice(0, 8)}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{peerDisplayName(j.target_node_id)}</TableCell>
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
                        <p className="mt-1 max-w-xs truncate text-[11px] text-muted-foreground" title={j.last_error}>
                          {j.last_error}
                        </p>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">{j.attempts}</TableCell>
                    <TableCell className="text-right">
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
          )}
        </div>
      </section>
      <QRScannerDialog
        open={scannerOpen}
        onOpenChange={setScannerOpen}
        title="Scan Node Pairing QR"
        description="Point your camera at the 6-digit pairing QR shown on the other Go-Share node."
        onScan={handleScannedPairingQR}
      />

      <Dialog open={beamOpen} onOpenChange={setBeamOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>
              Beam to {beamTargetId === "*" ? `All Paired Nodes (${pairedPeers.length})` : peerDisplayName(beamTargetId)}
            </DialogTitle>
            <DialogDescription>
              Sends an ML-DSA-87 signed link or note that pops a 1-click Open notification on the receiving device.
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleBeamSubmit} className="space-y-3">
            <Input
              type="url"
              placeholder="https://example.com/article"
              value={beamURL}
              onChange={(e) => setBeamURL(e.target.value)}
              autoFocus
            />
            <Input
              placeholder="Optional note or label"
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
    </div>
  );
}

export default function NodesPage() {
  return (
    <AppShell>
      <MeshNodesWorkspace />
    </AppShell>
  );
}
