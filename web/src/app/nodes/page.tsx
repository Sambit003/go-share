"use client";

import * as React from "react";
import {
  Check,
  Copy,
  ExternalLink,
  KeyRound,
  Laptop,
  Link2Off,
  Network,
  RefreshCw,
  Send,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useApp } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
  const [transfers, setTransfers] = React.useState<MeshTransferJob[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);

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
      toast.success("6-digit mutual ML-DSA-87 pairing window opened (5 min)");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to start pairing");
    } finally {
      setBusy(false);
    }
  };

  const handleAcceptPairing = async () => {
    if (!peerURL.trim() || pairCode.trim().length !== 6) {
      toast.error("Enter a valid peer URL and 6-digit pairing code");
      return;
    }
    setBusy(true);
    try {
      const paired = await api.acceptPairing(peerURL.trim(), pairCode.trim());
      setPairCode("");
      setPeerURL("");
      toast.success(`Mutually paired with ${paired.name || paired.node_id} (ML-DSA-87 verified)`);
      await refreshPeers();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Pairing failed");
    } finally {
      setBusy(false);
    }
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
      toast.success("Queued transfer cancelled");
      await loadTransfers();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Cancel failed");
    }
  };

  const selfLANURL = directLANURL(selfNode?.urls) || (typeof window !== "undefined" ? window.location.origin : "");

  return (
    <div className="space-y-6">
      {/* Local Node Identity */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Laptop className="h-5 w-5 text-sky-500" />
                {selfNode?.name || "This Node"}
              </CardTitle>
              <CardDescription>
                Persistent ML-DSA-87 node identity advertised over LAN mDNS/DNS-SD + direct HTTP probes
              </CardDescription>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                refreshPeers();
                loadTransfers();
              }}
            >
              <RefreshCw className="h-4 w-4" /> Refresh Mesh
            </Button>
          </div>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="rounded-lg border bg-muted/25 p-3">
            <div className="flex items-center justify-between">
              <p className="text-xs text-muted-foreground">Direct LAN Address</p>
              <Button
                variant="ghost"
                size="icon"
                className="h-6 w-6"
                onClick={() => copyValue("self-url", selfLANURL, "Direct LAN URL")}
              >
                {copiedKey === "self-url" ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
              </Button>
            </div>
            <p className="mt-1 truncate font-mono text-sm font-medium">{selfLANURL || "—"}</p>
            <p className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">{selfNode?.hostname || "—"}</p>
          </div>

          <div className="rounded-lg border bg-muted/25 p-3">
            <p className="text-xs text-muted-foreground">Node ID &amp; Runtime</p>
            <p className="mt-1 truncate font-mono text-sm font-medium">{selfNode?.node_id || "—"}</p>
            <p className="mt-0.5 text-xs text-muted-foreground tabular-nums">
              {selfNode?.os}/{selfNode?.arch} · {selfNode?.version || "dev"}
            </p>
          </div>

          <div className="rounded-lg border bg-muted/25 p-3">
            <div className="flex items-center justify-between">
              <p className="text-xs text-muted-foreground">ML-DSA-87 Fingerprint</p>
              <Button
                variant="ghost"
                size="icon"
                className="h-6 w-6"
                onClick={() => copyValue("self-fp", selfNode?.signing_key_fp || "", "Fingerprint")}
              >
                {copiedKey === "self-fp" ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
              </Button>
            </div>
            <p className="mt-1 truncate font-mono text-xs">{truncateHash(selfNode?.signing_key_fp, 14, 10)}</p>
            <p className="mt-0.5 text-xs text-emerald-500">FIPS 204 Verified</p>
          </div>
        </CardContent>
      </Card>

      {/* Mutual Pairing Card */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRound className="h-4 w-4 text-sky-500" /> Host a Pairing Code
            </CardTitle>
            <CardDescription>
              Generate a one-time 6-digit code on this machine (locks out after 5 wrong guesses).
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <Button onClick={handleStartPairing} disabled={busy}>
              Generate 6-Digit Pairing Code
            </Button>
            {offer && (
              <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 p-4 text-center">
                <p className="font-mono text-3xl font-bold tracking-[0.35em] text-sky-500 tabular-nums">
                  {offer.code.slice(0, 3)} {offer.code.slice(3)}
                </p>
                <p className="mt-2 font-mono text-xs text-muted-foreground">
                  {offer.url || selfLANURL}
                </p>
                <p className="mt-1 text-xs text-muted-foreground tabular-nums">
                  Expires {formatDateTime(offer.expires_at)}
                </p>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="h-4 w-4 text-emerald-500" /> Pair With Another Node
            </CardTitle>
            <CardDescription>
              Click <strong>Pair</strong> on any discovered LAN peer below, or enter its direct LAN URL &amp; 6-digit code.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <Input
              type="url"
              autoCapitalize="none"
              autoCorrect="off"
              enterKeyHint="next"
              placeholder="http://192.168.0.129:8080 or https://goshare-linux.local:8443"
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
              <Button onClick={handleAcceptPairing} disabled={busy}>
                Pair Node
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Discovered & Paired LAN Peers */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Network className="h-4 w-4 text-sky-500" /> Discovered &amp; Paired LAN Peers ({peers.length})
          </CardTitle>
          <CardDescription>
            Paired nodes automatically share account logins, ML-DSA-87 JWT trust, unified catalogs, and encrypted transfers.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {peers.length === 0 ? (
            <p className="py-8 text-center text-sm text-muted-foreground">
              No other Go-Share nodes discovered on this LAN yet. Start Go-Share on another Windows/Linux device on the same Wi-Fi!
            </p>
          ) : (
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              {peers.map((p) => {
                const lanURL = directLANURL(p.urls);
                const mdnsURL = p.urls?.find((u) => u.includes(".local"));
                return (
                  <div key={p.node_id} className="flex flex-col justify-between gap-3 rounded-xl border bg-muted/20 p-4">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="truncate font-semibold">{p.name || p.hostname || p.node_id}</p>
                        <p className="truncate font-mono text-xs text-muted-foreground">
                          {p.os}/{p.arch} · {p.version || "peer"} · {p.hostname || p.node_id}
                        </p>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        <Badge variant={p.online ? "success" : "secondary"}>{p.online ? "Online" : "Offline"}</Badge>
                        {p.paired && <Badge variant="default">Paired</Badge>}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="min-w-0 space-y-0.5">
                        {lanURL ? (
                          <a
                            href={lanURL}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex max-w-full items-center gap-1 truncate font-mono text-sky-500 hover:underline"
                          >
                            {lanURL} <ExternalLink className="h-3 w-3 shrink-0" />
                          </a>
                        ) : (
                          <span className="text-muted-foreground">No reachable URL</span>
                        )}
                        {mdnsURL && mdnsURL !== lanURL && (
                          <p className="truncate font-mono text-[11px] text-muted-foreground">{mdnsURL}</p>
                        )}
                      </div>

                      {p.paired ? (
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
                      ) : (
                        lanURL && (
                          <Button
                            variant="secondary"
                            size="sm"
                            className="h-8"
                            onClick={() => {
                              setPeerURL(lanURL);
                              toast.info(`Filled ${lanURL} — enter its 6-digit pairing code above`);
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
        </CardContent>
      </Card>

      {/* Offline-Resilient Peer Transfer Queue */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Send className="h-4 w-4 text-emerald-500" /> Peer Transfer Queue ({transfers.length})
          </CardTitle>
          <CardDescription>
            Durable encrypted pushes automatically resume and deliver the moment sleeping LAN peers reconnect.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {transfers.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">No pending or recent peer transfers.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>File</TableHead>
                  <TableHead>Target Node</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Attempts</TableHead>
                  <TableHead className="text-right">Action</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {transfers.map((j) => (
                  <TableRow key={j.id}>
                    <TableCell className="font-medium">{j.file_name || j.file_id.slice(0, 8)}</TableCell>
                    <TableCell>{peerDisplayName(j.target_node_id)}</TableCell>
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
                        <p className={cn("mt-1 max-w-xs truncate text-[11px] text-muted-foreground")} title={j.last_error}>
                          {j.last_error}
                        </p>
                      )}
                    </TableCell>
                    <TableCell className="font-mono text-xs tabular-nums">{j.attempts}</TableCell>
                    <TableCell className="text-right">
                      {(j.status === "pending" || j.status === "failed") && (
                        <Button
                          variant="ghost"
                          size="sm"
                          className="h-7 text-destructive"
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
        </CardContent>
      </Card>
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
