"use client";

import * as React from "react";
import { Check, Copy, Download, FileKey2, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, AuditEntry } from "@/lib/api";
import { formatDateTime, truncateHash } from "@/lib/utils";

function SecurityAuditWorkspace() {
  const [cryptoInfo, setCryptoInfo] = React.useState<Record<string, unknown> | null>(null);
  const [netInfo, setNetInfo] = React.useState<Record<string, unknown> | null>(null);
  const [auditEntries, setAuditEntries] = React.useState<AuditEntry[]>([]);
  const [auditTotal, setAuditTotal] = React.useState(0);
  const [copiedCmd, setCopiedCmd] = React.useState(false);

  const loadAll = React.useCallback(async () => {
    const [c, n, a] = await Promise.all([
      api.getCryptoInfo().catch(() => null),
      api.getNetworkInfo().catch(() => null),
      api.getAuditLog(50, 0).catch(() => null),
    ]);
    if (c) setCryptoInfo(c);
    if (n) setNetInfo(n);
    if (a) {
      setAuditEntries(a.items || []);
      setAuditTotal(a.total || 0);
    }
  }, []);

  React.useEffect(() => {
    loadAll();
  }, [loadAll]);

  const tlsMode = String(cryptoInfo?.tls_mode || "off");
  const isTLSAuto = tlsMode === "auto";
  const tlsCurve = cryptoInfo?.connection_tls_curve ? String(cryptoInfo.connection_tls_curve) : "";
  const reachableURLs = Array.isArray(netInfo?.reachable_urls)
    ? (netInfo.reachable_urls as string[])
    : [];
  const trustURL = React.useMemo(() => {
    const candidate = reachableURLs.find((u) => !u.includes("localhost") && !u.includes("127.0.0.1")) || reachableURLs[0];
    if (!candidate) {
      if (typeof window !== "undefined") {
        return `http://${window.location.hostname}:8080/trust`;
      }
      return "http://localhost:8080/trust";
    }
    try {
      const parsed = new URL(candidate);
      return `http://${parsed.hostname}:8080/trust`;
    } catch {
      return "http://localhost:8080/trust";
    }
  }, [reachableURLs]);

  const verifyCmd =
    typeof window !== "undefined"
      ? `go-share audit-verify --log ./data/audit/audit.jsonl --pubkey ${window.location.origin}/.well-known/pqc-keys.json`
      : "go-share audit-verify --log ./data/audit/audit.jsonl --pubkey https://localhost:8443/.well-known/pqc-keys.json";

  return (
    <div className="space-y-10">
      {/* Canvas Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div>
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Security &amp; Audit</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            CNSA 2.0 post-quantum posture, local Root CA trust, and ML-DSA-87 hash-chained audit trail
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={loadAll}>
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </Button>
      </div>

      {/* Borderless Hairline Metric Strip */}
      <dl className="grid grid-cols-2 gap-6 border-b border-border/60 pb-8 lg:grid-cols-4">
        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">PQC Profile</dt>
          <dd className="font-mono text-sm font-medium text-foreground">
            {String(cryptoInfo?.profile || cryptoInfo?.pqc_profile || "hybrid")}
          </dd>
        </div>
        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Stream Cipher</dt>
          <dd className="font-mono text-sm font-medium text-foreground">
            {String(cryptoInfo?.symmetric_cipher || cryptoInfo?.stream_cipher || "AES-256-GCM")}
          </dd>
        </div>
        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">JWT Signature</dt>
          <dd className="font-mono text-sm font-medium text-foreground">
            {String(cryptoInfo?.jwt_algorithm || cryptoInfo?.jwt_alg || "ML-DSA-87")}
          </dd>
        </div>
        <div className="space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">TLS Transport</dt>
          <dd className="font-mono text-sm font-medium text-foreground">
            {tlsMode}
            {tlsCurve ? (
              <span className="ml-1.5 text-xs font-normal text-muted-foreground">({tlsCurve})</span>
            ) : null}
          </dd>
        </div>
      </dl>

      {/* Quick Artifact Downloads & Local CA Instructions */}
      <section className="space-y-4 border-b border-border/60 pb-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">Local HTTPS Root CA &amp; Verification Keys</h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {isTLSAuto
                ? "Install the local Root CA once on each device for padlock-trusted Hybrid PQC TLS 1.3 across your LAN."
                : "Upgrade to enforced HTTPS-first LAN TLS anytime with `go-share tls enable && go-share trust-ca`."}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {isTLSAuto && (
              <>
                <a href="/trust">
                  <Button variant="outline" size="sm">
                    Open /trust Guide
                  </Button>
                </a>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    navigator.clipboard.writeText(trustURL).catch(() => {});
                    toast.success("Copied phone HTTPS onboarding URL (/trust)");
                  }}
                >
                  <Copy className="h-3.5 w-3.5" /> Copy /trust URL
                </Button>
              </>
            )}
            <a href="/ca.crt">
              <Button size="sm">
                <Download className="h-3.5 w-3.5" /> Download Root CA (.crt)
              </Button>
            </a>
            {isTLSAuto && (
              <a href="/ca.mobileconfig">
                <Button variant="outline" size="sm">
                  <Download className="h-3.5 w-3.5" /> iOS Profile (.mobileconfig)
                </Button>
              </a>
            )}
            <a href="/.well-known/pqc-keys.json" target="_blank" rel="noopener noreferrer">
              <Button variant="outline" size="sm">
                <FileKey2 className="h-3.5 w-3.5" /> Public Keys
              </Button>
            </a>
            <a href="/openapi.yaml" target="_blank" rel="noopener noreferrer">
              <Button variant="ghost" size="sm" className="text-muted-foreground">
                OpenAPI
              </Button>
            </a>
          </div>
        </div>

        <Tabs defaultValue="cli">
          <TabsList>
            <TabsTrigger value="cli">1-Command CLI</TabsTrigger>
            <TabsTrigger value="mobile">iOS / Android</TabsTrigger>
            <TabsTrigger value="windows">Windows</TabsTrigger>
            <TabsTrigger value="linux">Linux</TabsTrigger>
            <TabsTrigger value="macos">macOS</TabsTrigger>
          </TabsList>
          <TabsContent value="cli" className="rounded-lg border border-border/80 bg-card p-3.5 font-mono text-xs text-foreground">
            {isTLSAuto ? "go-share trust-ca" : "go-share tls enable && go-share trust-ca"}
          </TabsContent>
          <TabsContent value="mobile" className="rounded-lg border border-border/80 bg-card p-3.5 text-xs text-muted-foreground">
            Open <code className="font-mono text-foreground">{trustURL}</code> on your phone (plain HTTP, zero cert warning) to download <code>go-share-ca.crt</code>. iOS: Settings → Profile Downloaded → Install → About → Certificate Trust Settings. Android: Settings → Security → Encryption &amp; credentials → Install CA certificate.
          </TabsContent>
          <TabsContent value="windows" className="rounded-lg border border-border/80 bg-card p-3.5 font-mono text-xs text-foreground">
            certutil -addstore -user Root ca.crt
          </TabsContent>
          <TabsContent value="linux" className="rounded-lg border border-border/80 bg-card p-3.5 font-mono text-xs text-foreground">
            sudo cp ca.crt /usr/local/share/ca-certificates/go-share.crt &amp;&amp; sudo update-ca-certificates
          </TabsContent>
          <TabsContent value="macos" className="rounded-lg border border-border/80 bg-card p-3.5 font-mono text-xs text-foreground">
            sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt
          </TabsContent>
        </Tabs>
      </section>

      {/* Audit Log & Network Tabs */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">
              Signed Audit Log{" "}
              <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">
                {auditTotal}
              </span>
            </h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              SHA-384 hash-chained · signed with FIPS 204 ML-DSA-87
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => {
              navigator.clipboard.writeText(verifyCmd).catch(() => {});
              setCopiedCmd(true);
              setTimeout(() => setCopiedCmd(false), 1800);
              toast.success("Copied go-share audit-verify command");
            }}
          >
            {copiedCmd ? <Check className="h-3.5 w-3.5 text-emerald-500" /> : <Copy className="h-3.5 w-3.5" />}
            Copy Verify CLI
          </Button>
        </div>

        <Tabs defaultValue="audit">
          <TabsList>
            <TabsTrigger value="audit">Audit Events</TabsTrigger>
            {netInfo && <TabsTrigger value="network">Network Endpoints</TabsTrigger>}
          </TabsList>

          <TabsContent value="audit">
            <div className="overflow-hidden rounded-xl border border-border/80 bg-card">
              {auditEntries.length === 0 ? (
                <p className="px-6 py-10 text-center text-xs text-muted-foreground">No audit entries recorded yet.</p>
              ) : (
                <Table>
                  <TableHeader>
                    <TableRow className="border-border/60 hover:bg-transparent">
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Seq</TableHead>
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Action</TableHead>
                      <TableHead className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Detail</TableHead>
                      <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:table-cell">Remote IP</TableHead>
                      <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground lg:table-cell">Chain SHA-384</TableHead>
                      <TableHead className="text-right text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Time</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {auditEntries.map((e) => (
                      <TableRow key={e.seq} className="border-border/50">
                        <TableCell className="font-mono text-xs text-muted-foreground tabular-nums">#{e.seq}</TableCell>
                        <TableCell>
                          <Badge variant={e.action.includes("delete") || e.action.includes("unpair") ? "destructive" : "default"}>
                            {e.action}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-xs truncate text-xs text-foreground">
                          {e.detail || (e.target_id ? truncateHash(e.target_id, 10, 6) : "—")}
                        </TableCell>
                        <TableCell className="hidden font-mono text-xs text-muted-foreground tabular-nums md:table-cell">
                          {e.remote_ip || "—"}
                        </TableCell>
                        <TableCell className="hidden font-mono text-xs text-muted-foreground lg:table-cell">
                          {truncateHash(e.entry_hash_sha384, 10, 8)}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-right text-xs text-muted-foreground tabular-nums">
                          {formatDateTime(e.timestamp)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              )}
            </div>
          </TabsContent>

          {netInfo && (
            <TabsContent value="network">
              <pre className="max-h-72 overflow-auto rounded-xl border border-border/80 bg-card p-4 font-mono text-xs text-muted-foreground">
                {JSON.stringify(netInfo, null, 2)}
              </pre>
            </TabsContent>
          )}
        </Tabs>
      </section>
    </div>
  );
}

export default function SecurityPage() {
  return (
    <AppShell>
      <SecurityAuditWorkspace />
    </AppShell>
  );
}
