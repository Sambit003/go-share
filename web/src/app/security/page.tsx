"use client";

import * as React from "react";
import { Check, Copy, Download, FileKey2, RefreshCw, ShieldCheck, Terminal } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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

  const verifyCmd =
    typeof window !== "undefined"
      ? `go-share audit-verify --log ./data/audit/audit.jsonl --pubkey ${window.location.origin}/.well-known/pqc-keys.json`
      : "go-share audit-verify --log ./data/audit/audit.jsonl --pubkey http://localhost:8080/.well-known/pqc-keys.json";

  return (
    <div className="space-y-6">
      {/* PQC Posture Overview */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-500" /> Post-Quantum Cryptographic Posture (CNSA 2.0)
              </CardTitle>
              <CardDescription>
                Live transport, at-rest envelope, JWT signing, and LAN network posture reported by this node
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" onClick={loadAll}>
              <RefreshCw className="h-4 w-4" /> Refresh
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-lg border bg-muted/25 p-3">
              <p className="text-xs text-muted-foreground">PQC Profile</p>
              <p className="mt-1 font-mono text-sm font-semibold">{String(cryptoInfo?.pqc_profile || "hybrid")}</p>
            </div>
            <div className="rounded-lg border bg-muted/25 p-3">
              <p className="text-xs text-muted-foreground">Stream Cipher</p>
              <p className="mt-1 font-mono text-sm font-semibold">{String(cryptoInfo?.stream_cipher || "AES-256-GCM (GSHR v2)")}</p>
            </div>
            <div className="rounded-lg border bg-muted/25 p-3">
              <p className="text-xs text-muted-foreground">JWT Algorithm</p>
              <p className="mt-1 font-mono text-sm font-semibold">{String(cryptoInfo?.jwt_alg || "ML-DSA-87")}</p>
            </div>
            <div className="rounded-lg border bg-muted/25 p-3">
              <p className="text-xs text-muted-foreground">TLS Mode</p>
              <p className="mt-1 font-mono text-sm font-semibold">{String(cryptoInfo?.tls_mode || "off")}</p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <a href="/ca.crt">
              <Button variant="default" size="sm">
                <Download className="h-4 w-4" /> Download Local Root CA (/ca.crt)
              </Button>
            </a>
            <a href="/.well-known/pqc-keys.json" target="_blank" rel="noopener noreferrer">
              <Button variant="outline" size="sm">
                <FileKey2 className="h-4 w-4" /> View ML-DSA-87 Public Keys
              </Button>
            </a>
            <a href="/openapi.yaml" target="_blank" rel="noopener noreferrer">
              <Button variant="outline" size="sm">
                OpenAPI 3.1 Spec
              </Button>
            </a>
          </div>
        </CardContent>
      </Card>

      {/* Root CA Onboarding Instructions */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Local HTTPS Root CA Onboarding</CardTitle>
          <CardDescription>
            When running with <code>TLS_MODE=auto</code>, install <code>/ca.crt</code> once on your LAN devices for padlock-trusted hybrid PQC TLS 1.3.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="windows">
            <TabsList>
              <TabsTrigger value="windows">Windows</TabsTrigger>
              <TabsTrigger value="linux">Linux</TabsTrigger>
              <TabsTrigger value="macos">macOS</TabsTrigger>
              <TabsTrigger value="mobile">iOS / Android</TabsTrigger>
            </TabsList>
            <TabsContent value="windows" className="rounded-lg border bg-muted/25 p-3 font-mono text-xs">
              certutil -addstore -user Root ca.crt
            </TabsContent>
            <TabsContent value="linux" className="rounded-lg border bg-muted/25 p-3 font-mono text-xs">
              sudo cp ca.crt /usr/local/share/ca-certificates/go-share.crt &amp;&amp; sudo update-ca-certificates
            </TabsContent>
            <TabsContent value="macos" className="rounded-lg border bg-muted/25 p-3 font-mono text-xs">
              sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt
            </TabsContent>
            <TabsContent value="mobile" className="rounded-lg border bg-muted/25 p-3 text-xs text-muted-foreground">
              Download <code>/ca.crt</code> from this page. On iOS: Settings → General → VPN &amp; Device Management → Install Profile → Certificate Trust Settings. On Android: Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate.
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>

      {/* Tamper-Evident ML-DSA-87 Signed Audit Log */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <CardTitle className="flex items-center gap-2 text-base">
                <Terminal className="h-4 w-4 text-sky-500" /> Tamper-Evident ML-DSA-87 Audit Log ({auditTotal})
              </CardTitle>
              <CardDescription>
                Every entry is SHA-384 hash-chained and signed with FIPS 204 ML-DSA-87 (context <code>go-share-audit-v1</code>).
              </CardDescription>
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
              {copiedCmd ? <Check className="h-4 w-4 text-emerald-500" /> : <Copy className="h-4 w-4" />}
              Copy Verify CLI
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {auditEntries.length === 0 ? (
            <p className="py-6 text-center text-sm text-muted-foreground">No audit entries recorded yet.</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Seq</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Detail / Target</TableHead>
                  <TableHead className="hidden md:table-cell">Remote IP</TableHead>
                  <TableHead className="hidden lg:table-cell">Chain SHA-384</TableHead>
                  <TableHead className="text-right">Time</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {auditEntries.map((e) => (
                  <TableRow key={e.seq}>
                    <TableCell className="font-mono text-xs">#{e.seq}</TableCell>
                    <TableCell>
                      <Badge variant={e.action.includes("delete") || e.action.includes("unpair") ? "destructive" : "default"}>
                        {e.action}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-xs truncate text-xs">
                      {e.detail || (e.target_id ? truncateHash(e.target_id, 10, 6) : "—")}
                    </TableCell>
                    <TableCell className="hidden font-mono text-xs text-muted-foreground md:table-cell">
                      {e.remote_ip || "—"}
                    </TableCell>
                    <TableCell className="hidden font-mono text-xs text-muted-foreground lg:table-cell">
                      {truncateHash(e.entry_hash_sha384, 10, 8)}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right text-xs text-muted-foreground">
                      {formatDateTime(e.timestamp)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Raw Network JSON (collapsible diagnostic) */}
      {netInfo && (
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Discovered LAN Endpoints</CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="max-h-60 overflow-auto rounded-lg border bg-muted/30 p-3 font-mono text-xs text-muted-foreground">
              {JSON.stringify(netInfo, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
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
