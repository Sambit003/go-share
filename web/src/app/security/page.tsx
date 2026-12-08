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
import { safeCopyText } from "@/lib/preview";
import { cn, formatDateTime, truncateHash } from "@/lib/utils";

function SecurityAuditWorkspace() {
  const [cryptoInfo, setCryptoInfo] = React.useState<Record<string, unknown> | null>(null);
  const [netInfo, setNetInfo] = React.useState<Record<string, unknown> | null>(null);
  const [auditEntries, setAuditEntries] = React.useState<AuditEntry[]>([]);
  const [auditTotal, setAuditTotal] = React.useState(0);
  const [refreshing, setRefreshing] = React.useState(false);
  const [copiedKey, setCopiedKey] = React.useState<string | null>(null);
  const copyTimerRef = React.useRef<number | null>(null);
  const abortRef = React.useRef<AbortController | null>(null);

  React.useEffect(() => {
    return () => {
      abortRef.current?.abort();
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  const loadAll = React.useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setRefreshing(true);
    try {
      const [c, n, a] = await Promise.all([
        api.getCryptoInfo(controller.signal).catch(() => null),
        api.getNetworkInfo(controller.signal).catch(() => null),
        api.getAuditLog(50, 0, controller.signal).catch(() => null),
      ]);
      if (controller.signal.aborted) return;
      if (c) setCryptoInfo(c);
      if (n) setNetInfo(n);
      if (a) {
        setAuditEntries(a.items || []);
        setAuditTotal(a.total || 0);
      }
    } finally {
      if (abortRef.current === controller) setRefreshing(false);
    }
  }, []);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const copyCommand = (key: string, text: string, label: string) => {
    void safeCopyText(text).then((ok) => {
      if (!ok) {
        toast.error("Clipboard unavailable on this origin");
        return;
      }
      setCopiedKey(key);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedKey((prev) => (prev === key ? null : prev));
      }, 1800);
      toast.success(label);
    });
  };

  const tlsMode = String(cryptoInfo?.tls_mode || "off");
  const isTLSAuto = tlsMode === "auto";
  const tlsCurve = cryptoInfo?.connection_tls_curve ? String(cryptoInfo.connection_tls_curve) : "";

  const trustURL = React.useMemo(() => {
    const urls = Array.isArray(netInfo?.reachable_urls) ? (netInfo.reachable_urls as string[]) : [];
    const candidate = urls.find((u) => !u.includes("localhost") && !u.includes("127.0.0.1")) || urls[0];
    if (!candidate) {
      if (typeof window !== "undefined") {
        return `${window.location.origin}/trust`;
      }
      return "http://localhost:8080/trust";
    }
    try {
      const parsed = new URL(candidate);
      return `http://${parsed.hostname}:8080/trust`;
    } catch {
      return "http://localhost:8080/trust";
    }
  }, [netInfo]);

  const networkJSON = React.useMemo(() => (netInfo ? JSON.stringify(netInfo, null, 2) : ""), [netInfo]);

  const verifyCmd =
    typeof window !== "undefined"
      ? `go-share audit-verify --log ./data/audit/audit.jsonl --pubkey ${window.location.origin}/.well-known/pqc-keys.json`
      : "go-share audit-verify --log ./data/audit/audit.jsonl --pubkey https://localhost:8443/.well-known/pqc-keys.json";

  const cliCmd = isTLSAuto ? "go-share trust-ca" : "go-share tls enable && go-share trust-ca";
  const winCmd = "certutil -addstore -user Root ca.crt";
  const linuxCmd = "sudo cp ca.crt /usr/local/share/ca-certificates/go-share.crt && sudo update-ca-certificates";
  const macCmd = "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt";

  const renderCopyableCmd = (key: string, cmd: string, label: string) => (
    <div className="flex items-start justify-between gap-2">
      <pre className="min-w-0 flex-1 overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs text-foreground">
        {cmd}
      </pre>
      <Button
        variant="ghost"
        size="icon"
        className="h-7 w-7 shrink-0 text-muted-foreground hover:text-foreground"
        onClick={() => copyCommand(key, cmd, `Copied ${label}`)}
        aria-label={`Copy ${label}`}
        title={`Copy ${label}`}
      >
        {copiedKey === key ? (
          <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
        ) : (
          <Copy className="h-3.5 w-3.5" />
        )}
      </Button>
    </div>
  );

  return (
    <div className="space-y-10">
      {/* Canvas Header */}
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-border/60 pb-5">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-[-0.03em]">Security &amp; Audit</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            CNSA 2.0 post-quantum posture, local Root CA trust, and ML-DSA-87 hash-chained audit trail
          </p>
        </div>
        <Button variant="outline" size="sm" disabled={refreshing} onClick={() => void loadAll()}>
          <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin motion-reduce:animate-none")} /> Refresh
        </Button>
      </div>

      {/* Borderless Hairline Metric Strip */}
      <dl className="grid grid-cols-2 gap-4 border-b border-border/60 pb-8 sm:gap-6 lg:grid-cols-4">
        <div className="min-w-0 space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">PQC Profile</dt>
          <dd className="break-words font-mono text-sm font-medium text-foreground">
            {String(cryptoInfo?.profile || cryptoInfo?.pqc_profile || "hybrid")}
          </dd>
        </div>
        <div className="min-w-0 space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Stream Cipher</dt>
          <dd className="break-words font-mono text-sm font-medium text-foreground">
            {String(cryptoInfo?.symmetric_cipher || cryptoInfo?.stream_cipher || "AES-256-GCM")}
          </dd>
        </div>
        <div className="min-w-0 space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">JWT Signature</dt>
          <dd className="break-words font-mono text-sm font-medium text-foreground">
            {String(cryptoInfo?.jwt_algorithm || cryptoInfo?.jwt_alg || "ML-DSA-87")}
          </dd>
        </div>
        <div className="min-w-0 space-y-1">
          <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">TLS Transport</dt>
          <dd className="break-words font-mono text-sm font-medium text-foreground">
            {tlsMode}
            {tlsCurve ? (
              <span className="ml-1.5 inline-block break-all text-xs font-normal text-muted-foreground">({tlsCurve})</span>
            ) : null}
          </dd>
        </div>
      </dl>

      {/* Quick Artifact Downloads & Local CA Instructions */}
      <section className="space-y-4 border-b border-border/60 pb-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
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
                <Button variant="outline" size="sm" asChild>
                  <a href="/trust">Open /trust Guide</a>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => copyCommand("trust-url", trustURL, "Copied phone HTTPS onboarding URL (/trust)")}
                >
                  {copiedKey === "trust-url" ? (
                    <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}{" "}
                  Copy /trust URL
                </Button>
              </>
            )}
            <Button size="sm" asChild>
              <a href="/ca.crt">
                <Download className="h-3.5 w-3.5" /> Download Root CA (.crt)
              </a>
            </Button>
            {isTLSAuto && (
              <Button variant="outline" size="sm" asChild>
                <a href="/ca.mobileconfig">
                  <Download className="h-3.5 w-3.5" /> iOS Profile (.mobileconfig)
                </a>
              </Button>
            )}
            <Button variant="outline" size="sm" asChild>
              <a href="/.well-known/pqc-keys.json" target="_blank" rel="noopener noreferrer">
                <FileKey2 className="h-3.5 w-3.5" /> Public Keys
              </a>
            </Button>
            <Button variant="ghost" size="sm" className="text-muted-foreground" asChild>
              <a href="/openapi.yaml" target="_blank" rel="noopener noreferrer">
                OpenAPI
              </a>
            </Button>
          </div>
        </div>

        <Tabs defaultValue="cli" className="min-w-0">
          <TabsList className="no-scrollbar flex w-full justify-start overflow-x-auto sm:inline-flex sm:w-auto">
            <TabsTrigger value="cli">1-Command CLI</TabsTrigger>
            <TabsTrigger value="mobile">iOS / Android</TabsTrigger>
            <TabsTrigger value="windows">Windows</TabsTrigger>
            <TabsTrigger value="linux">Linux</TabsTrigger>
            <TabsTrigger value="macos">macOS</TabsTrigger>
          </TabsList>
          <TabsContent value="cli" className="rounded-lg border border-border/80 bg-card p-3.5">
            {renderCopyableCmd("cli", cliCmd, "CLI trust command")}
          </TabsContent>
          <TabsContent value="mobile" className="rounded-lg border border-border/80 bg-card p-3.5 text-xs text-muted-foreground">
            Open <code className="break-all font-mono text-foreground">{trustURL}</code> (or{" "}
            <a href="/trust" className="font-mono text-foreground underline underline-offset-4">
              /trust
            </a>
            ) on your phone to install <code>go-share-ca.mobileconfig</code> (iOS) or <code>go-share-ca.crt</code> (Android).
            iOS: Settings → Profile Downloaded → Install → General → About → Certificate Trust Settings. Android: Settings →
            Security → Encryption &amp; credentials → Install CA certificate.
          </TabsContent>
          <TabsContent value="windows" className="rounded-lg border border-border/80 bg-card p-3.5">
            {renderCopyableCmd("win", winCmd, "Windows trust command")}
          </TabsContent>
          <TabsContent value="linux" className="rounded-lg border border-border/80 bg-card p-3.5">
            {renderCopyableCmd("linux", linuxCmd, "Linux trust command")}
          </TabsContent>
          <TabsContent value="macos" className="rounded-lg border border-border/80 bg-card p-3.5">
            {renderCopyableCmd("mac", macCmd, "macOS trust command")}
          </TabsContent>
        </Tabs>
      </section>

      {/* Audit Log & Network Tabs */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="min-w-0">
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
            onClick={() => copyCommand("verify-cmd", verifyCmd, "Copied go-share audit-verify command")}
          >
            {copiedKey === "verify-cmd" ? (
              <Check className="gs-check-pop h-3.5 w-3.5 text-emerald-500" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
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
                        <TableCell className="whitespace-nowrap font-mono text-xs text-muted-foreground tabular-nums">
                          #{e.seq}
                        </TableCell>
                        <TableCell>
                          <Badge variant={e.action.includes("delete") || e.action.includes("unpair") ? "destructive" : "default"}>
                            {e.action}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-[140px] truncate text-xs text-foreground sm:max-w-xs">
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
              <pre className="max-h-72 overflow-auto overscroll-contain rounded-xl border border-border/80 bg-card p-4 font-mono text-xs text-muted-foreground">
                {networkJSON}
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
