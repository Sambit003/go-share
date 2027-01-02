"use client";

import * as React from "react";
import { AlertTriangle, Check, Copy, Download, EyeOff, FileKey2, HardDrive, Lock, RefreshCw, RotateCw, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { DiscoveryStatusPill } from "@/components/nearby-devices-strip";
import { useAuth, useSecurityUX } from "@/components/providers";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, AuditEntry, DiscoveryTelemetry, MeshPKIStatus } from "@/lib/api";
import { safeCopyText } from "@/lib/preview";
import { cn, formatDateTime, truncateHash } from "@/lib/utils";

function SecurityAuditWorkspace() {
  const { user, isAdmin, setupStatus } = useAuth();
  const { privacyMode, setPrivacyMode, lockVault, idleMinutes, setIdleMinutes, sudoActive, requestSudo } = useSecurityUX();
  const [cryptoInfo, setCryptoInfo] = React.useState<Record<string, unknown> | null>(null);
  const [netInfo, setNetInfo] = React.useState<Record<string, unknown> | null>(null);
  const [pkiStatus, setPkiStatus] = React.useState<MeshPKIStatus | null>(null);
  const [auditEntries, setAuditEntries] = React.useState<AuditEntry[]>([]);
  const [auditTotal, setAuditTotal] = React.useState(0);
  const [loadErrors, setLoadErrors] = React.useState<string[]>([]);
  const [refreshing, setRefreshing] = React.useState(false);
  const [rotatingRoot, setRotatingRoot] = React.useState(false);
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
    setLoadErrors([]);
    const shouldFetchPKI = isAdmin && setupStatus?.tls_mode !== "off";
    try {
      const [cRes, nRes, aRes, pRes] = await Promise.allSettled([
        api.getCryptoInfo(controller.signal),
        isAdmin ? api.getNetworkInfo(controller.signal) : Promise.resolve(null),
        isAdmin ? api.getAuditLog(50, 0, controller.signal) : Promise.resolve(null),
        shouldFetchPKI ? api.getPKIStatus(controller.signal) : Promise.resolve(null),
      ]);
      if (controller.signal.aborted) return;

      const errs: string[] = [];
      let resolvedTlsMode = setupStatus?.tls_mode || "";
      if (cRes.status === "fulfilled") {
        setCryptoInfo(cRes.value);
        if (typeof cRes.value?.tls_mode === "string") {
          resolvedTlsMode = cRes.value.tls_mode;
        }
      } else if (!(cRes.reason instanceof DOMException && cRes.reason.name === "AbortError")) {
        errs.push(`Crypto posture: ${cRes.reason instanceof Error ? cRes.reason.message : "failed to load"}`);
      }

      if (nRes.status === "fulfilled") {
        if (nRes.value) setNetInfo(nRes.value);
      } else if (!(nRes.reason instanceof DOMException && nRes.reason.name === "AbortError")) {
        errs.push(`Network info: ${nRes.reason instanceof Error ? nRes.reason.message : "failed to load"}`);
      }

      const tlsDisabled = resolvedTlsMode === "off";
      if (tlsDisabled) {
        setPkiStatus(null);
      } else if (pRes.status === "fulfilled") {
        if (pRes.value) setPkiStatus(pRes.value);
      } else if (!(pRes.reason instanceof DOMException && pRes.reason.name === "AbortError")) {
        errs.push(`PKI status: ${pRes.reason instanceof Error ? pRes.reason.message : "failed to load"}`);
      }

      if (aRes.status === "fulfilled") {
        if (aRes.value) {
          setAuditEntries(aRes.value.items || []);
          setAuditTotal(aRes.value.total || 0);
        }
      } else if (!(aRes.reason instanceof DOMException && aRes.reason.name === "AbortError")) {
        errs.push(`Audit log: ${aRes.reason instanceof Error ? aRes.reason.message : "failed to load"}`);
      }

      setLoadErrors(errs);
    } finally {
      if (abortRef.current === controller) setRefreshing(false);
    }
  }, [isAdmin, setupStatus?.tls_mode]);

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

  const handleRotateRoot = async () => {
    const sudoToken = await requestSudo({
      title: "Confirm Password to Renew Security Key",
      description:
        "Creates a new 5-year security key. Existing phones and computers stay connected automatically for 90 days.",
    });
    if (!sudoToken) return;
    setRotatingRoot(true);
    try {
      const res = await api.rotateRootCA(sudoToken);
      if (res.has_transition_cross_cert) {
        toast.success(`Renewed security key (${res.new_fingerprint_short}) — existing devices stay connected for 90 days`);
      } else if (res.upgraded_from_v1) {
        toast.success(`Upgraded security key (${res.new_fingerprint_short}) — run Device Setup once on your phone`);
      } else {
        toast.success(`Renewed security key (${res.new_fingerprint_short})`);
      }
      await loadAll();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Security key renewal failed");
    } finally {
      setRotatingRoot(false);
    }
  };

  const pkiRoleLabel =
    pkiStatus?.role === "founder"
      ? "Founder CA₁"
      : pkiStatus?.role === "standby"
      ? "Standby CA₂"
      : "Mesh Member";

  const tlsMode = String(cryptoInfo?.tls_mode || setupStatus?.tls_mode || "—");
  const isTLSAuto = tlsMode === "auto";
  const tlsCurve = cryptoInfo?.connection_tls_curve ? String(cryptoInfo.connection_tls_curve) : "";
  const discovery = (netInfo?.discovery as DiscoveryTelemetry | undefined) || null;

  const trustURL = React.useMemo(() => {
    if (setupStatus?.trust_url) return setupStatus.trust_url;
    if (typeof netInfo?.trust_url === "string" && netInfo.trust_url) return netInfo.trust_url;
    const urls = Array.isArray(netInfo?.reachable_urls) ? (netInfo.reachable_urls as string[]) : [];
    const candidate = urls.find((u) => !u.includes("localhost") && !u.includes("127.0.0.1")) || urls[0];
    if (!candidate) {
      if (typeof window !== "undefined") {
        return window.location.protocol === "https:"
          ? `http://${window.location.hostname}:8080/trust`
          : `${window.location.origin}/trust`;
      }
      return "http://localhost:8080/trust";
    }
    try {
      const parsed = new URL(candidate);
      return `http://${parsed.hostname}:8080/trust`;
    } catch {
      return "http://localhost:8080/trust";
    }
  }, [netInfo, setupStatus?.trust_url]);

  const davURL = React.useMemo(() => {
    const urls = Array.isArray(netInfo?.reachable_urls) ? (netInfo.reachable_urls as string[]) : [];
    const candidate = urls.find((u) => !u.includes("localhost") && !u.includes("127.0.0.1")) || urls[0];
    if (candidate) {
      return `${candidate.replace(/\/+$/, "")}/dav/`;
    }
    if (typeof window !== "undefined") {
      return `${window.location.origin}/dav/`;
    }
    return "https://localhost:8443/dav/";
  }, [netInfo]);

  const winMountCmd = `net use Z: "${davURL}" /user:${user?.email || "you@email.com"} *`;
  const linuxMountCmd = `gio mount ${davURL.replace(/^https:\/\//i, "davs://").replace(/^http:\/\//i, "dav://")}`;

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
        className="h-9 w-9 shrink-0 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
        onClick={() => copyCommand(key, cmd, `Copied ${label}`)}
        aria-label={`Copy ${label}`}
        title={`Copy ${label}`}
      >
        {copiedKey === key ? (
          <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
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
          <h1 className="font-display text-2xl font-semibold tracking-[-0.03em]">Security &amp; Activity</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Connection privacy, device setup profiles, and activity history.
          </p>
        </div>
        <Button variant="outline" size="sm" disabled={refreshing} onClick={() => void loadAll()}>
          <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin motion-reduce:animate-none")} /> Refresh
        </Button>
      </div>

      {/* Real Error Surface with Retry (no silent fallback masking) */}
      {loadErrors.length > 0 && (
        <div
          role="alert"
          className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-destructive/40 bg-destructive/10 px-4 py-3 text-xs text-destructive"
        >
          <div className="min-w-0 space-y-1">
            <p className="font-semibold">Failed to load one or more security endpoints</p>
            <ul className="list-disc space-y-0.5 pl-4 text-destructive/90">
              {loadErrors.map((e, i) => (
                <li key={i}>{e}</li>
              ))}
            </ul>
          </div>
          <Button size="sm" variant="outline" className="h-7 shrink-0 text-xs" onClick={() => void loadAll()}>
            <RefreshCw className="h-3 w-3" /> Retry
          </Button>
        </div>
      )}

      {/* Calm Summary + Expandable Technical Security Details */}
      <div className="space-y-3 border-b border-border/60 pb-8">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm text-foreground">
          <span className="inline-flex items-center gap-1.5 font-medium">
            <ShieldCheck className="h-4 w-4 text-signal-ink" />
            Encryption: {cryptoInfo ? "Active" : "Checking"}
          </span>
          <span aria-hidden="true" className="text-muted-foreground">·</span>
          <span className="text-muted-foreground">
            Private HTTPS: <strong className="font-medium text-foreground">{isTLSAuto ? "On" : "Off"}</strong>
          </span>
          <span aria-hidden="true" className="text-muted-foreground">·</span>
          <span className="text-muted-foreground">
            Sign-in protection: <strong className="font-medium text-foreground">On</strong>
          </span>
        </div>

        <details className="group border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
          <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
            <span>Technical details (Cryptography)</span>
            <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
            <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
          </summary>
          <dl className="mt-3 grid grid-cols-2 gap-4 pb-1 sm:gap-6 lg:grid-cols-4">
            <div className="min-w-0 space-y-1">
              <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">PQC Profile</dt>
              <dd className="break-words font-mono text-sm font-medium text-foreground">
                {cryptoInfo ? String(cryptoInfo.profile || cryptoInfo.pqc_profile || "—") : "Unavailable"}
              </dd>
            </div>
            <div className="min-w-0 space-y-1">
              <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Stream Cipher</dt>
              <dd className="break-words font-mono text-sm font-medium text-foreground">
                {cryptoInfo ? String(cryptoInfo.symmetric_cipher || cryptoInfo.stream_cipher || "—") : "Unavailable"}
              </dd>
            </div>
            <div className="min-w-0 space-y-1">
              <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">JWT Signature</dt>
              <dd className="break-words font-mono text-sm font-medium text-foreground">
                {cryptoInfo ? String(cryptoInfo.jwt_algorithm || cryptoInfo.jwt_alg || "—") : "Unavailable"}
              </dd>
            </div>
            <div className="min-w-0 space-y-1">
              <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">TLS Transport</dt>
              <dd className="break-words font-mono text-sm font-medium text-foreground">
                {cryptoInfo ? tlsMode : "Unavailable"}
                {tlsCurve ? (
                  <span className="ml-1.5 inline-block break-all text-xs font-normal text-muted-foreground">({tlsCurve})</span>
                ) : null}
              </dd>
            </div>
          </dl>
        </details>
      </div>

      {discovery && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border/80 bg-card px-4 py-3 text-xs">
          <span className="font-medium text-foreground">Wi-Fi Visibility</span>
          <DiscoveryStatusPill discovery={discovery} />
        </div>
      )}

      {/* Cloned NodeID Security Alert */}
      {pkiStatus?.cloned_node_detected && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-destructive/50 bg-destructive/10 px-4 py-3.5 text-sm text-destructive"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div className="min-w-0 space-y-1">
            <p className="font-semibold">Security warning: duplicate device detected</p>
            <p className="text-xs text-destructive/90">
              Another device on your Wi-Fi appears to be using a copied identity from this machine. If you cloned this
              computer, generate fresh keys before continuing.
            </p>
            <details className="text-[11px] text-destructive/85">
              <summary className="cursor-pointer font-medium">Technical details</summary>
              <p className="mt-1 font-mono">
                Duplicate NodeID announced with a different ephemeral boot nonce (matching ML-DSA-87 signing key).
              </p>
            </details>
          </div>
        </div>
      )}

      {/* Session & Privacy Controls */}
      <section className="space-y-4 border-b border-border/60 pb-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Lock className="h-4 w-4 shrink-0 text-muted-foreground" />
              <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">Session, Privacy &amp; App Lock</h2>
              <Badge variant="success">Protected Sign-In</Badge>
              {sudoActive && <Badge variant="outline">Unlocked (3m)</Badge>}
            </div>
            <p className="text-xs text-muted-foreground">
              Your sign-in stays hidden from webpage scripts. Important security changes ask for your password first.
            </p>
          </div>
          <Button variant="outline" size="sm" onClick={lockVault}>
            <Lock className="h-3.5 w-3.5" /> Lock App
          </Button>
        </div>

        <div className="grid grid-cols-1 gap-4 rounded-xl border border-border/80 bg-card p-4 sm:grid-cols-2">
          <div className="flex items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="flex items-center gap-1.5 text-xs font-medium text-foreground">
                <EyeOff className="h-3.5 w-3.5 text-muted-foreground" />
                Privacy / Screen-Share Mode
              </p>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Blur filenames, clipboard, PINs, share URLs, IPs &amp; audit details (⇧⌘P)
              </p>
            </div>
            <Switch
              checked={privacyMode}
              onCheckedChange={(on) => {
                setPrivacyMode(on);
                toast.info(on ? "Privacy Mode on — sensitive data masked" : "Privacy Mode off");
              }}
              aria-label="Toggle Privacy Mode"
            />
          </div>

          <div className="flex items-center justify-between gap-3 border-t border-border/60 pt-3 sm:border-l sm:border-t-0 sm:pl-4 sm:pt-0">
            <div className="min-w-0">
              <p className="text-xs font-medium text-foreground">Idle Auto-Lock</p>
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Require password after inactivity (background uploads keep running)
              </p>
            </div>
            <Select
              value={String(idleMinutes)}
              onValueChange={(v) => {
                const mins = Number(v);
                setIdleMinutes(mins);
                toast.success(mins > 0 ? `Idle auto-lock set to ${mins} minutes` : "Idle auto-lock disabled");
              }}
            >
              <SelectTrigger className="h-8 w-28 shrink-0 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="0">Off</SelectItem>
                <SelectItem value="5">5 min</SelectItem>
                <SelectItem value="15">15 min</SelectItem>
                <SelectItem value="30">30 min</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
      </section>

      {/* Multi-Device Security Panel (raw PKI details collapsed by default) */}
      {pkiStatus && isTLSAuto && (
        <section className="space-y-4 border-b border-border/60 pb-8">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheck className="h-4 w-4 shrink-0 text-muted-foreground" />
                <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">Multi-Device Security</h2>
                <Badge variant={pkiStatus.role === "founder" ? "default" : pkiStatus.role === "standby" ? "success" : "secondary"}>
                  {pkiStatus.role === "founder" ? "Primary Device" : pkiStatus.role === "standby" ? "Backup Device" : "Connected Device"}
                </Badge>
              </div>
              <p className="text-xs text-muted-foreground">
                Primary / Backup device status, automatic renewal date, and safety fingerprint.
              </p>
            </div>
            <HoldButton
              disabled={rotatingRoot}
              onConfirm={handleRotateRoot}
              holdingLabel={
                <>
                  <RotateCw className="h-3.5 w-3.5 animate-spin motion-reduce:animate-none" /> Renewing...
                </>
              }
            >
              <RotateCw className="h-3.5 w-3.5" /> Renew Security Key
            </HoldButton>
          </div>

          <details className="group rounded-xl border border-border/80 bg-card p-3.5 text-[11px] text-muted-foreground">
            <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
              <span>Technical details (Certificates &amp; Multi-Device Trust)</span>
              <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
              <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
            </summary>
            <div className="mt-3 space-y-3 border-t border-border/60 pt-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={pkiStatus.role === "founder" ? "default" : pkiStatus.role === "standby" ? "success" : "secondary"}>
                  {pkiRoleLabel}
                </Badge>
                <Badge variant={pkiStatus.hierarchy_version >= 2 ? "outline" : "warning"}>
                  v{pkiStatus.hierarchy_version} {pkiStatus.cert_info?.legacy_v1_root ? "(legacy)" : "3-tier"}
                </Badge>
                <span className="font-mono text-xs text-muted-foreground tabular-nums">epoch #{pkiStatus.epoch}</span>
              </div>
              <dl className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div className="min-w-0 space-y-1">
                  <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Verify (OS) CA SHA-256
                  </dt>
                  <dd className="flex items-center gap-1.5">
                    <code className="truncate font-mono text-xs font-semibold text-foreground">
                      {pkiStatus.cert_info?.ca_fingerprint_short || "—"}
                    </code>
                    {pkiStatus.cert_info?.ca_fingerprint_sha256 && (
                      <Button
                        variant="ghost"
                        size="icon"
                        className="h-9 w-9 shrink-0 text-muted-foreground hover:text-foreground sm:h-7 sm:w-7"
                        onClick={() =>
                          copyCommand(
                            "ca-fp-full",
                            pkiStatus.cert_info?.ca_fingerprint_sha256 || "",
                            "Copied full Root CA SHA-256"
                          )
                        }
                        aria-label="Copy Root CA SHA-256"
                        title="Copy full Root CA SHA-256"
                      >
                        {copiedKey === "ca-fp-full" ? (
                          <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </Button>
                    )}
                  </dd>
                  <p className="text-[11px] text-muted-foreground">Match against iOS/Android OS cert prompt</p>
                </div>

                <div className="min-w-0 space-y-1">
                  <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Per-Node Sub-CA</dt>
                  <dd className="font-mono text-xs font-medium text-foreground tabular-nums">
                    {pkiStatus.cert_info?.subca_not_after
                      ? `Expires ${formatDateTime(pkiStatus.cert_info.subca_not_after)}`
                      : pkiStatus.cert_info?.legacy_v1_root
                      ? "Legacy v1 (rotate to enable)"
                      : "Auto-managed"}
                  </dd>
                  <p className="text-[11px] text-muted-foreground">
                    {pkiStatus.needs_renewal ? "Renewal queued (<=15d left)" : "Critical LAN Name Constraints"}
                  </p>
                </div>

                <div className="min-w-0 space-y-1">
                  <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Standby / CrossCert</dt>
                  <dd className="font-mono text-xs font-medium text-foreground tabular-nums">
                    {pkiStatus.has_standby_cross_cert && pkiStatus.standby_cross_not_after
                      ? `CA₂ active · ${formatDateTime(pkiStatus.standby_cross_not_after)}`
                      : pkiStatus.standby_node_id
                      ? `Standby ${pkiStatus.standby_node_id.slice(0, 10)}…`
                      : pkiStatus.cert_info?.has_cross_cert
                      ? "Transition CrossCert active"
                      : "Single node (pair for CA₂)"}
                  </dd>
                  <p className="text-[11px] text-muted-foreground">
                    {pkiStatus.can_sign_subca ? "Can sign peer Sub-CAs" : "Enrolls from CA₁ / CA₂"}
                  </p>
                </div>

                <div className="min-w-0 space-y-1">
                  <dt className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Mesh ID &amp; Clock</dt>
                  <dd className="truncate font-mono text-xs font-medium text-foreground">
                    {pkiStatus.mesh_id || "—"}
                  </dd>
                  <p className="text-[11px] text-muted-foreground tabular-nums">
                    {pkiStatus.clock_offset_sec !== 0
                      ? `RTC offset ${pkiStatus.clock_offset_sec > 0 ? "+" : ""}${pkiStatus.clock_offset_sec}s`
                      : "Clock synced"}
                  </p>
                </div>
              </dl>
            </div>
          </details>
        </section>
      )}

      {/* Quick Artifact Downloads & Local CA Instructions */}
      <section className="space-y-4 border-b border-border/60 pb-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">Private HTTPS Setup (One-Time)</h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {isTLSAuto
                ? "Install the safe connection profile once on each phone or computer to unlock the browser padlock, camera QR scanner, and 1-tap clipboard."
                : "Turn on Private HTTPS anytime with `go-share tls enable && go-share trust-ca`."}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {isTLSAuto && (
              <>
                <Button variant="outline" size="sm" asChild>
                  <a href={trustURL}>Device Setup Guide</a>
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => copyCommand("trust-url", trustURL, "Copied device setup URL")}
                >
                  {copiedKey === "trust-url" ? (
                    <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}{" "}
                  Copy Setup URL
                </Button>
              </>
            )}
            <Button size="sm" className="group" asChild>
              <a href="/ca.crt">
                <Download className="gs-nudge-down h-3.5 w-3.5" /> Download Certificate (.crt)
              </a>
            </Button>
            {isTLSAuto && (
              <Button variant="outline" size="sm" className="group" asChild>
                <a href="/ca.mobileconfig">
                  <Download className="gs-nudge-down h-3.5 w-3.5" /> iOS Profile (.mobileconfig)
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
            <a href={trustURL} className="font-mono text-foreground underline underline-offset-4">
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

      {/* Native OS Network Drive Mount */}
      <section className="space-y-4 border-b border-border/60 pb-8">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <HardDrive className="h-4 w-4 shrink-0 text-muted-foreground" />
              <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">Open as a Computer Drive</h2>
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">
              Connect in Finder, Windows Explorer, or iPhone Files using your Go-Share email &amp; password.
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            onClick={() => copyCommand("dav-url", davURL, "Copied drive URL")}
          >
            {copiedKey === "dav-url" ? (
              <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}{" "}
            Copy Drive URL
          </Button>
        </div>

        <Tabs defaultValue="win-dav" className="min-w-0">
          <TabsList className="no-scrollbar flex w-full justify-start overflow-x-auto sm:inline-flex sm:w-auto">
            <TabsTrigger value="win-dav">Windows Explorer</TabsTrigger>
            <TabsTrigger value="mac-dav">macOS Finder</TabsTrigger>
            <TabsTrigger value="ios-dav">iOS / iPadOS Files</TabsTrigger>
            <TabsTrigger value="linux-dav">Linux Files</TabsTrigger>
          </TabsList>
          <TabsContent value="win-dav" className="space-y-2 rounded-lg border border-border/80 bg-card p-3.5">
            {renderCopyableCmd("win-dav", winMountCmd, "Windows mount command")}
            <p className="text-[11px] text-muted-foreground">
              Or open File Explorer → Map Network Drive → paste <code className="font-mono text-foreground">{davURL}</code> (trust the local CA first with <code>go-share trust-ca</code>).
            </p>
          </TabsContent>
          <TabsContent value="mac-dav" className="rounded-lg border border-border/80 bg-card p-3.5 text-xs text-muted-foreground">
            In Finder press <strong className="text-foreground">⌘K</strong> (Go → Connect to Server), enter{" "}
            <code className="break-all font-mono text-foreground">{davURL}</code>, and sign in as a Registered User with your Go-Share email &amp; password.
          </TabsContent>
          <TabsContent value="ios-dav" className="rounded-lg border border-border/80 bg-card p-3.5 text-xs text-muted-foreground">
            Open the Apple <strong className="text-foreground">Files</strong> app → tap <strong>•••</strong> →{" "}
            <strong>Connect to Server</strong> → enter <code className="break-all font-mono text-foreground">{davURL}</code> (install the iOS CA profile from <code>/trust</code> first).
          </TabsContent>
          <TabsContent value="linux-dav" className="rounded-lg border border-border/80 bg-card p-3.5">
            {renderCopyableCmd("linux-dav", linuxMountCmd, "Linux GVFS mount command")}
          </TabsContent>
        </Tabs>

        <details className="group border-t border-border/60 pt-2 text-[11px] text-muted-foreground">
          <summary className="flex min-h-[36px] cursor-pointer list-none items-center justify-between gap-2 font-medium hover:text-foreground sm:min-h-[28px]">
            <span>Technical details</span>
            <span className="font-mono text-[10px] opacity-70 group-open:hidden">Show</span>
            <span className="hidden font-mono text-[10px] opacity-70 group-open:inline">Hide</span>
          </summary>
          <p className="mt-1.5 font-mono text-[11px]">
            Protocol: WebDAV (RFC 4918) · Path: <span className="text-foreground">/dav/</span>
          </p>
        </details>
      </section>

      {/* Audit Log & Network Tabs (Admin Only) */}
      {isAdmin ? (
        <section className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <h2 className="font-display text-sm font-semibold tracking-[-0.025em]">
                Activity History{" "}
                <span className="ml-1 font-mono text-xs font-normal text-muted-foreground tabular-nums">
                  {auditTotal}
                </span>
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Tamper-checked log of actions on this device.
              </p>
            </div>
            <Button
              variant="outline"
              size="sm"
              onClick={() => copyCommand("verify-cmd", verifyCmd, "Copied go-share audit-verify command")}
            >
              {copiedKey === "verify-cmd" ? (
                <Check className="gs-check-pop h-3.5 w-3.5 text-signal-ink" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              Copy Verify CLI
            </Button>
          </div>

          <Tabs defaultValue="audit">
            <TabsList>
              <TabsTrigger value="audit">Activity Log</TabsTrigger>
              {netInfo && <TabsTrigger value="network">Network Details</TabsTrigger>}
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
                        <TableHead className="hidden text-[11px] font-medium uppercase tracking-wider text-muted-foreground lg:table-cell">Check ID</TableHead>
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
                          <TableCell className={cn("max-w-[140px] truncate text-xs text-foreground sm:max-w-xs", privacyMode && "select-none blur-[4px]")}>
                            {e.detail || (e.target_id ? truncateHash(e.target_id, 10, 6) : "—")}
                          </TableCell>
                          <TableCell className={cn("hidden font-mono text-xs text-muted-foreground tabular-nums md:table-cell", privacyMode && "select-none blur-[4px]")}>
                            {e.remote_ip || "—"}
                          </TableCell>
                          <TableCell className="hidden font-mono text-xs text-muted-foreground lg:table-cell" title={e.entry_hash_sha384}>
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
                <pre
                  className={cn(
                    "max-h-72 overflow-auto overscroll-contain rounded-xl border border-border/80 bg-card p-4 font-mono text-xs text-muted-foreground",
                    privacyMode && "select-none blur-[5px]"
                  )}
                >
                  {networkJSON}
                </pre>
              </TabsContent>
            )}
          </Tabs>
        </section>
      ) : (
        <section className="rounded-xl border border-border/80 bg-card px-4 py-3.5 text-xs text-muted-foreground">
          <p className="font-medium text-foreground">Signed Audit Log</p>
          <p className="mt-0.5">
            Workspace audit logs and network diagnostics are visible to workspace admins only.
          </p>
        </section>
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
