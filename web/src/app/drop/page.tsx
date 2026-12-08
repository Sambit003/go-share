"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import { useRouter } from "next/navigation";
import { Camera, Check, CheckCircle2, Copy, Eye, EyeOff, KeyRound, Loader2, Trash2, UploadCloud } from "lucide-react";
import { toast } from "sonner";
import { AppShell } from "@/components/app-shell";
import { useAuth, useSecurityUX, useSSE } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { HoldButton } from "@/components/ui/hold-button";
import { Input } from "@/components/ui/input";
import { api, DropSession } from "@/lib/api";
import { safeCopyText } from "@/lib/preview";
import { cn, formatBytes, formatDateTime } from "@/lib/utils";

const QRScannerDialog = dynamic(
  () => import("@/components/qr-scanner-dialog").then((m) => m.QRScannerDialog),
  { ssr: false }
);

function QuickDropWorkspace() {
  const { user } = useAuth();
  const { eventTick } = useSSE();
  const { privacyMode } = useSecurityUX();
  const router = useRouter();

  const [guestPin, setGuestPin] = React.useState("");
  const [guestFile, setGuestFile] = React.useState<File | null>(null);
  const [guestResult, setGuestResult] = React.useState("");
  const [guestBusy, setGuestBusy] = React.useState(false);
  const [dropActive, setDropActive] = React.useState(false);
  const [scannerOpen, setScannerOpen] = React.useState(false);

  const [ttl, setTtl] = React.useState("600");
  const [maxFiles, setMaxFiles] = React.useState("10");
  const [createdSession, setCreatedSession] = React.useState<DropSession | null>(null);
  const [pinRevealed, setPinRevealed] = React.useState(false);
  const [copiedPin, setCopiedPin] = React.useState(false);
  const [sessions, setSessions] = React.useState<DropSession[]>([]);
  const [hostBusy, setHostBusy] = React.useState(false);
  const copyTimerRef = React.useRef<number | null>(null);

  React.useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    };
  }, []);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const pinParam = new URLSearchParams(window.location.search).get("pin");
    if (pinParam) {
      const digits = pinParam.replace(/\D/g, "").slice(0, 6);
      if (digits.length === 6) setGuestPin(digits);
    }
  }, []);

  const handleScannedDropQR = React.useCallback(
    (raw: string) => {
      const trimmed = raw.trim();
      if (/^\d{6}$/.test(trimmed)) {
        setGuestPin(trimmed);
        toast.success(`Filled Quick-Drop PIN ${trimmed}`);
        return;
      }
      try {
        const u = new URL(trimmed);
        const pinParam = u.searchParams.get("pin");
        if (pinParam && /^\d{6}$/.test(pinParam.replace(/\D/g, ""))) {
          const digits = pinParam.replace(/\D/g, "");
          setGuestPin(digits);
          toast.success(`Filled Quick-Drop PIN ${digits}`);
          return;
        }
        // Only auto-navigate when scanned URL belongs to the same Go-Share origin
        if (
          typeof window !== "undefined" &&
          u.origin === window.location.origin &&
          /^\/(room|s)\/[A-Za-z0-9_-]+$/.test(u.pathname)
        ) {
          router.push(u.pathname + u.search);
          return;
        }
      } catch {
        // not a URL
      }
      toast.error("QR code did not contain a 6-digit Quick-Drop PIN");
    },
    [router]
  );

  const loadSessions = React.useCallback(
    async (signal?: AbortSignal) => {
      if (!user) return;
      try {
        const res = await api.listDropSessions(signal);
        if (!signal?.aborted) setSessions(res.items || []);
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
      }
    },
    [user]
  );

  const dropTick = eventTick["drop.received"] || 0;
  React.useEffect(() => {
    const controller = new AbortController();
    void loadSessions(controller.signal);
    return () => controller.abort();
  }, [loadSessions, dropTick]);

  // Clear createdSession PIN automatically once it expires
  React.useEffect(() => {
    if (!createdSession?.expires_at) return;
    setPinRevealed(false);
    const delay = Date.parse(createdSession.expires_at) - Date.now();
    if (!Number.isFinite(delay) || delay <= 0) {
      setCreatedSession(null);
      return;
    }
    const timer = window.setTimeout(() => setCreatedSession(null), Math.min(delay, 2_147_483_647));
    return () => window.clearTimeout(timer);
  }, [createdSession?.expires_at]);

  React.useEffect(() => {
    if (privacyMode) setPinRevealed(false);
  }, [privacyMode]);

  const createdQRSrc = React.useMemo(
    () => (createdSession?.qr_svg ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(createdSession.qr_svg)}` : ""),
    [createdSession?.qr_svg]
  );

  const handleGuestUpload = async () => {
    if (guestPin.trim().length !== 6 || !guestFile) {
      toast.error("Enter a 6-digit PIN and choose a file");
      return;
    }
    setGuestBusy(true);
    setGuestResult("");
    try {
      const file = await api.guestDropUpload(guestPin.trim(), guestFile);
      const msg = `Delivered "${file.name}" (${formatBytes(file.size)})`;
      setGuestResult(msg);
      setGuestFile(null);
      setGuestPin("");
      toast.success(msg);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Quick-Drop upload failed");
    } finally {
      setGuestBusy(false);
    }
  };

  const handleCreateSession = async () => {
    setHostBusy(true);
    try {
      const sess = await api.createDropSession(parseInt(ttl, 10) || 600, parseInt(maxFiles, 10) || 10);
      setCreatedSession(sess);
      toast.success("6-digit Quick-Drop inbox opened");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to create Quick-Drop session");
    } finally {
      setHostBusy(false);
    }
  };

  const handleCloseSession = async (id: string) => {
    try {
      await api.closeDropSession(id);
      setCreatedSession((prev) => (prev?.id === id ? null : prev));
      toast.success("Quick-Drop inbox closed");
      await loadSessions();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Failed to close session");
    }
  };

  const handleCopyPin = async (pin: string) => {
    const ok = await safeCopyText(pin);
    if (!ok) return;
    setCopiedPin(true);
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => setCopiedPin(false), 1600);
    toast.success(`Copied PIN ${pin}`);
  };

  return (
    <div className="space-y-8">
      <div className="border-b border-border/60 pb-5">
        <h1 className="text-2xl font-semibold tracking-[-0.03em]">Quick-Drop</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Send or receive files over LAN with a temporary 6-digit PIN — no account required for guests
        </p>
      </div>

      <div className="grid grid-cols-1 gap-10 lg:grid-cols-2 lg:divide-x lg:divide-border/60">
        {/* Send With PIN */}
        <section className="min-w-0 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 flex-1">
              <h2 className="text-sm font-semibold tracking-tight">Send to a PIN Inbox</h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Scan a Quick-Drop QR or enter the recipient&apos;s 6-digit PIN to drop a file directly into their vault.
              </p>
            </div>
            <Button variant="outline" size="sm" className="shrink-0" onClick={() => setScannerOpen(true)}>
              <Camera className="h-3.5 w-3.5" /> Scan QR
            </Button>
          </div>

          <Input
            maxLength={6}
            inputMode="numeric"
            autoComplete="one-time-code"
            enterKeyHint="done"
            placeholder="000000"
            className="h-14 text-center font-mono text-2xl tracking-[0.4em] tabular-nums"
            value={guestPin}
            onChange={(e) => setGuestPin(e.target.value.replace(/\D/g, ""))}
          />

          <label
            onDragOver={(e) => {
              e.preventDefault();
              setDropActive(true);
            }}
            onDragLeave={() => setDropActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDropActive(false);
              const f = e.dataTransfer?.files?.[0];
              if (f) setGuestFile(f);
            }}
            className={cn(
              "flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed bg-card px-5 py-8 text-center transition-[border-color,background-color,transform] duration-150 ease-out-quint active:scale-[0.99]",
              dropActive ? "border-foreground bg-secondary/40" : "border-border hover:border-foreground/40"
            )}
          >
            <UploadCloud className="h-6 w-6 text-muted-foreground" />
            <span className="mt-2.5 max-w-full break-all text-sm font-medium text-foreground">
              {guestFile ? `${guestFile.name} (${formatBytes(guestFile.size)})` : "Choose or drop a file to send"}
            </span>
            <input
              type="file"
              className="hidden"
              onChange={(e) => {
                setGuestFile(e.target.files?.[0] || null);
                e.target.value = "";
              }}
            />
          </label>

          <Button className="w-full" disabled={guestBusy || guestPin.length !== 6 || !guestFile} onClick={handleGuestUpload}>
            {guestBusy && <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" />}
            {guestBusy ? "Encrypting & Sending..." : "Send File"}
          </Button>

          {guestResult && (
            <div className="gs-bar-enter flex items-center gap-2 text-xs text-emerald-600 dark:text-emerald-400">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span className="min-w-0 break-words">{guestResult}</span>
            </div>
          )}
        </section>

        {/* Receive With PIN */}
        <section className="min-w-0 space-y-5 lg:pl-10">
          <div>
            <h2 className="text-sm font-semibold tracking-tight">Open a Receiving PIN</h2>
            <p className="mt-1 text-xs text-muted-foreground">
              Generate a time-boxed PIN so guests on this Wi-Fi can send you files without logging in.
            </p>
          </div>

          {!user ? (
            <p className="text-sm text-muted-foreground">Sign in to open a Quick-Drop receiving PIN on this node.</p>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">TTL (sec)</label>
                  <Input type="number" inputMode="numeric" min={60} max={3600} value={ttl} onChange={(e) => setTtl(e.target.value)} />
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">Max files</label>
                  <Input type="number" inputMode="numeric" min={1} max={100} value={maxFiles} onChange={(e) => setMaxFiles(e.target.value)} />
                </div>
              </div>

              <Button variant="outline" className="w-full" disabled={hostBusy} onClick={handleCreateSession}>
                <KeyRound className="h-4 w-4" /> Generate 6-Digit PIN
              </Button>

              {createdSession?.pin && (
                <div className="gs-bar-enter flex flex-col items-center gap-3 rounded-xl border border-border bg-card p-5 text-center">
                  {createdQRSrc && (
                    <div className="relative">
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img
                        src={createdQRSrc}
                        alt="Quick-Drop PIN QR code"
                        className={cn(
                          "h-32 w-32 rounded-lg border border-border bg-white p-2 transition-[filter] duration-150",
                          (!pinRevealed || privacyMode) && "select-none blur-md"
                        )}
                      />
                      {(!pinRevealed || privacyMode) && (
                        <button
                          type="button"
                          disabled={privacyMode}
                          onClick={() => setPinRevealed(true)}
                          className="absolute inset-0 flex flex-col items-center justify-center gap-1 rounded-lg bg-background/60 text-[11px] font-medium text-foreground backdrop-blur-[2px] disabled:cursor-not-allowed"
                        >
                          <Eye className="h-4 w-4" />
                          <span>{privacyMode ? "Masked" : "Reveal QR"}</span>
                        </button>
                      )}
                    </div>
                  )}
                  <div className="space-y-2">
                    <div className="flex items-center justify-center gap-2">
                      <p className="font-mono text-3xl font-semibold tracking-[0.25em] text-foreground tabular-nums">
                        {pinRevealed && !privacyMode
                          ? `${createdSession.pin.slice(0, 3)} ${createdSession.pin.slice(3)}`
                          : "••• •••"}
                      </p>
                      {!privacyMode && (
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-8 w-8 shrink-0"
                          onClick={() => setPinRevealed((v) => !v)}
                          title={pinRevealed ? "Hide PIN & QR" : "Reveal PIN & QR"}
                          aria-label={pinRevealed ? "Hide PIN & QR" : "Reveal PIN & QR"}
                        >
                          {pinRevealed ? (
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
                        onClick={() => void handleCopyPin(createdSession.pin!)}
                        title="Copy 6-digit PIN (without revealing)"
                        aria-label="Copy 6-digit PIN"
                      >
                        {copiedPin ? (
                          <Check className="gs-check-pop h-4 w-4 text-emerald-500" />
                        ) : (
                          <Copy className="h-4 w-4 text-muted-foreground" />
                        )}
                      </Button>
                    </div>
                    <p className="text-xs text-muted-foreground tabular-nums">
                      Up to {createdSession.max_files} files · Expires {formatDateTime(createdSession.expires_at)}
                    </p>
                  </div>
                </div>
              )}

              {sessions.length > 0 && (
                <div className="space-y-2 border-t border-border/60 pt-4">
                  <p className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                    Active Inboxes ({sessions.length})
                  </p>
                  <div className="divide-y divide-border/60 overflow-hidden rounded-xl border border-border/80 bg-card">
                    {sessions.map((s) => (
                      <div key={s.id} className="flex items-center justify-between gap-2 px-3.5 py-2.5 text-xs">
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums">
                            <span className="font-medium text-foreground">{s.id.slice(0, 8)}</span>
                            <span className="text-muted-foreground">
                              {s.uploaded}/{s.max_files} files
                            </span>
                          </div>
                          <p className="truncate text-[11px] text-muted-foreground tabular-nums">
                            Expires {formatDateTime(s.expires_at)}
                          </p>
                        </div>
                        <HoldButton
                          onConfirm={() => handleCloseSession(s.id)}
                          holdingLabel={
                            <>
                              <Trash2 className="h-3 w-3" /> Closing...
                            </>
                          }
                        >
                          <Trash2 className="h-3 w-3" /> Close
                        </HoldButton>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </section>
      </div>

      {scannerOpen && (
        <QRScannerDialog
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          title="Scan Quick-Drop or Room QR"
          description="Point your camera at a Quick-Drop PIN QR, Broadcast Room QR, or share link QR."
          onScan={handleScannedDropQR}
        />
      )}
    </div>
  );
}

export default function DropPage() {
  return (
    <AppShell allowGuest>
      <QuickDropWorkspace />
    </AppShell>
  );
}
