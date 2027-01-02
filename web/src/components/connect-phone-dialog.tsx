"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  Check,
  CheckCircle2,
  Clipboard,
  Copy,
  Eye,
  EyeOff,
  Loader2,
  RefreshCw,
  Send,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth, useDevices, useSecurityUX } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api, MobileQRHandoff } from "@/lib/api";
import { safeCopyText } from "@/lib/preview";
import { cn } from "@/lib/utils";

export function ConnectPhonePanel({
  active,
  onDone,
  onConnected,
  compact = false,
}: {
  active: boolean;
  onDone?: () => void;
  onConnected?: (info: { device_name: string; platform?: string }) => void;
  compact?: boolean;
}) {
  const { setupStatus } = useAuth();
  const { lastDeviceConnected, selfDeviceId } = useDevices();
  const { privacyMode } = useSecurityUX();
  const router = useRouter();

  const tlsAuto = setupStatus?.tls_mode === "auto" || (typeof window !== "undefined" && window.location.protocol === "https:");
  const [firstTimePhone, setFirstTimePhone] = React.useState<boolean>(tlsAuto);
  const [qrAddressMode, setQrAddressMode] = React.useState<"mdns" | "ip">("mdns");
  const [handoff, setHandoff] = React.useState<MobileQRHandoff | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [secsLeft, setSecsLeft] = React.useState(0);
  const [qrRevealed, setQrRevealed] = React.useState(!privacyMode);
  const [copied, setCopied] = React.useState(false);
  const [connectedInfo, setConnectedInfo] = React.useState<{ device_name: string; platform?: string } | null>(null);

  const openedAtRef = React.useRef<number>(Date.now());
  const handoffIdRef = React.useRef<string>("");

  React.useEffect(() => {
    setQrRevealed(!privacyMode);
  }, [privacyMode]);

  const cancelCurrent = React.useCallback((id?: string) => {
    const target = id || handoffIdRef.current;
    if (!target) return;
    handoffIdRef.current = "";
    void api.cancelMobileQR(target).catch(() => {});
  }, []);

  const mintQR = React.useCallback(
    async (forTrust: boolean, preserveExisting = false) => {
      cancelCurrent();
      setLoading(true);
      setError("");
      setConnectedInfo(null);
      if (!preserveExisting) {
        setHandoff(null);
      }
      openedAtRef.current = Date.now();
      try {
        const res = await api.createMobileQR(forTrust);
        handoffIdRef.current = res.handoff_id;
        setHandoff(res);
        setQrRevealed(!privacyMode);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Could not generate mobile sign-in QR");
        setHandoff(null);
      } finally {
        setLoading(false);
      }
    },
    [cancelCurrent, privacyMode]
  );

  // Mint once per open with for_trust_onboarding=tlsAuto (which returns both qr_svg and trust_qr_svg),
  // so switching between "First-time phone" and "Already trusted" swaps instantaneously with zero layout shift.
  React.useEffect(() => {
    if (!active) {
      cancelCurrent();
      setHandoff(null);
      setConnectedInfo(null);
      setQrAddressMode("mdns");
      return;
    }
    void mintQR(tlsAuto, false);
    return () => {
      cancelCurrent();
    };
  }, [active, tlsAuto, mintQR, cancelCurrent]);

  // Tick countdown cleanly
  React.useEffect(() => {
    if (!handoff?.expires_at || connectedInfo) {
      setSecsLeft(0);
      return;
    }
    const expMs = Date.parse(handoff.expires_at);
    if (!Number.isFinite(expMs)) return;
    const tick = () => {
      const s = Math.max(0, Math.ceil((expMs - Date.now()) / 1000));
      setSecsLeft(s);
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [handoff?.expires_at, connectedInfo]);

  const onConnectedRef = React.useRef(onConnected);
  onConnectedRef.current = onConnected;

  // Live morph when SSE device.connected fires for a newly connected phone
  React.useEffect(() => {
    if (!active || !lastDeviceConnected) return;
    if (lastDeviceConnected.at < openedAtRef.current) return;
    if (lastDeviceConnected.device_id && lastDeviceConnected.device_id === selfDeviceId) return;
    handoffIdRef.current = ""; // Already consumed
    const info = {
      device_name: lastDeviceConnected.device_name || "Phone",
      platform: lastDeviceConnected.platform,
    };
    setConnectedInfo(info);
    onConnectedRef.current?.(info);
  }, [active, lastDeviceConnected, selfDeviceId]);

  const ipPair =
    firstTimePhone && handoff?.trust_claim_url && handoff?.trust_qr_svg
      ? { url: handoff.trust_claim_url, svg: handoff.trust_qr_svg }
      : { url: handoff?.claim_url || "", svg: handoff?.qr_svg || "" };
  const mdnsPair = firstTimePhone
    ? handoff?.mdns_trust_url && handoff?.mdns_trust_qr_svg
      ? { url: handoff.mdns_trust_url, svg: handoff.mdns_trust_qr_svg }
      : null
    : handoff?.mdns_url && handoff?.mdns_qr_svg
    ? { url: handoff.mdns_url, svg: handoff.mdns_qr_svg }
    : null;
  const hasMdnsQR = Boolean(mdnsPair);
  const useMdns = qrAddressMode === "mdns" && hasMdnsQR;
  const activePair = useMdns && mdnsPair ? mdnsPair : ipPair;
  const activeURL = activePair.url;
  const activeSVG = activePair.svg;
  const qrSrc = React.useMemo(
    () => (activeSVG ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(activeSVG)}` : ""),
    [activeSVG]
  );
  const expired = Boolean(handoff && secsLeft <= 0 && !loading && !connectedInfo);

  const handleCopyLink = async () => {
    if (!activeURL) return;
    const ok = await safeCopyText(activeURL);
    if (ok) {
      setCopied(true);
      toast.success("Copied single-use phone sign-in link");
      window.setTimeout(() => setCopied(false), 1600);
    }
  };

  if (connectedInfo) {
    return (
      <div className="gs-bar-enter flex flex-col items-center space-y-4 py-4 text-center">
        <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-signal/30 bg-signal/10 text-signal-ink">
          <CheckCircle2 className="gs-check-pop h-6 w-6" />
        </div>
        <div className="max-w-full space-y-1">
          <p className="max-w-full break-words text-base font-semibold tracking-tight text-foreground">
            {connectedInfo.device_name} connected!
          </p>
          <p className="text-xs text-muted-foreground">
            Your phone is connected and ready to send or receive files.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
          <Button
            size="sm"
            className="h-9 sm:h-8"
            onClick={() => {
              onDone?.();
              router.push("/drop");
            }}
          >
            <Send className="h-3.5 w-3.5" /> Send File
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-9 sm:h-8"
            onClick={() => {
              onDone?.();
              router.push("/clipboard");
            }}
          >
            <Clipboard className="h-3.5 w-3.5" /> Open Clipboard
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Mode Toggle: First-time phone vs Already trusted */}
      {tlsAuto && (
        <div className="grid grid-cols-2 rounded-lg border border-border/80 bg-secondary/40 p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setFirstTimePhone(true)}
            className={cn(
              "min-h-[38px] rounded-md px-2.5 py-1.5 text-center font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] sm:min-h-[30px]",
              firstTimePhone ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
            )}
          >
            First-time phone
          </button>
          <button
            type="button"
            onClick={() => setFirstTimePhone(false)}
            className={cn(
              "min-h-[38px] rounded-md px-2.5 py-1.5 text-center font-medium transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] sm:min-h-[30px]",
              !firstTimePhone ? "border border-border/80 bg-background text-foreground" : "text-muted-foreground hover:text-foreground"
            )}
          >
            Already trusted
          </button>
        </div>
      )}

      <div className="flex min-h-[296px] flex-col items-center justify-center gap-3 rounded-xl border border-border/80 bg-card p-5 text-center">
        {loading && !handoff ? (
          <div className="flex h-44 w-44 flex-col items-center justify-center gap-2 text-xs text-muted-foreground">
            <Loader2 className="h-5 w-5 animate-spin motion-reduce:animate-none" />
            <span>Generating single-use QR…</span>
          </div>
        ) : error ? (
          <div className="flex h-44 flex-col items-center justify-center gap-3 px-4 text-center">
            <p className="text-xs text-destructive">{error}</p>
            <Button size="sm" variant="outline" className="h-9 sm:h-8" onClick={() => void mintQR(tlsAuto, false)}>
              <RefreshCw className="h-3.5 w-3.5" /> Try Again
            </Button>
          </div>
        ) : expired ? (
          <div className="flex h-44 flex-col items-center justify-center gap-3 px-4 text-center">
            <p className="text-xs font-medium text-foreground">QR code expired</p>
            <p className="text-[11px] text-muted-foreground">
              QR codes expire after a short time to keep your account safe.
            </p>
            <Button size="sm" className="h-9 sm:h-8" onClick={() => void mintQR(tlsAuto, false)}>
              <RefreshCw className="h-3.5 w-3.5" /> Generate Fresh QR
            </Button>
          </div>
        ) : qrSrc ? (
          <div className="relative">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={qrSrc}
              alt="Connect Phone QR code"
              className={cn(
                compact ? "h-40 w-40" : "h-48 w-48",
                "rounded-xl border border-border bg-white p-2.5 transition-[filter,opacity] duration-150",
                (!qrRevealed || privacyMode) && "select-none blur-md",
                loading && "opacity-45"
              )}
            />
            {loading && (
              <div className="absolute inset-0 flex items-center justify-center rounded-xl bg-background/30">
                <Loader2 className="h-5 w-5 animate-spin text-foreground motion-reduce:animate-none" />
              </div>
            )}
            {!loading && (!qrRevealed || privacyMode) && (
              <button
                type="button"
                disabled={privacyMode}
                onClick={() => setQrRevealed(true)}
                className="absolute inset-0 flex flex-col items-center justify-center gap-1 rounded-xl bg-background/60 text-xs font-medium text-foreground backdrop-blur-[2px] disabled:cursor-not-allowed"
              >
                <Eye className="h-4 w-4" />
                <span>{privacyMode ? "Masked in Privacy Mode" : "Reveal QR"}</span>
              </button>
            )}
          </div>
        ) : null}

        {!error && !expired && handoff && (
          <div className="w-full space-y-2">
            {hasMdnsQR && (
              <div className="space-y-1.5">
                <div className="mx-auto grid w-full max-w-[356px] grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)] rounded-lg border border-border/80 bg-secondary/40 p-0.5 text-[11px]">
                  <button
                    type="button"
                    aria-pressed={useMdns}
                    onClick={() => setQrAddressMode("mdns")}
                    className={cn(
                      "min-h-[44px] rounded-md px-2 py-1 font-medium leading-tight transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] sm:min-h-[30px]",
                      useMdns
                        ? "border border-border/80 bg-background text-foreground"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    Direct .local (recommended)
                  </button>
                  <button
                    type="button"
                    aria-pressed={!useMdns}
                    onClick={() => setQrAddressMode("ip")}
                    className={cn(
                      "min-h-[44px] rounded-md px-2 py-1 font-medium leading-tight transition-[background-color,color,transform] duration-150 ease-out-quint active:scale-[0.98] sm:min-h-[30px]",
                      !useMdns
                        ? "border border-border/80 bg-background text-foreground"
                        : "text-muted-foreground hover:text-foreground"
                    )}
                  >
                    IP fallback
                  </button>
                </div>
                <p className="flex flex-wrap items-center justify-center gap-x-1.5 gap-y-0.5 text-[11px] leading-relaxed text-muted-foreground">
                  <span>{useMdns ? "Didn't open on your phone?" : "Using IP address fallback."}</span>
                  <button
                    type="button"
                    onClick={() => setQrAddressMode(useMdns ? "ip" : "mdns")}
                    className="inline-flex min-h-[44px] items-center rounded-sm px-1 font-medium text-foreground underline decoration-border underline-offset-4 transition-[color,text-decoration-color] duration-150 ease-out-quint hover:text-signal-ink hover:decoration-signal focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:min-h-0 sm:px-0.5"
                  >
                    {useMdns ? "Switch to IP address" : "Switch back to .local"}
                  </button>
                </p>
              </div>
            )}
            <div className="flex items-center justify-center gap-1.5 font-mono text-xs text-muted-foreground">
              <Loader2 className="h-3 w-3 shrink-0 animate-spin text-muted-foreground motion-reduce:animate-none" />
              <span>{loading ? "Refreshing QR…" : "Waiting for phone to scan…"}</span>
            </div>
            <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
              Expires in {Math.floor(secsLeft / 60)}:{String(secsLeft % 60).padStart(2, "0")} · Single-use
            </p>
            <div className="flex flex-wrap items-center justify-center gap-1.5 pt-0.5">
              <Button
                variant="outline"
                size="sm"
                className="h-9 gap-1.5 text-xs sm:h-7"
                disabled={loading}
                onClick={() => void handleCopyLink()}
              >
                {copied ? <Check className="gs-check-pop h-3 w-3 text-signal-ink" /> : <Copy className="h-3 w-3" />}
                Copy Link
              </Button>
              {!privacyMode && (
                <Button
                  variant="ghost"
                  size="sm"
                  className="h-9 gap-1 px-2.5 text-xs text-muted-foreground sm:h-7 sm:px-2"
                  disabled={loading}
                  onClick={() => setQrRevealed((v) => !v)}
                >
                  {qrRevealed ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                  {qrRevealed ? "Hide" : "Show"}
                </Button>
              )}
              <Button
                variant="ghost"
                size="sm"
                className="h-9 gap-1 px-2.5 text-xs text-muted-foreground sm:h-7 sm:px-2"
                disabled={loading}
                onClick={() => void mintQR(tlsAuto, true)}
              >
                <RefreshCw className={cn("h-3 w-3", loading && "animate-spin motion-reduce:animate-none")} /> Refresh
              </Button>
            </div>
          </div>
        )}
      </div>

      <p className="flex items-start gap-2 text-[11px] leading-relaxed text-muted-foreground">
        <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
        <span>
          {firstTimePhone && tlsAuto
            ? "Point your phone camera at this code. On iPhone, open the link in Safari for a quick one-time setup — then you'll be signed in automatically."
            : "This code works once and can't change admin settings. Your sign-in token stays privately on your device."}
        </span>
      </p>
    </div>
  );
}

export function ConnectPhoneDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader className="min-w-0 pr-6">
          <DialogTitle className="flex items-center gap-2">
            <Smartphone className="h-4 w-4 text-muted-foreground" /> Connect Phone
          </DialogTitle>
          <DialogDescription>
            Scan once with your phone camera to sign in with zero typing and stay live on this Wi-Fi.
          </DialogDescription>
        </DialogHeader>
        <ConnectPhonePanel active={open} onDone={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  );
}
