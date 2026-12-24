"use client";

import * as React from "react";
import { Check, Copy, Lock, ShieldCheck, X } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { safeCopyText } from "@/lib/preview";
import { cn } from "@/lib/utils";

const DISMISS_KEY = "goshare_tls_banner_dismissed";

function resolveTrustHref(trustUrl?: string): string {
  if (trustUrl) return trustUrl;
  if (typeof window !== "undefined") {
    if (window.location.protocol === "https:") {
      return `http://${window.location.hostname}:8080/trust`;
    }
    return "/trust";
  }
  return "/trust";
}

/**
 * Dismissible, non-blocking post-transfer Dual-CA HTTPS upgrade card.
 * Shown after completing a --quick / plain-HTTP transfer or when browsing over HTTP.
 */
export function TlsUpgradeBanner({
  trustUrl,
  className,
  forceShow = false,
}: {
  trustUrl?: string;
  className?: string;
  forceShow?: boolean;
}) {
  const [dismissed, setDismissed] = React.useState(false);
  const [copied, setCopied] = React.useState(false);
  const [isCoarsePointer, setIsCoarsePointer] = React.useState(false);

  React.useEffect(() => {
    if (typeof window !== "undefined") {
      if (typeof window.matchMedia === "function") {
        const mq = window.matchMedia("(pointer: coarse)");
        setIsCoarsePointer(mq.matches);
        const onChange = (e: MediaQueryListEvent) => setIsCoarsePointer(e.matches);
        mq.addEventListener?.("change", onChange);
        if (!forceShow) {
          try {
            if (sessionStorage.getItem(DISMISS_KEY) === "1") {
              setDismissed(true);
            }
          } catch {
            // ignore
          }
        }
        return () => mq.removeEventListener?.("change", onChange);
      }
      if (!forceShow) {
        try {
          if (sessionStorage.getItem(DISMISS_KEY) === "1") {
            setDismissed(true);
          }
        } catch {
          // ignore
        }
      }
    }
  }, [forceShow]);

  if (dismissed) return null;

  const href = resolveTrustHref(trustUrl);

  const handleDismiss = () => {
    setDismissed(true);
    try {
      sessionStorage.setItem(DISMISS_KEY, "1");
    } catch {
      // ignore
    }
  };

  const handleCopyCLI = async () => {
    const ok = await safeCopyText("go-share trust-ca");
    if (ok) {
      setCopied(true);
      toast.success("Copied `go-share trust-ca`");
      window.setTimeout(() => setCopied(false), 1600);
    }
  };

  return (
    <div
      className={cn(
        "gs-bar-enter relative rounded-xl border border-emerald-500/25 bg-card p-4 text-left shadow-sm",
        className
      )}
    >
      <button
        type="button"
        onClick={handleDismiss}
        aria-label="Dismiss HTTPS upgrade suggestion"
        className="absolute right-2 top-2 flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground transition-[background-color,color,transform] duration-150 ease-out-quint hover:bg-secondary hover:text-foreground active:scale-[0.95]"
      >
        <X className="h-3.5 w-3.5" />
      </button>

      <div className="flex items-start gap-3 pr-8">
        <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
          <ShieldCheck className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1 space-y-2">
          <div>
            <p className="text-xs font-semibold text-foreground">Upgrade to Green-Padlock HTTPS</p>
            <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
              Install your local Root CA once for Hybrid Post-Quantum TLS 1.3, live Camera QR scanning, SHA-384 Photo
              Backup dedup, and 1-tap image clipboard sync.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            <Button size="sm" className="h-9 gap-1.5 text-xs sm:h-7" asChild>
              <a href={href}>
                <Lock className="h-3 w-3" />
                {isCoarsePointer ? (
                  <span>Install Phone Profile (/trust)</span>
                ) : (
                  <>
                    <span className="sm:hidden">Install Phone Profile (/trust)</span>
                    <span className="hidden sm:inline">Enable HTTPS Trust</span>
                  </>
                )}
              </a>
            </Button>
            {!isCoarsePointer && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="hidden h-9 gap-1.5 font-mono text-[11px] sm:inline-flex sm:h-7"
                onClick={() => void handleCopyCLI()}
              >
                {copied ? <Check className="gs-check-pop h-3 w-3 text-emerald-500" /> : <Copy className="h-3 w-3" />}
                go-share trust-ca
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

/**
 * Compact contextual upgrade prompt for features gated by browser Secure Context (HTTPS):
 * QR Camera Scanner, SHA-384 Photo Backup dedup, and Device Clipboard API.
 */
export function SecureContextPrompt({
  feature,
  description,
  trustUrl,
  className,
}: {
  feature: string;
  description?: string;
  trustUrl?: string;
  className?: string;
}) {
  const href = resolveTrustHref(trustUrl);
  return (
    <div
      className={cn(
        "rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-4 text-left",
        className
      )}
    >
      <div className="flex items-start gap-3">
        <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
          <Lock className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1 space-y-2.5">
          <div>
            <p className="text-xs font-semibold text-foreground">{feature} requires HTTPS</p>
            <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
              {description ||
                "Browsers only unlock camera, Web Crypto, and clipboard access on a trusted HTTPS origin. Trust this server's local Root CA once to enable it."}
            </p>
          </div>
          <Button size="sm" className="h-9 gap-1.5 text-xs sm:h-8" asChild>
            <a href={href}>
              <ShieldCheck className="h-3.5 w-3.5" /> Enable HTTPS Trust
            </a>
          </Button>
        </div>
      </div>
    </div>
  );
}
