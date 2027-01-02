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
        "gs-bar-enter relative rounded-xl border border-border bg-card p-4 text-left",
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
        <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
          <ShieldCheck className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1 space-y-2">
          <div>
            <p className="text-xs font-semibold text-foreground">Turn on Private HTTPS</p>
            <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
              A quick one-time setup unlocks camera QR scanning, skip-duplicate photo backup, and 1-tap clipboard
              paste.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 pt-0.5">
            <Button size="sm" className="min-h-[44px] gap-1.5 text-xs sm:min-h-0 sm:h-7" asChild>
              <a href={href}>
                <Lock className="h-3 w-3" />
                {isCoarsePointer ? (
                  <span>Set Up on Phone</span>
                ) : (
                  <>
                    <span className="sm:hidden">Set Up on Phone</span>
                    <span className="hidden sm:inline">Turn On Private HTTPS</span>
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
                {copied ? <Check className="gs-check-pop h-3 w-3 text-signal-ink" /> : <Copy className="h-3 w-3" />}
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
        "rounded-xl border border-border bg-card p-4 text-left",
        className
      )}
    >
      <div className="flex items-start gap-3">
        <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
          <Lock className="h-4 w-4" />
        </div>
        <div className="min-w-0 flex-1 space-y-2.5">
          <div>
            <p className="text-xs font-semibold text-foreground">Private HTTPS needed for {feature}</p>
            <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
              {description ||
                "Your browser only allows camera, photo duplicate-checking, and 1-tap clipboard on a private HTTPS connection. Complete the quick one-time setup to turn it on."}
            </p>
          </div>
          <Button size="sm" className="min-h-[44px] gap-1.5 text-xs sm:min-h-0 sm:h-8" asChild>
            <a href={href}>
              <ShieldCheck className="h-3.5 w-3.5" /> Set Up Private HTTPS
            </a>
          </Button>
        </div>
      </div>
    </div>
  );
}
