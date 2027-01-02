"use client";

import * as React from "react";
import { Download, PlusSquare, Share, Smartphone, X } from "lucide-react";
import { usePWA } from "@/components/providers";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

const INSTALL_DISMISSED_KEY = "goshare.pwa.install.dismissed.v1";

/**
 * Calm iOS Safari 2-step install dialog + fallback manual guidance.
 * Auto-hides completely once running inside display-mode: standalone.
 */
export function PWAInstallDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { isStandalone, canInstallPrompt, isIOS, promptInstall } = usePWA();

  if (isStandalone) return null;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-sm">
        <DialogHeader className="pr-6">
          <DialogTitle className="flex items-center gap-2 font-display text-lg font-semibold tracking-[-0.03em]">
            <Smartphone className="h-4 w-4 text-muted-foreground" />
            Install Go-Share App
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            Open Go-Share straight from your home screen — full screen, faster access, and share-sheet support.
          </DialogDescription>
        </DialogHeader>

        {canInstallPrompt ? (
          <div className="space-y-3 rounded-xl border border-border bg-secondary/40 p-4 text-xs text-muted-foreground">
            <p className="font-medium text-foreground">Ready to install on this device</p>
            <p className="leading-relaxed">
              Add Go-Share as an app for one-tap launching and direct sharing from other apps.
            </p>
          </div>
        ) : isIOS ? (
          <ol className="space-y-2.5 rounded-xl border border-border bg-secondary/40 p-4 text-xs text-foreground">
            <li className="flex items-start gap-3">
              <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-border bg-background font-mono text-[11px] font-medium tabular-nums">
                1
              </span>
              <span className="leading-relaxed">
                Tap the{" "}
                <span className="inline-flex items-center gap-1 font-semibold">
                  <Share className="inline h-3.5 w-3.5 text-muted-foreground" /> Share
                </span>{" "}
                button in Safari&apos;s toolbar.
              </span>
            </li>
            <li className="flex items-start gap-3">
              <span className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-border bg-background font-mono text-[11px] font-medium tabular-nums">
                2
              </span>
              <span className="leading-relaxed">
                Choose{" "}
                <span className="inline-flex items-center gap-1 font-semibold">
                  <PlusSquare className="inline h-3.5 w-3.5 text-muted-foreground" /> Add to Home Screen
                </span>
                , then tap <strong>Add</strong>.
              </span>
            </li>
          </ol>
        ) : (
          <div className="space-y-2 rounded-xl border border-border bg-secondary/40 p-4 text-xs text-muted-foreground">
            <p className="font-medium text-foreground">Install from your browser menu</p>
            <p className="leading-relaxed">
              Open your browser&apos;s menu and choose <strong>Install app</strong> or{" "}
              <strong>Add to Home Screen</strong>.
            </p>
          </div>
        )}

        <DialogFooter className="gap-2 sm:gap-2">
          <Button
            type="button"
            variant="outline"
            className="min-h-[44px] sm:min-h-[34px]"
            onClick={() => onOpenChange(false)}
          >
            {canInstallPrompt ? "Not now" : "Got it"}
          </Button>
          {canInstallPrompt && (
            <Button
              type="button"
              className="min-h-[44px] gap-1.5 sm:min-h-[34px]"
              onClick={() => {
                void promptInstall();
                onOpenChange(false);
              }}
            >
              <Download className="h-3.5 w-3.5" /> Install App
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Subtle, dismissible inline install card for mobile/desktop browsers.
 * Never shown when running inside display-mode: standalone.
 */
export function PWAInstallBanner() {
  const { isStandalone, canInstallPrompt, isIOS, promptInstall } = usePWA();
  const [dismissed, setDismissed] = React.useState(true);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    try {
      setDismissed(sessionStorage.getItem(INSTALL_DISMISSED_KEY) === "1");
    } catch {
      setDismissed(false);
    }
  }, []);

  if (isStandalone || dismissed || (!canInstallPrompt && !isIOS)) {
    return null;
  }

  const handleDismiss = () => {
    setDismissed(true);
    try {
      sessionStorage.setItem(INSTALL_DISMISSED_KEY, "1");
    } catch {
      // ignore storage errors
    }
  };

  return (
    <div
      role="region"
      aria-label="Install Go-Share App"
      className="gs-bar-enter mb-4 flex items-center justify-between gap-3 rounded-xl border border-border bg-card px-3.5 py-2.5 text-xs"
    >
      <div className="flex min-w-0 items-center gap-2.5">
        <Smartphone className="h-4 w-4 shrink-0 text-muted-foreground" />
        <p className="min-w-0 text-foreground">
          <span className="font-medium">Install Go-Share App</span>
          <span className="hidden text-muted-foreground sm:inline">
            {" "}
            — faster launch &amp; home screen access on this device.
          </span>
        </p>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <Button
          type="button"
          size="sm"
          className="min-h-[40px] gap-1.5 px-3 text-xs sm:min-h-[32px]"
          onClick={() => void promptInstall()}
        >
          <Download className="h-3.5 w-3.5" />
          <span>{canInstallPrompt ? "Install" : "How to install"}</span>
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label="Dismiss install banner"
          className="h-10 w-10 text-muted-foreground hover:text-foreground sm:h-8 sm:w-8"
          onClick={handleDismiss}
        >
          <X className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  );
}
