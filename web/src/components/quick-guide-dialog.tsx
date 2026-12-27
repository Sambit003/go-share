"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  Clipboard,
  Download,
  Inbox,
  RotateCcw,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import { toast } from "sonner";
import { readSavedTourStep, TOUR_STEPS_COUNT } from "@/components/product-tour";
import { useAuth, usePWA } from "@/components/providers";
import { readSetupCheckpoint, SetupCheckpoint } from "@/components/setup-wizard";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

export const ONBOARD_DISMISSED_KEY = "goshare.onboard.v1.dismissed";
export const ONBOARD_CELEBRATED_KEY = "goshare.onboard.v1.celebrated";

export function QuickGuideDialog({
  open,
  onOpenChange,
  onConnectPhone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onConnectPhone?: () => void;
}) {
  const router = useRouter();
  const { setupStatus } = useAuth();
  const { isStandalone, canInstallPrompt, isIOS, promptInstall } = usePWA();
  const [savedTourStep, setSavedTourStep] = React.useState<number | null>(null);
  const [setupCheckpoint, setSetupCheckpoint] = React.useState<SetupCheckpoint | null>(null);

  const syncResumeState = React.useCallback(() => {
    setSavedTourStep(readSavedTourStep());
    setSetupCheckpoint(readSetupCheckpoint());
  }, []);

  React.useEffect(() => {
    if (!open) return;
    syncResumeState();
    window.addEventListener("storage", syncResumeState);
    window.addEventListener("focus", syncResumeState);
    window.addEventListener("goshare:tour-state-changed", syncResumeState);
    window.addEventListener("goshare:setup-checkpoint-changed", syncResumeState);
    return () => {
      window.removeEventListener("storage", syncResumeState);
      window.removeEventListener("focus", syncResumeState);
      window.removeEventListener("goshare:tour-state-changed", syncResumeState);
      window.removeEventListener("goshare:setup-checkpoint-changed", syncResumeState);
    };
  }, [open, syncResumeState]);

  const handleStartTour = () => {
    onOpenChange(false);
    window.setTimeout(() => {
      window.dispatchEvent(new Event("goshare:start-tour"));
    }, 60);
  };

  const handleResumeTour = () => {
    onOpenChange(false);
    window.setTimeout(() => {
      window.dispatchEvent(new Event("goshare:resume-tour"));
    }, 60);
  };

  const handleResumeSetup = () => {
    onOpenChange(false);
    window.setTimeout(() => {
      window.dispatchEvent(new Event("goshare:resume-setup"));
    }, 60);
  };

  const hasPausedSetup = setupCheckpoint === "phone" || setupCheckpoint === "ready";

  const handleResetChecklist = () => {
    try {
      localStorage.removeItem(ONBOARD_DISMISSED_KEY);
      localStorage.removeItem(ONBOARD_CELEBRATED_KEY);
    } catch {
      // ignore storage errors
    }
    window.dispatchEvent(new Event("goshare:reset-checklist"));
    onOpenChange(false);
    router.push("/");
    toast.success("Getting-started checklist is back in your Vault");
  };

  const items = [
    ...(!isStandalone && (canInstallPrompt || isIOS)
      ? [
          {
            icon: Download,
            title: "Install Go-Share App",
            body: canInstallPrompt
              ? "Add Go-Share to your home screen for one-tap launching and direct sharing from other apps."
              : "On iPhone or iPad, tap Share in Safari then Add to Home Screen for full-screen access.",
            actionLabel: canInstallPrompt ? "Install" : "Show steps",
            onAction: () => {
              onOpenChange(false);
              void promptInstall();
            },
          },
        ]
      : []),
    {
      icon: Smartphone,
      title: "Send to your phone",
      body: "Scan a QR code once with your phone's camera. After that, send files in one tap from either screen.",
      actionLabel: "Connect Phone",
      onAction: () => {
        onOpenChange(false);
        if (onConnectPhone) onConnectPhone();
        else window.dispatchEvent(new Event("goshare:open-connect-phone"));
      },
    },
    {
      icon: Inbox,
      title: "Get files from a guest",
      body: "Open Drop for a 6-digit PIN or QR code. Guests upload straight to you with no account needed.",
      actionLabel: "Open Drop",
      onAction: () => {
        onOpenChange(false);
        router.push("/drop");
      },
    },
    {
      icon: Clipboard,
      title: "Copy & paste across devices",
      body: "Paste text or a screenshot into Shared Clipboard, then open it on your phone to copy in one tap.",
      actionLabel: "Open Clipboard",
      onAction: () => {
        onOpenChange(false);
        router.push("/clipboard");
      },
    },
    {
      icon: ShieldCheck,
      title: "Fix the browser HTTPS warning",
      body: "Your browser warns because this runs on your own Wi-Fi. Run the one-time setup to turn on private HTTPS.",
      actionLabel: "Device Setup",
      onAction: () => {
        onOpenChange(false);
        const href = setupStatus?.trust_url || "/trust";
        window.location.href = href;
      },
    },
  ];

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader className="pr-6">
          <DialogTitle className="font-display text-lg font-semibold tracking-[-0.03em]">
            Quick Tour &amp; Help
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            Private file sharing on your own Wi-Fi — nothing ever goes to the cloud.
          </DialogDescription>
        </DialogHeader>

        {hasPausedSetup && (
          <div className="flex flex-col gap-2.5 rounded-xl border border-signal/30 bg-signal/10 px-3.5 py-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="min-w-0 space-y-0.5">
              <p className="text-xs font-semibold text-foreground">First-time setup paused</p>
              <p className="text-[11px] text-muted-foreground">
                {setupCheckpoint === "phone"
                  ? "Step 2 of 3: Pair your phone"
                  : "Step 3 of 3: Finish & take the 45-second tour"}
              </p>
            </div>
            <Button
              type="button"
              size="sm"
              onClick={handleResumeSetup}
              className="min-h-[44px] shrink-0 gap-1.5 sm:min-h-[32px]"
            >
              Resume first-time setup <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        )}

        <div className="divide-y divide-border/60 rounded-xl border border-border/80 bg-background/50">
          {items.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="flex items-start gap-3 p-3.5">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-border bg-secondary text-foreground">
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="text-xs font-semibold text-foreground">{item.title}</p>
                  <p className="text-xs leading-relaxed text-muted-foreground">{item.body}</p>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={item.onAction}
                  className="min-h-[44px] shrink-0 px-2.5 text-xs sm:min-h-[30px]"
                >
                  {item.actionLabel}
                </Button>
              </div>
            );
          })}
        </div>

        <DialogFooter className="flex-col-reverse gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-center">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={handleResetChecklist}
              className="min-h-[44px] gap-1.5 text-xs text-muted-foreground sm:min-h-[34px]"
            >
              <RotateCcw className="h-3.5 w-3.5" /> Show getting-started checklist
            </Button>
            {savedTourStep !== null && savedTourStep > 0 && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={handleStartTour}
                className="min-h-[44px] text-xs text-muted-foreground sm:min-h-[34px]"
              >
                Restart from Step 1
              </Button>
            )}
          </div>
          {savedTourStep !== null ? (
            <Button
              type="button"
              size="sm"
              onClick={handleResumeTour}
              className="min-h-[44px] gap-1.5 sm:min-h-[34px]"
            >
              Resume tour (Step {savedTourStep + 1} of {TOUR_STEPS_COUNT}) <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          ) : (
            <Button
              type="button"
              size="sm"
              onClick={handleStartTour}
              className="min-h-[44px] gap-1.5 sm:min-h-[34px]"
            >
              Replay 45-second tour <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
