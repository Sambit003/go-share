"use client";

import * as React from "react";
import { ArrowRight, Check, CheckCircle2, Loader2, Lock, ShieldCheck, Smartphone } from "lucide-react";
import { toast } from "sonner";
import { BrandLogo } from "@/components/brand-logo";
import { ConnectPhonePanel } from "@/components/connect-phone-dialog";
import {
  clearSavedTourStep,
  TOUR_DONE_KEY,
  TOUR_PENDING_KEY,
  TOUR_SKIPPED_KEY,
} from "@/components/product-tour";
import { useAuth, useDevices, useMesh, useSecurityUX } from "@/components/providers";
import { PasswordInput } from "@/components/security-dialogs";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import { friendlyErrorMessage } from "@/lib/friendly-error";
import { cn } from "@/lib/utils";

export const SETUP_CHECKPOINT_KEY = "goshare.setup.v2.checkpoint";
export type SetupCheckpoint = "phone" | "ready" | "done";

export function readSetupCheckpoint(): SetupCheckpoint | null {
  if (typeof window === "undefined") return null;
  try {
    const v = window.localStorage.getItem(SETUP_CHECKPOINT_KEY);
    if (v === "phone" || v === "ready" || v === "done") return v;
    return null;
  } catch {
    return null;
  }
}

export function writeSetupCheckpoint(cp: SetupCheckpoint): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(SETUP_CHECKPOINT_KEY, cp);
    window.dispatchEvent(new Event("goshare:setup-checkpoint-changed"));
  } catch {
    // ignore storage errors in private browsing
  }
}

export interface SetupWizardFinishOptions {
  startTour?: boolean;
  phonePaired?: boolean;
}

function validateEmail(email: string): string {
  const v = email.trim();
  if (!v) return "Please enter your email address";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return "Enter a valid email (like you@home.local)";
  return "";
}

function validatePassword(pw: string): string {
  if (!pw) return "Please choose a password";
  if (pw.length < 8) return "Use at least 8 characters";
  if (pw.length > 128) return "Keep your password to 128 characters or fewer";
  return "";
}

function getPasswordStrength(pw: string): { score: 0 | 1 | 2 | 3 | 4; label: string } {
  if (!pw) return { score: 0, label: "" };
  if (pw.length < 8) return { score: 1, label: "A few more characters (8 min)" };
  let score = 2;
  if (pw.length >= 12) score += 1;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw) && /\d/.test(pw)) score += 1;
  else if (/[^A-Za-z0-9]/.test(pw)) score += 1;
  const clamped = Math.min(4, score) as 2 | 3 | 4;
  const labels: Record<2 | 3 | 4, string> = {
    2: "Good — works well for home Wi-Fi",
    3: "Strong password",
    4: "Very strong password",
  };
  return { score: clamped, label: labels[clamped] };
}

const STEP_LABELS: Record<1 | 2 | 3, string> = {
  1: "Create Space",
  2: "Pair Phone",
  3: "You're Ready",
};

export function SetupWizard({
  onFinished,
  initialStep = 1,
  resumeMode = false,
  onPause,
}: {
  onFinished: (opts?: SetupWizardFinishOptions) => void;
  initialStep?: 1 | 2 | 3;
  resumeMode?: boolean;
  onPause?: () => void;
}) {
  const { loginWithTokens, setupStatus } = useAuth();
  const { otherDevices, lastDeviceConnected, selfDeviceId } = useDevices();
  const { selfNode } = useMesh();
  const { privacyMode } = useSecurityUX();

  const [step, setStep] = React.useState<1 | 2 | 3>(initialStep);
  const [name, setName] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [touched, setTouched] = React.useState<{ email?: boolean; password?: boolean }>({});
  const [formError, setFormError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [pairedPhoneName, setPairedPhoneName] = React.useState("");
  const [phonePersisted, setPhonePersisted] = React.useState(false);
  const [isCoarsePointer, setIsCoarsePointer] = React.useState(false);

  const headingRef = React.useRef<HTMLHeadingElement | null>(null);
  const step2EnteredAtRef = React.useRef<number>(0);
  const initialOtherIdsRef = React.useRef<Set<string>>(new Set());
  const advanceTimerRef = React.useRef<number | null>(null);

  const emailErr = touched.email ? validateEmail(email) : "";
  const passwordErr = touched.password ? validatePassword(password) : "";
  const strength = getPasswordStrength(password);

  React.useEffect(() => {
    try {
      setPhonePersisted(localStorage.getItem("goshare.onboard.v1.phone") === "1");
    } catch {
      setPhonePersisted(false);
    }
  }, []);

  React.useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(pointer: coarse)");
    setIsCoarsePointer(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setIsCoarsePointer(e.matches);
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, []);

  React.useEffect(() => {
    return () => {
      if (advanceTimerRef.current !== null) {
        window.clearTimeout(advanceTimerRef.current);
      }
    };
  }, []);

  React.useEffect(() => {
    if (step === 2) {
      step2EnteredAtRef.current = Date.now();
      initialOtherIdsRef.current = resumeMode
        ? new Set()
        : new Set(otherDevices.map((d) => d.device_id || d.id || "").filter(Boolean));
    }
    if (step > 1) {
      const t = window.setTimeout(() => headingRef.current?.focus(), 40);
      return () => window.clearTimeout(t);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step, resumeMode]);

  // Automatically celebrate & advance from Step 2 -> Step 3 when a phone connects via SSE
  React.useEffect(() => {
    if (step !== 2) return;

    let detectedName = "";
    if (
      lastDeviceConnected &&
      lastDeviceConnected.at >= step2EnteredAtRef.current &&
      (!lastDeviceConnected.device_id || lastDeviceConnected.device_id !== selfDeviceId)
    ) {
      detectedName = lastDeviceConnected.device_name || "Your phone";
    } else {
      const fresh = otherDevices.find((d) => {
        const id = d.device_id || d.id || "";
        return id && id !== selfDeviceId && !initialOtherIdsRef.current.has(id);
      });
      if (fresh) {
        detectedName = fresh.device_name || "Your phone";
      }
    }

    if (!detectedName || advanceTimerRef.current !== null) return;

    setPairedPhoneName(detectedName);
    setPhonePersisted(true);
    try {
      localStorage.setItem("goshare.onboard.v1.phone", "1");
    } catch {
      // ignore storage errors
    }
    // Persist Step 3 checkpoint immediately so closing mid-celebration never repeats Step 2
    writeSetupCheckpoint("ready");
    toast.success(privacyMode ? "Phone paired — you're ready to share" : `${detectedName} paired!`);
    advanceTimerRef.current = window.setTimeout(() => {
      advanceTimerRef.current = null;
      setStep(3);
    }, 1200);
  }, [step, otherDevices, lastDeviceConnected, selfDeviceId, privacyMode]);

  const handleCreateSpace = async (e: React.FormEvent) => {
    e.preventDefault();
    setTouched({ email: true, password: true });
    const eErr = validateEmail(email);
    const pErr = validatePassword(password);
    if (eErr || pErr) return;

    setBusy(true);
    setFormError("");
    try {
      const displayName = name.trim() || email.split("@")[0] || "Owner";
      const res = await api.register(email.trim(), displayName, password);
      // Save Step 2 checkpoint BEFORE transitioning so tab close or reload picks up at Step 2
      writeSetupCheckpoint("phone");
      loginWithTokens(res.user, res.tokens, res.sudo_token);
      toast.success("Your private space is ready");
      setStep(2);
    } catch (err) {
      const msg = friendlyErrorMessage(err, "Couldn't create your account right now. Please try again.", "auth");
      setFormError(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  const handleSkipPhone = () => {
    if (advanceTimerRef.current !== null) {
      window.clearTimeout(advanceTimerRef.current);
      advanceTimerRef.current = null;
    }
    setPairedPhoneName("");
    writeSetupCheckpoint("ready");
    setStep(3);
  };

  const handlePhoneDone = () => {
    if (advanceTimerRef.current !== null) {
      window.clearTimeout(advanceTimerRef.current);
      advanceTimerRef.current = null;
    }
    writeSetupCheckpoint("ready");
    setStep(3);
  };

  const handlePauseStep2 = () => {
    if (advanceTimerRef.current !== null) {
      window.clearTimeout(advanceTimerRef.current);
      advanceTimerRef.current = null;
    }
    writeSetupCheckpoint(pairedPhoneName || otherDevices.length > 0 ? "ready" : "phone");
    toast.info("Setup paused — resume anytime from the top bar");
    if (onPause) {
      onPause();
    } else {
      onFinished({ startTour: false, phonePaired: Boolean(pairedPhoneName || otherDevices.length > 0) });
    }
  };

  const hasPairedPhone = Boolean(pairedPhoneName) || otherDevices.length > 0 || phonePersisted;
  const resolvedPairedName =
    pairedPhoneName || (otherDevices.length > 0 ? otherDevices[0].device_name || "Your phone" : "");

  const finishWithOptions = (startTour: boolean) => {
    writeSetupCheckpoint("done");
    if (startTour) {
      try {
        localStorage.setItem(TOUR_PENDING_KEY, "1");
        localStorage.removeItem(TOUR_DONE_KEY);
        localStorage.removeItem(TOUR_SKIPPED_KEY);
      } catch {
        // ignore storage errors
      }
      clearSavedTourStep();
    }
    onFinished({ startTour, phonePaired: hasPairedPhone });
  };

  const firstName = privacyMode ? "" : name.trim().split(/\s+/)[0] || "";

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background px-4 pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div aria-live="polite" className="sr-only">
        {`Step ${step} of 3: ${STEP_LABELS[step]}`}
      </div>

      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <BrandLogo size={42} />

          <div className="mt-4 inline-flex items-center gap-2 rounded-md border border-border bg-card px-2.5 py-1 font-mono text-[11px] text-muted-foreground tabular-nums">
            <span className="font-medium text-foreground">0{step} / 03</span>
            <span aria-hidden="true">·</span>
            <span>{resumeMode ? `Resuming · ${STEP_LABELS[step]}` : STEP_LABELS[step]}</span>
          </div>

          <div className="mt-3 grid w-full max-w-[300px] grid-cols-3 gap-2" aria-label="Setup progress">
            {([1, 2, 3] as const).map((n) => {
              const isDone = n < step;
              const isCurrent = n === step;
              return (
                <div key={n} className="flex flex-col items-center gap-1.5">
                  <div
                    aria-hidden="true"
                    className={cn(
                      "h-[2px] w-full rounded-sm",
                      isDone ? "bg-signal" : isCurrent ? "bg-foreground" : "bg-secondary"
                    )}
                  />
                  <span
                    className={cn(
                      "inline-flex max-w-full items-center gap-1 text-[10px] font-medium",
                      isDone
                        ? "text-signal-ink"
                        : isCurrent
                        ? "text-foreground"
                        : "text-muted-foreground"
                    )}
                  >
                    {isDone && <Check className="h-3 w-3 shrink-0 stroke-[2.5]" aria-hidden="true" />}
                    <span className="truncate">{STEP_LABELS[n]}</span>
                  </span>
                </div>
              );
            })}
          </div>

          <h1
            ref={headingRef}
            tabIndex={-1}
            className="mt-4 font-display text-2xl font-semibold tracking-[-0.035em] text-foreground outline-none"
          >
            {step === 1
              ? "Create your private space"
              : step === 2
              ? "Pair your phone now"
              : firstName
              ? `You're ready, ${firstName}!`
              : "You're ready!"}
          </h1>

          <p className="mt-1.5 max-w-sm text-sm text-muted-foreground">
            {step === 1
              ? "Private file sharing on your Wi-Fi — nothing ever goes to the cloud."
              : step === 2
              ? "Scan this code once with your phone's camera — no typing or app store needed."
              : hasPairedPhone
              ? `${privacyMode || !resolvedPairedName ? "Your phone" : resolvedPairedName} is paired and ready to send files.`
              : "Your private space is ready. Pair your phone anytime from the sidebar or menu."}
          </p>

          {step === 1 && selfNode?.name && (
            <p className="mt-1 font-mono text-[11px] text-muted-foreground">
              Hosting on {selfNode.name}
            </p>
          )}
        </div>

        <div className="rounded-xl border border-border bg-card p-5 sm:p-6">
          <div key={step} className="gs-bar-enter">
            {step === 1 ? (
              <form className="space-y-4" onSubmit={(e) => void handleCreateSpace(e)} noValidate>
                <div className="space-y-1.5">
                  <label htmlFor="wizard-name" className="text-xs font-medium text-foreground">
                    Your name <span className="font-normal text-muted-foreground">(optional)</span>
                  </label>
                  <Input
                    id="wizard-name"
                    type="text"
                    placeholder="Alex"
                    autoComplete="name"
                    enterKeyHint="next"
                    autoFocus
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="wizard-email" className="text-xs font-medium text-foreground">
                    Your email
                  </label>
                  <Input
                    id="wizard-email"
                    type="email"
                    placeholder="you@home.local"
                    autoComplete="email"
                    autoCapitalize="none"
                    autoCorrect="off"
                    enterKeyHint="next"
                    value={email}
                    onBlur={() => setTouched((t) => ({ ...t, email: true }))}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      setFormError("");
                    }}
                    aria-invalid={Boolean(emailErr)}
                  />
                  {emailErr && <p className="text-xs text-destructive">{emailErr}</p>}
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="wizard-password" className="text-xs font-medium text-foreground">
                    Password
                  </label>
                  <PasswordInput
                    id="wizard-password"
                    placeholder="At least 8 characters"
                    autoComplete="new-password"
                    enterKeyHint="go"
                    value={password}
                    onBlur={() => setTouched((t) => ({ ...t, password: true }))}
                    onChange={(e) => {
                      setPassword(e.target.value);
                      setFormError("");
                    }}
                    aria-invalid={Boolean(passwordErr)}
                  />

                  {/* Gentle 4-segment hairline strength bar */}
                  {password.length > 0 && (
                    <div className="space-y-1 pt-0.5">
                      <div className="flex gap-1" aria-hidden="true">
                        {[1, 2, 3, 4].map((seg) => {
                          const active = seg <= strength.score;
                          return (
                            <div
                              key={seg}
                              className={cn(
                                "h-1 flex-1 rounded-sm",
                                !active
                                  ? "bg-secondary"
                                  : strength.score === 1
                                  ? "bg-amber-500"
                                  : strength.score === 2
                                  ? "bg-foreground/60"
                                  : strength.score === 3
                                  ? "bg-foreground"
                                  : "bg-signal"
                              )}
                            />
                          );
                        })}
                      </div>
                      <p className="text-[11px] text-muted-foreground">{strength.label}</p>
                    </div>
                  )}

                  {passwordErr ? (
                    <p className="text-xs text-destructive">{passwordErr}</p>
                  ) : (
                    !password && (
                      <p className="text-[11px] text-muted-foreground">
                        This first account owns this device. Nobody else can sign up unless you invite them.
                      </p>
                    )
                  )}
                </div>

                {formError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive"
                  >
                    {formError}
                  </div>
                )}

                <Button type="submit" className="min-h-[44px] w-full sm:min-h-[40px]" disabled={busy}>
                  {busy ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> Creating your space…
                    </>
                  ) : (
                    <>
                      <Lock className="h-4 w-4" /> Create Private Space
                    </>
                  )}
                </Button>

                <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1 pt-1 text-[11px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1">
                    <Lock className="h-3.5 w-3.5 text-signal-ink" /> Encrypted on your device
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <ShieldCheck className="h-3.5 w-3.5 text-signal-ink" /> First account locks sign-ups
                  </span>
                </div>
              </form>
            ) : step === 2 ? (
              <div className="space-y-4">
                {isCoarsePointer && (
                  <div className="rounded-lg border border-border bg-secondary/40 px-3 py-2 text-xs text-muted-foreground">
                    Setting up from your phone? Skip this step for now, then open Connect Phone on your computer later.
                  </div>
                )}

                {pairedPhoneName && (
                  <div className="gs-bar-enter flex items-center gap-2 rounded-lg border border-signal/30 bg-signal/10 px-3 py-2 text-xs font-medium text-signal-ink">
                    <CheckCircle2 className="gs-check-pop h-4 w-4 shrink-0" />
                    <span>{privacyMode ? "Phone paired — finishing setup…" : `${pairedPhoneName} paired — finishing setup…`}</span>
                  </div>
                )}

                <ConnectPhonePanel active={step === 2} compact onDone={handlePhoneDone} />

                <div className="space-y-3 border-t border-border/60 pt-4">
                  <div className="flex flex-col-reverse items-stretch justify-between gap-2 sm:flex-row sm:items-center">
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="min-h-[44px] text-xs text-muted-foreground hover:text-foreground sm:min-h-[34px]"
                      onClick={handlePauseStep2}
                    >
                      Pause &amp; finish later
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="min-h-[44px] shrink-0 sm:min-h-[34px]"
                      onClick={handleSkipPhone}
                    >
                      Skip for now <ArrowRight className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                  <div className="flex items-center justify-center sm:justify-start">
                    {setupStatus?.quick_mode && setupStatus.quick_drop_url ? (
                      <a
                        href={setupStatus.quick_drop_url}
                        className="inline-flex min-h-[44px] items-center justify-center gap-1.5 text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline sm:min-h-0"
                      >
                        <Smartphone className="h-3.5 w-3.5 shrink-0" /> Instant Drop (No Setup)
                      </a>
                    ) : (
                      <span className="text-center text-[11px] text-muted-foreground sm:text-left">
                        Optional · safe to close and resume anytime.
                      </span>
                    )}
                  </div>
                </div>
              </div>
            ) : (
              <div className="space-y-5">
                <div className="flex flex-col items-center py-1 text-center">
                  <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-signal/30 bg-signal/10 text-signal-ink">
                    <CheckCircle2 className="gs-check-pop h-6 w-6" />
                  </div>
                </div>

                <div className="divide-y divide-border/60 rounded-lg border border-border/80 bg-background/50 px-3.5 text-xs">
                  <div className="flex items-center gap-2.5 py-2.5">
                    <Check className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
                    <span className="text-foreground">Private space created on this device</span>
                  </div>
                  <div className="flex items-center gap-2.5 py-2.5">
                    {hasPairedPhone ? (
                      <Check className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
                    ) : (
                      <Smartphone className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    )}
                    <span className={hasPairedPhone ? "text-foreground" : "text-muted-foreground"}>
                      {hasPairedPhone
                        ? "Phone paired for one-tap sending"
                        : "Phone pairing skipped (available anytime)"}
                    </span>
                  </div>
                  <div className="flex items-center gap-2.5 py-2.5">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-signal-ink" />
                    <span className="text-foreground">Everything stays on your local Wi-Fi</span>
                  </div>
                </div>

                <div className="space-y-2">
                  <Button
                    type="button"
                    className="min-h-[44px] w-full"
                    onClick={() => finishWithOptions(true)}
                  >
                    Take a 45-second tour <ArrowRight className="h-4 w-4" />
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    className="min-h-[44px] w-full"
                    onClick={() => finishWithOptions(false)}
                  >
                    Jump right in
                  </Button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
