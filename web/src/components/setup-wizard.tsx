"use client";

import * as React from "react";
import { ArrowRight, CheckCircle2, Loader2, Lock, ShieldCheck, Smartphone } from "lucide-react";
import { toast } from "sonner";
import { BrandLogo } from "@/components/brand-logo";
import { ConnectPhonePanel } from "@/components/connect-phone-dialog";
import { useAuth, useMesh } from "@/components/providers";
import { PasswordInput } from "@/components/security-dialogs";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";

function validateEmail(email: string): string {
  const v = email.trim();
  if (!v) return "Email address is required";
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return "Enter a valid email (e.g. you@lan.local)";
  return "";
}

function validatePassword(pw: string): string {
  if (!pw) return "Password is required";
  if (pw.length < 8) return "Password must be at least 8 characters";
  if (pw.length > 128) return "Password must be 128 characters or fewer";
  return "";
}

export function SetupWizard({ onFinished }: { onFinished: () => void }) {
  const { loginWithTokens, setupStatus } = useAuth();
  const { selfNode } = useMesh();

  const [step, setStep] = React.useState<1 | 2>(1);
  const [email, setEmail] = React.useState("");
  const [name, setName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [touched, setTouched] = React.useState<{ email?: boolean; password?: boolean }>({});
  const [formError, setFormError] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const emailErr = touched.email ? validateEmail(email) : "";
  const passwordErr = touched.password ? validatePassword(password) : "";

  const handleCreateAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    setTouched({ email: true, password: true });
    const eErr = validateEmail(email);
    const pErr = validatePassword(password);
    if (eErr || pErr) return;

    setBusy(true);
    setFormError("");
    try {
      const res = await api.register(email.trim(), name.trim() || email.split("@")[0] || "Admin", password);
      loginWithTokens(res.user, res.tokens, res.sudo_token);
      toast.success("Admin vault created — post-quantum encryption active");
      setStep(2);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Could not create admin account";
      setFormError(msg);
      toast.error(msg);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-[100svh] flex-col items-center justify-center bg-background px-4 pb-[calc(1.5rem+env(safe-area-inset-bottom,0px))] pl-[max(1rem,env(safe-area-inset-left,0px))] pr-[max(1rem,env(safe-area-inset-right,0px))] pt-[calc(1.5rem+env(safe-area-inset-top,0px))]">
      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <BrandLogo size={42} />
          <div className="mt-4 inline-flex items-center gap-2 rounded-full border border-border/80 bg-card px-3 py-1 font-mono text-[11px] text-muted-foreground tabular-nums">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
            <span>Step {step} of 2</span>
            <span aria-hidden="true">·</span>
            <span>{step === 1 ? "Create Admin Vault" : "Connect Phone (Optional)"}</span>
          </div>
          <h1 className="mt-4 font-display text-2xl font-semibold tracking-[-0.035em] text-foreground">
            {step === 1 ? "Set up your private vault" : "Connect your phone"}
          </h1>
          <p className="mt-1.5 max-w-sm text-sm text-muted-foreground">
            {step === 1
              ? selfNode
                ? `${selfNode.name} · Keep gigabytes in the room. Zero cloud.`
                : "Share gigabytes across the room. Zero cloud, every transfer encrypted."
              : "Scan once to sign in on mobile with zero typing, or skip straight to your vault."}
          </p>
        </div>

        <div className="rounded-2xl border border-border/80 bg-card p-5 shadow-sm sm:p-6">
          <div key={step} className="gs-bar-enter">
            {step === 1 ? (
              <form className="space-y-4" onSubmit={(e) => void handleCreateAdmin(e)} noValidate>
                <div className="space-y-1.5">
                  <label htmlFor="wizard-email" className="text-xs font-medium text-foreground">
                    Admin email
                  </label>
                  <Input
                    id="wizard-email"
                    type="email"
                    placeholder="you@lan.local"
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
                  <label htmlFor="wizard-name" className="text-xs font-medium text-foreground">
                    Display name <span className="font-normal text-muted-foreground">(optional)</span>
                  </label>
                  <Input
                    id="wizard-name"
                    type="text"
                    placeholder="Studio MacBook"
                    autoComplete="name"
                    enterKeyHint="next"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>

                <div className="space-y-1.5">
                  <label htmlFor="wizard-password" className="text-xs font-medium text-foreground">
                    Vault password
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
                  {passwordErr ? (
                    <p className="text-xs text-destructive">{passwordErr}</p>
                  ) : (
                    <p className="text-[11px] text-muted-foreground">
                      First account becomes the vault administrator and locks open sign-ups automatically.
                    </p>
                  )}
                </div>

                {formError && (
                  <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                    {formError}
                  </div>
                )}

                <Button type="submit" className="w-full" disabled={busy}>
                  {busy ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" /> Creating Admin Vault…
                    </>
                  ) : (
                    <>
                      <Lock className="h-4 w-4" /> Create Admin Vault
                    </>
                  )}
                </Button>

                <div className="flex flex-wrap items-center justify-center gap-x-4 gap-y-1 pt-1 text-[11px] text-muted-foreground">
                  <span className="inline-flex items-center gap-1">
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-500" /> AES-256-GCM at rest
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" /> ML-DSA-87 signed
                  </span>
                </div>
              </form>
            ) : (
              <div className="space-y-4">
                <ConnectPhonePanel active={step === 2} compact onDone={onFinished} />

                <div className="flex items-center justify-between gap-2 border-t border-border/60 pt-4">
                  {setupStatus?.quick_mode && setupStatus.quick_drop_url ? (
                    <a
                      href={setupStatus.quick_drop_url}
                      className="inline-flex min-h-[40px] items-center gap-1.5 text-xs text-muted-foreground underline-offset-4 hover:text-foreground hover:underline sm:min-h-0"
                    >
                      <Smartphone className="h-3.5 w-3.5 shrink-0" /> Zero-CA Quick Drop
                    </a>
                  ) : (
                    <span className="text-[11px] text-muted-foreground">Connect phones anytime from the menu.</span>
                  )}
                  <Button size="sm" variant="default" className="shrink-0" onClick={onFinished}>
                    Skip to Vault <ArrowRight className="h-3.5 w-3.5" />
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
