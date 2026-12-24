"use client";

import * as React from "react";
import { createPortal } from "react-dom";
import { usePathname, useRouter } from "next/navigation";
import { ArrowLeft, ArrowRight, X } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";

export const TOUR_DONE_KEY = "goshare.tour.v1.done";
export const TOUR_PENDING_KEY = "goshare.tour.v1.pending";
export const TOUR_SKIPPED_KEY = "goshare.tour.v1.skipped";
export const TOUR_STEP_KEY = "goshare.tour.v1.step";
export const TOUR_STEPS_COUNT = 5;

export function readSavedTourStep(): number | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(TOUR_STEP_KEY);
    if (raw === null) return null;
    const parsed = Number.parseInt(raw, 10);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed >= TOUR_STEPS_COUNT) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function writeSavedTourStep(stepIndex: number): void {
  if (typeof window === "undefined") return;
  const clamped = Math.max(0, Math.min(TOUR_STEPS_COUNT - 1, Math.trunc(stepIndex)));
  try {
    window.localStorage.setItem(TOUR_STEP_KEY, String(clamped));
    window.dispatchEvent(new Event("goshare:tour-state-changed"));
  } catch {
    // ignore storage errors
  }
}

export function clearSavedTourStep(): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(TOUR_STEP_KEY);
    window.dispatchEvent(new Event("goshare:tour-state-changed"));
  } catch {
    // ignore storage errors
  }
}

interface TourStepDef {
  id: string;
  title: string;
  body: string;
  mobileFallbackBody?: string;
  tip?: string;
  selectors: string[];
  preferredSide: "bottom" | "top" | "right" | "left";
  beforeEnter?: () => void;
}

const TOUR_STEPS: TourStepDef[] = [
  {
    id: "vault",
    title: "Your Private Vault",
    body: "Upload or drag-and-drop any file right here. Everything stays stored and encrypted on your own device — never in the cloud.",
    tip: "Drag any file straight onto the window anytime.",
    selectors: ['[data-tour="vault-area"]', '[data-tour="vault-upload"]'],
    preferredSide: "bottom",
  },
  {
    id: "nearby",
    title: "Nearby Devices",
    body: "Phones and laptops on your Wi-Fi show up here automatically. Drag a file onto any device to send it right away.",
    selectors: ['[data-tour="nearby-devices"]'],
    preferredSide: "bottom",
    beforeEnter: () => {
      if (typeof window !== "undefined") {
        window.dispatchEvent(new Event("goshare:expand-nearby"));
      }
    },
  },
  {
    id: "phone",
    title: "Connect Your Phone",
    body: "Scan once with your phone's camera to pair it — no passwords to type. After that, send files in one tap from either screen.",
    mobileFallbackBody: "Tap your account menu and choose Connect Phone to scan once with your camera — no passwords to type.",
    selectors: [
      '[data-tour="connect-phone-desktop"]',
      '[data-tour="connect-phone-mobile"]',
      '[data-tour="account-menu"]',
    ],
    preferredSide: "right",
  },
  {
    id: "drop",
    title: "Drop (No Account Needed)",
    body: "Need a file from a friend or guest? Open Drop to get a 6-digit PIN or QR code they can scan — no sign-up required.",
    selectors: [
      '[data-tour="nav-drop"]',
      '[data-tour="nav-drop-desktop"]',
      '[data-tour="nav-drop-mobile"]',
    ],
    preferredSide: "right",
  },
  {
    id: "clipboard",
    title: "Shared Clipboard",
    body: "Copy text or a screenshot on your laptop and paste it on your phone in seconds. Replay this tour anytime from Quick Tour & Help in your menu.",
    selectors: [
      '[data-tour="nav-clipboard"]',
      '[data-tour="nav-clipboard-desktop"]',
      '[data-tour="nav-clipboard-mobile"]',
    ],
    preferredSide: "right",
  },
];

interface Rect {
  top: number;
  left: number;
  width: number;
  height: number;
  right: number;
  bottom: number;
}

const GUTTER = 12;
const GAP = 14;
const CUTOUT_PAD = 6;
const MOBILE_NAV_SAFE = 80;

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function isElementVisible(el: Element | null): el is HTMLElement {
  if (!(el instanceof HTMLElement)) return false;
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return false;
  const style = window.getComputedStyle(el);
  if (style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) {
    return false;
  }
  return true;
}

function findVisibleTarget(selectors: string[]): { el: HTMLElement; selector: string } | null {
  if (typeof document === "undefined") return null;
  for (const selector of selectors) {
    const matches = Array.from(document.querySelectorAll(selector));
    for (const m of matches) {
      if (isElementVisible(m)) {
        return { el: m, selector };
      }
    }
  }
  return null;
}

export function computePopoverStyle(
  targetRect: Rect | null,
  cardSize: { width: number; height: number },
  viewport: { width: number; height: number; isMobile: boolean },
  preferredSide: "bottom" | "top" | "right" | "left" = "bottom"
): React.CSSProperties {
  if (!targetRect) {
    return {
      left: "50%",
      top: "50%",
      transform: "translate(-50%, -50%)",
    };
  }

  const bottomSafe = viewport.isMobile ? MOBILE_NAV_SAFE : GUTTER;
  const maxTop = Math.max(GUTTER, viewport.height - cardSize.height - bottomSafe);

  const spot: Rect = {
    top: targetRect.top - CUTOUT_PAD,
    left: targetRect.left - CUTOUT_PAD,
    right: targetRect.right + CUTOUT_PAD,
    bottom: targetRect.bottom + CUTOUT_PAD,
    width: targetRect.width + CUTOUT_PAD * 2,
    height: targetRect.height + CUTOUT_PAD * 2,
  };

  const order: Array<"right" | "bottom" | "top" | "left"> = viewport.isMobile
    ? ["bottom", "top"]
    : [preferredSide, "bottom", "right", "top", "left"];

  const fitsVert = (y: number) => y >= GUTTER && y + cardSize.height <= viewport.height - bottomSafe;
  const fitsHoriz = (x: number) => x >= GUTTER && x + cardSize.width <= viewport.width - GUTTER;

  for (const side of order) {
    if (side === "right") {
      const x = spot.right + GAP;
      const y = clamp(spot.top + spot.height / 2 - cardSize.height / 2, GUTTER, maxTop);
      if (fitsHoriz(x) && fitsVert(y)) {
        return { left: Math.round(x), top: Math.round(y) };
      }
    }
    if (side === "left") {
      const x = spot.left - GAP - cardSize.width;
      const y = clamp(spot.top + spot.height / 2 - cardSize.height / 2, GUTTER, maxTop);
      if (fitsHoriz(x) && fitsVert(y)) {
        return { left: Math.round(x), top: Math.round(y) };
      }
    }
    if (side === "bottom") {
      const x = clamp(
        spot.left + spot.width / 2 - cardSize.width / 2,
        GUTTER,
        Math.max(GUTTER, viewport.width - cardSize.width - GUTTER)
      );
      const y = spot.bottom + GAP;
      if (fitsVert(y)) {
        return { left: Math.round(x), top: Math.round(y) };
      }
    }
    if (side === "top") {
      const x = clamp(
        spot.left + spot.width / 2 - cardSize.width / 2,
        GUTTER,
        Math.max(GUTTER, viewport.width - cardSize.width - GUTTER)
      );
      const y = spot.top - GAP - cardSize.height;
      if (fitsVert(y)) {
        return { left: Math.round(x), top: Math.round(y) };
      }
    }
  }

  return {
    left: Math.round(
      clamp(
        viewport.width / 2 - cardSize.width / 2,
        GUTTER,
        Math.max(GUTTER, viewport.width - cardSize.width - GUTTER)
      )
    ),
    top: Math.round(maxTop),
  };
}

function getPrefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function ProductTour({ enabled }: { enabled: boolean }) {
  const pathname = usePathname();
  const router = useRouter();
  const [mounted, setMounted] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [waitingForHome, setWaitingForHome] = React.useState(false);
  const [stepIdx, setStepIdx] = React.useState(0);
  const [targetRect, setTargetRect] = React.useState<Rect | null>(null);
  const [matchedSelector, setMatchedSelector] = React.useState<string>("");
  const [viewport, setViewport] = React.useState({ width: 1440, height: 900, isMobile: false });
  const [cardSize, setCardSize] = React.useState({ width: 340, height: 190 });
  const [isDark, setIsDark] = React.useState(true);

  const cardRef = React.useRef<HTMLDivElement | null>(null);
  const nextBtnRef = React.useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = React.useRef<HTMLElement | null>(null);
  const pendingStepRef = React.useRef<number>(0);
  const maskId = React.useId().replace(/:/g, "");

  React.useEffect(() => {
    setMounted(true);
  }, []);

  React.useEffect(() => {
    if (!open || typeof document === "undefined") return;
    const syncTheme = () => {
      setIsDark(document.documentElement.classList.contains("dark"));
    };
    syncTheme();
    const obs = new MutationObserver(syncTheme);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => obs.disconnect();
  }, [open]);

  const launchTourAt = React.useCallback(
    (targetStep: number, resetProgress: boolean) => {
      if (!enabled) return;
      const clamped = Math.max(0, Math.min(TOUR_STEPS.length - 1, Math.trunc(targetStep)));
      if (resetProgress) {
        try {
          localStorage.removeItem(TOUR_DONE_KEY);
          localStorage.removeItem(TOUR_SKIPPED_KEY);
        } catch {
          // ignore storage errors
        }
      }
      writeSavedTourStep(clamped);
      if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
        previousFocusRef.current = document.activeElement;
      }
      if (pathname !== "/" && pathname !== "/app") {
        pendingStepRef.current = clamped;
        setWaitingForHome(true);
        router.push("/");
        return;
      }
      setWaitingForHome(false);
      setStepIdx(clamped);
      setOpen(true);
    },
    [enabled, pathname, router]
  );

  const startTour = React.useCallback(() => {
    launchTourAt(0, true);
  }, [launchTourAt]);

  const resumeTour = React.useCallback(() => {
    const saved = readSavedTourStep() ?? 0;
    launchTourAt(saved, false);
  }, [launchTourAt]);

  // Listen for global replay & resume events
  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onStart = () => startTour();
    const onResume = () => resumeTour();
    window.addEventListener("goshare:start-tour", onStart);
    window.addEventListener("goshare:resume-tour", onResume);
    return () => {
      window.removeEventListener("goshare:start-tour", onStart);
      window.removeEventListener("goshare:resume-tour", onResume);
    };
  }, [startTour, resumeTour]);

  // Complete deferred start/resume after navigating back to /
  React.useEffect(() => {
    if (!waitingForHome || !enabled) return;
    if (pathname === "/" || pathname === "/app") {
      const timer = window.setTimeout(() => {
        setWaitingForHome(false);
        setStepIdx(pendingStepRef.current);
        setOpen(true);
      }, 160);
      return () => window.clearTimeout(timer);
    }
  }, [waitingForHome, enabled, pathname]);

  // Consume pending auto-launch flag set by Setup Wizard Step 3
  React.useEffect(() => {
    if (!enabled || open) return;
    if (pathname !== "/" && pathname !== "/app") return;
    let pending = false;
    try {
      pending = localStorage.getItem(TOUR_PENDING_KEY) === "1";
    } catch {
      pending = false;
    }
    if (!pending) return;
    const timer = window.setTimeout(() => {
      try {
        localStorage.removeItem(TOUR_PENDING_KEY);
      } catch {
        // ignore
      }
      writeSavedTourStep(0);
      if (typeof document !== "undefined" && document.activeElement instanceof HTMLElement) {
        previousFocusRef.current = document.activeElement;
      }
      setStepIdx(0);
      setOpen(true);
    }, 180);
    return () => window.clearTimeout(timer);
  }, [enabled, open, pathname]);

  // Persist current step on tab close / reload while tour is open
  React.useEffect(() => {
    if (!open || typeof window === "undefined") return;
    const persistCurrent = () => {
      writeSavedTourStep(stepIdx);
    };
    window.addEventListener("pagehide", persistCurrent);
    window.addEventListener("beforeunload", persistCurrent);
    return () => {
      window.removeEventListener("pagehide", persistCurrent);
      window.removeEventListener("beforeunload", persistCurrent);
    };
  }, [open, stepIdx]);

  const finishTour = React.useCallback(
    (skipped: boolean) => {
      try {
        localStorage.removeItem(TOUR_PENDING_KEY);
        if (skipped) {
          writeSavedTourStep(stepIdx);
          localStorage.setItem(TOUR_SKIPPED_KEY, "1");
          toast.info(
            `Tour paused at Step ${stepIdx + 1} of ${TOUR_STEPS.length} — resume anytime from Quick Tour & Help`
          );
        } else {
          localStorage.setItem(TOUR_DONE_KEY, "1");
          localStorage.removeItem(TOUR_SKIPPED_KEY);
          clearSavedTourStep();
        }
      } catch {
        // ignore storage failures
      }
      setOpen(false);
      setTargetRect(null);
      setMatchedSelector("");
      const prev = previousFocusRef.current;
      previousFocusRef.current = null;
      if (prev && typeof prev.focus === "function") {
        window.setTimeout(() => prev.focus(), 0);
      }
    },
    [stepIdx]
  );

  const currentStep = TOUR_STEPS[stepIdx];

  const handleNext = React.useCallback(() => {
    if (stepIdx >= TOUR_STEPS.length - 1) {
      finishTour(false);
    } else {
      const nextIdx = Math.min(TOUR_STEPS.length - 1, stepIdx + 1);
      writeSavedTourStep(nextIdx);
      setStepIdx(nextIdx);
    }
  }, [stepIdx, finishTour]);

  const handleBack = React.useCallback(() => {
    const prevIdx = Math.max(0, stepIdx - 1);
    writeSavedTourStep(prevIdx);
    setStepIdx(prevIdx);
  }, [stepIdx]);

  // Measure target rect & keep synced with layout/scroll/resize
  React.useEffect(() => {
    if (!open || !currentStep) return;

    currentStep.beforeEnter?.();

    let rafId: number | null = null;
    let observedEl: HTMLElement | null = null;
    let ro: ResizeObserver | null = null;
    let scrolledOnce = false;

    const measure = () => {
      rafId = null;
      const vw = window.innerWidth;
      const vh = window.innerHeight;
      setViewport({ width: vw, height: vh, isMobile: vw < 1024 });

      const found = findVisibleTarget(currentStep.selectors);
      if (!found) {
        setMatchedSelector("");
        setTargetRect(null);
        return;
      }

      if (observedEl !== found.el) {
        ro?.disconnect();
        observedEl = found.el;
        if (typeof ResizeObserver !== "undefined") {
          ro = new ResizeObserver(() => scheduleMeasure());
          ro.observe(found.el);
        }
      }

      if (!scrolledOnce) {
        scrolledOnce = true;
        const r0 = found.el.getBoundingClientRect();
        const outside =
          r0.top < 24 || r0.bottom > vh - (vw < 1024 ? MOBILE_NAV_SAFE + 12 : 24);
        if (outside) {
          found.el.scrollIntoView({
            block: "center",
            inline: "nearest",
            behavior: getPrefersReducedMotion() ? "auto" : "smooth",
          });
        }
      }

      const r = found.el.getBoundingClientRect();
      setMatchedSelector(found.selector);
      setTargetRect({
        top: r.top,
        left: r.left,
        width: r.width,
        height: r.height,
        right: r.right,
        bottom: r.bottom,
      });
    };

    const scheduleMeasure = () => {
      if (rafId !== null) return;
      rafId = window.requestAnimationFrame(measure);
    };

    measure();
    const settleTimer = window.setTimeout(measure, 180);
    const settleTimer2 = window.setTimeout(measure, 360);

    window.addEventListener("resize", scheduleMeasure, { passive: true });
    window.addEventListener("scroll", scheduleMeasure, { passive: true, capture: true });

    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      window.clearTimeout(settleTimer);
      window.clearTimeout(settleTimer2);
      ro?.disconnect();
      window.removeEventListener("resize", scheduleMeasure);
      window.removeEventListener("scroll", scheduleMeasure, { capture: true });
    };
  }, [open, currentStep]);

  // Measure popover card dimensions so placement never clips offscreen
  React.useLayoutEffect(() => {
    if (!open || !cardRef.current) return;
    const rect = cardRef.current.getBoundingClientRect();
    if (rect.width > 0 && rect.height > 0) {
      setCardSize((prev) =>
        Math.abs(prev.width - rect.width) > 1 || Math.abs(prev.height - rect.height) > 1
          ? { width: rect.width, height: rect.height }
          : prev
      );
    }
  }, [open, stepIdx, matchedSelector, viewport.width]);

  // Focus Next CTA on initial open for accessible keyboard flow
  React.useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => {
      nextBtnRef.current?.focus();
    }, 30);
    return () => window.clearTimeout(timer);
  }, [open]);

  // Keyboard navigation: Left / Right / Esc
  React.useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        finishTour(true);
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        handleNext();
      } else if (e.key === "ArrowLeft") {
        e.preventDefault();
        handleBack();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, finishTour, handleNext, handleBack]);

  if (!mounted || !enabled || !open || !currentStep) return null;

  const isLast = stepIdx === TOUR_STEPS.length - 1;
  const bodyCopy =
    currentStep.id === "phone" && matchedSelector === '[data-tour="account-menu"]' && currentStep.mobileFallbackBody
      ? currentStep.mobileFallbackBody
      : currentStep.body;

  const popoverStyle = computePopoverStyle(targetRect, cardSize, viewport, currentStep.preferredSide);
  const clampedSpot = targetRect
    ? {
        x: Math.max(2, targetRect.left - CUTOUT_PAD),
        y: Math.max(2, targetRect.top - CUTOUT_PAD),
        w: Math.max(0, Math.min(viewport.width - 4, targetRect.width + CUTOUT_PAD * 2)),
        h: Math.max(0, Math.min(viewport.height - 4, targetRect.height + CUTOUT_PAD * 2)),
      }
    : null;

  return createPortal(
    <div className="fixed inset-0 z-[70]" role="presentation">
      {/* Live region announcing step changes to screen readers */}
      <div aria-live="polite" className="sr-only">
        {`Step ${stepIdx + 1} of ${TOUR_STEPS.length}: ${currentStep.title}`}
      </div>

      {/* Zero-dep SVG Spotlight Mask Backdrop */}
      <svg
        aria-hidden="true"
        className="fixed inset-0 h-[100dvh] w-screen"
        width={viewport.width}
        height={viewport.height}
        viewBox={`0 0 ${viewport.width} ${viewport.height}`}
      >
        <defs>
          <mask id={`gs-tour-mask-${maskId}`}>
            <rect x="0" y="0" width={viewport.width} height={viewport.height} fill="white" />
            {clampedSpot && (
              <rect
                x={clampedSpot.x}
                y={clampedSpot.y}
                width={clampedSpot.w}
                height={clampedSpot.h}
                rx={12}
                ry={12}
                fill="black"
              />
            )}
          </mask>
        </defs>
        <rect
          x="0"
          y="0"
          width={viewport.width}
          height={viewport.height}
          fill={isDark ? "rgba(9, 9, 11, 0.72)" : "rgba(9, 9, 11, 0.50)"}
          mask={`url(#gs-tour-mask-${maskId})`}
        />
        {clampedSpot && (
          <rect
            x={clampedSpot.x}
            y={clampedSpot.y}
            width={clampedSpot.w}
            height={clampedSpot.h}
            rx={12}
            ry={12}
            fill="none"
            stroke="hsl(var(--gs-signal))"
            strokeWidth="1.5"
            strokeOpacity="0.9"
          />
        )}
      </svg>

      {/* Hairline Floating Popover Card */}
      <div
        ref={cardRef}
        key={currentStep.id}
        role="dialog"
        aria-modal="true"
        aria-labelledby="gs-tour-title"
        aria-describedby="gs-tour-desc"
        style={popoverStyle}
        className="gs-bar-enter fixed z-[71] w-[min(340px,calc(100vw-24px))] rounded-xl border border-border bg-card p-4 text-card-foreground shadow-2xl"
      >
        <div className="flex items-center justify-between gap-2">
          <span className="rounded-md border border-border bg-secondary/50 px-2 py-0.5 font-mono text-[11px] font-medium text-muted-foreground tabular-nums">
            <span className="text-foreground">{stepIdx + 1}</span> of {TOUR_STEPS.length}
          </span>
          <button
            type="button"
            onClick={() => finishTour(true)}
            aria-label="Skip tour"
            className="inline-flex min-h-[44px] items-center gap-1 rounded-md px-2 text-xs font-medium text-muted-foreground transition-colors duration-150 hover:bg-secondary/70 hover:text-foreground sm:min-h-[30px]"
          >
            <span>Skip tour</span>
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="mt-2.5">
          <h2 id="gs-tour-title" className="font-display text-base font-semibold tracking-[-0.025em] text-foreground">
            {currentStep.title}
          </h2>
          <p id="gs-tour-desc" className="mt-1.5 text-[13px] leading-relaxed text-muted-foreground">
            {bodyCopy}
          </p>
          {currentStep.tip && (
            <p className="mt-2 text-[11px] text-muted-foreground/90">{currentStep.tip}</p>
          )}
        </div>

        {/* Hairline 5-Segment Progress Bar (zero dots) */}
        <div className="mt-4 grid grid-cols-5 gap-1.5" aria-hidden="true">
          {TOUR_STEPS.map((s, idx) => (
            <div
              key={s.id}
              className={`h-[2px] rounded-full ${idx <= stepIdx ? "bg-foreground" : "bg-secondary"}`}
            />
          ))}
        </div>

        <div className="mt-3.5 flex items-center justify-between gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={handleBack}
            disabled={stepIdx === 0}
            className="min-h-[44px] px-3 sm:min-h-[34px]"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back
          </Button>
          <span className="hidden font-mono text-[10px] text-muted-foreground sm:inline">
            ← → · Esc
          </span>
          <Button
            ref={nextBtnRef}
            type="button"
            variant="default"
            size="sm"
            onClick={handleNext}
            className="min-h-[44px] px-3.5 sm:min-h-[34px]"
          >
            {isLast ? "Start Sharing" : "Next"}
            {!isLast && <ArrowRight className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>
    </div>,
    document.body
  );
}
