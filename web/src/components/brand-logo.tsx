"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

export type BrandLogoVariant = "obsidian" | "bone" | "signal" | "mono";

interface BrandLogoProps {
  className?: string;
  size?: number;
  variant?: BrandLogoVariant;
  live?: boolean;
}

const BRAND_GROUNDS: Record<
  BrandLogoVariant,
  { bg: string; border: string | null; beam: string; dot: string }
> = {
  obsidian: { bg: "#09090B", border: "#27272A", beam: "#FAFAFA", dot: "#10B981" },
  bone: { bg: "#F3F1EC", border: "#D8D4CA", beam: "#09090B", dot: "#059669" },
  signal: { bg: "#10B981", border: null, beam: "#09090B", dot: "#09090B" },
  mono: { bg: "#09090B", border: "#27272A", beam: "#FAFAFA", dot: "#FAFAFA" },
};

/**
 * Go-Share official brand mark (32×32 field, Brand Book v0.3.3):
 * Four grounds only: Obsidian (default), Bone, Signal, and One-ink (mono).
 * Corner radius rx="8", 45° beam & arrow (strokeWidth 2.5), and origin dot r="2.2".
 */
export function BrandLogo({ className, size = 28, variant = "obsidian" }: BrandLogoProps) {
  const palette = BRAND_GROUNDS[variant];
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      className={cn("shrink-0 select-none", className)}
      aria-label="Go-Share"
    >
      <rect width="32" height="32" rx="8" fill={palette.bg} />
      {palette.border && (
        <rect
          x="0.75"
          y="0.75"
          width="30.5"
          height="30.5"
          rx="7.25"
          stroke={palette.border}
          strokeWidth="1.2"
        />
      )}
      <g className="gs-brand-arrow">
        <path
          d="M11.5 11.5H20.5V20.5"
          stroke={palette.beam}
          strokeWidth="2.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <path
          d="M20.5 11.5L11.5 20.5"
          stroke={palette.beam}
          strokeWidth="2.5"
          strokeLinecap="round"
        />
      </g>
      <circle cx="11.5" cy="20.5" r="2.2" fill={palette.dot} />
    </svg>
  );
}

export function BrandWordmark({
  size = 24,
  variant = "obsidian",
  compact = false,
  className,
}: {
  size?: number;
  variant?: BrandLogoVariant;
  live?: boolean;
  compact?: boolean;
  className?: string;
}) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <BrandLogo size={size} variant={variant} />
      {!compact && (
        <span className="font-display text-[15px] font-semibold tracking-[-0.035em] text-foreground">
          Go-Share
        </span>
      )}
    </span>
  );
}
