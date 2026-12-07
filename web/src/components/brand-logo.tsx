"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface BrandLogoProps {
  className?: string;
  size?: number;
  live?: boolean;
}

/**
 * Minimal monochrome geometric relay mark — sharp at 16px through 64px,
 * zero gradients, zero visual noise. Two interlocking precision vectors
 * suggest direct peer-to-peer relay and a geometric "G" silhouette.
 */
export function BrandLogo({ className, size = 28 }: BrandLogoProps) {
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      className={cn("shrink-0 select-none text-foreground", className)}
      aria-label="Go-Share"
    >
      <rect width="32" height="32" rx="8" fill="currentColor" />
      <path
        d="M11.5 11.5H20.5V20.5"
        stroke="hsl(var(--background))"
        strokeWidth="2.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M20.5 11.5L11.5 20.5"
        stroke="hsl(var(--background))"
        strokeWidth="2.5"
        strokeLinecap="round"
      />
      <circle cx="11.5" cy="20.5" r="2" fill="hsl(var(--background))" />
    </svg>
  );
}

export function BrandWordmark({
  size = 24,
  compact = false,
  className,
}: {
  size?: number;
  live?: boolean;
  compact?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("inline-flex items-center gap-2.5", className)}>
      <BrandLogo size={size} />
      {!compact && (
        <span className="text-[15px] font-semibold tracking-[-0.025em] text-foreground">
          Go-Share
        </span>
      )}
    </div>
  );
}
