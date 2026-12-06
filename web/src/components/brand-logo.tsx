"use client";

import * as React from "react";
import { cn } from "@/lib/utils";

interface BrandLogoProps {
  className?: string;
  size?: number;
  live?: boolean;
}

export function BrandLogo({ className, size = 34, live = false }: BrandLogoProps) {
  const uid = React.useId();
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 128 128"
      width={size}
      height={size}
      fill="none"
      className={cn("shrink-0 select-none", className)}
      aria-label="Go-Share Logo"
    >
      <defs>
        <linearGradient id={`${uid}-bg`} x1="14" y1="10" x2="114" y2="118" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f172a" />
          <stop offset="100%" stopColor="#020617" />
        </linearGradient>
        <linearGradient id={`${uid}-ring`} x1="20" y1="16" x2="108" y2="112" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="55%" stopColor="#0ea5e9" />
          <stop offset="100%" stopColor="#10b981" />
        </linearGradient>
        <linearGradient id={`${uid}-link`} x1="36" y1="42" x2="92" y2="86" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#7dd3fc" />
          <stop offset="100%" stopColor="#34d399" />
        </linearGradient>
      </defs>
      <rect width="128" height="128" rx="30" fill={`url(#${uid}-bg)`} />
      <path
        d="M64 14L106 34V65C106 90.5 88.2 108.5 64 116C39.8 108.5 22 90.5 22 65V34L64 14Z"
        fill="#0b1222"
        stroke={`url(#${uid}-ring)`}
        strokeWidth="5.5"
        strokeLinejoin="round"
      />
      <path
        d="M64 26L94 40.5V64C94 82.8 81.2 96.5 64 102.8C46.8 96.5 34 82.8 34 64V40.5L64 26Z"
        stroke="#1e293b"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path
        d="M64 44L45 76H83L64 44Z"
        stroke={`url(#${uid}-link)`}
        strokeWidth="4"
        strokeLinecap="round"
        strokeLinejoin="round"
        opacity="0.92"
      />
      <circle cx="64" cy="44" r="7.5" fill="#38bdf8" stroke="#0b1222" strokeWidth="2.5" />
      <circle cx="45" cy="76" r="7.5" fill="#0ea5e9" stroke="#0b1222" strokeWidth="2.5" />
      <circle
        cx="83"
        cy="76"
        r="7.5"
        fill="#10b981"
        stroke="#0b1222"
        strokeWidth="2.5"
        className={live ? "animate-pulse" : undefined}
      />
      <circle cx="64" cy="65" r="3.5" fill="#e0f2fe" />
    </svg>
  );
}

export function BrandWordmark({
  size = 34,
  live = false,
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
      <BrandLogo size={size} live={live} />
      {!compact && (
        <div className="flex flex-col leading-none">
          <span className="text-base font-bold tracking-tight">Go-Share</span>
          <span className="mt-0.5 text-[10px] font-medium uppercase tracking-widest text-sky-500 dark:text-sky-400">
            PQC LAN Mesh
          </span>
        </div>
      )}
    </div>
  );
}
