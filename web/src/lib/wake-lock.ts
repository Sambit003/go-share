"use client";

interface WakeLockSentinelLike {
  released: boolean;
  release: () => Promise<void>;
  addEventListener: (type: "release", listener: () => void) => void;
  removeEventListener: (type: "release", listener: () => void) => void;
}

interface NavigatorWithWakeLock {
  wakeLock?: {
    request: (type: "screen") => Promise<WakeLockSentinelLike>;
  };
}

let refCount = 0;
let sentinel: WakeLockSentinelLike | null = null;
let acquiring: Promise<void> | null = null;
let listenerBound = false;

function handleSentinelRelease(): void {
  sentinel = null;
}

async function requestLock(): Promise<void> {
  if (typeof window === "undefined" || typeof document === "undefined") return;
  if (document.visibilityState !== "visible") return;
  if (sentinel && !sentinel.released) return;
  if (acquiring) return acquiring;

  const wl = (navigator as NavigatorWithWakeLock).wakeLock;
  if (!wl || typeof wl.request !== "function") return;

  acquiring = wl
    .request("screen")
    .then((lock) => {
      if (refCount <= 0) {
        void lock.release().catch(() => {});
        return;
      }
      sentinel = lock;
      lock.addEventListener("release", handleSentinelRelease);
    })
    .catch(() => {
      // Safe no-op on low-battery mode, unsupported browsers, or denied permissions.
    })
    .finally(() => {
      acquiring = null;
    });

  return acquiring;
}

function onVisibilityChange(): void {
  if (document.visibilityState === "visible" && refCount > 0) {
    void requestLock();
  }
}

function ensureVisibilityListener(): void {
  if (listenerBound || typeof document === "undefined") return;
  listenerBound = true;
  document.addEventListener("visibilitychange", onVisibilityChange);
}

function cleanupVisibilityListener(): void {
  if (!listenerBound || typeof document === "undefined") return;
  listenerBound = false;
  document.removeEventListener("visibilitychange", onVisibilityChange);
}

/**
 * Ref-counted Screen Wake Lock helper.
 * Prevents mobile displays from sleeping mid-transfer; automatically re-acquires
 * when the tab returns to the foreground while at least one holder is active.
 */
export function acquireWakeLock(): void {
  if (typeof window === "undefined") return;
  refCount += 1;
  ensureVisibilityListener();
  void requestLock();
}

export function releaseWakeLock(): void {
  if (typeof window === "undefined") return;
  if (refCount > 0) {
    refCount -= 1;
  }
  if (refCount > 0) return;

  cleanupVisibilityListener();
  if (sentinel) {
    const active = sentinel;
    sentinel = null;
    active.removeEventListener("release", handleSentinelRelease);
    if (!active.released) {
      void active.release().catch(() => {});
    }
  }
}
