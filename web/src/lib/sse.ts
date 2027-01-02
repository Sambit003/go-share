"use client";

import * as React from "react";
import {
  getAccessToken,
  isAccessTokenExpiringSoon,
  refreshAccessToken,
} from "@/lib/api";
import { resolveClientDeviceIdentity } from "@/lib/device-identity";

export type SSEStatus = "disconnected" | "connecting" | "connected";

export interface SSEMessage {
  id?: string;
  type: string;
  timestamp?: string;
  data?: Record<string, unknown>;
}

const KNOWN_EVENTS = [
  "file.created",
  "file.updated",
  "file.deleted",
  "drop.received",
  "drop.uploading",
  "mesh.peer_online",
  "mesh.peer_offline",
  "mesh.peer_updated",
  "mesh.transfer_progress",
  "mesh.beam",
  "clipboard.updated",
  "clipboard.bridge_updated",
  "device.connected",
  "device.disconnected",
  "device.updated",
  "device.file_offer",
  "localsend.incoming",
  "localsend.completed",
  "localsend.peers_updated",
  "update.available",
  "update.progress",
  "update.completed",
  "update.failed",
] as const;

export function useEventStream(
  token: string,
  onEvent: (msg: SSEMessage) => void
): SSEStatus {
  const [status, setStatus] = React.useState<SSEStatus>("disconnected");
  const cbRef = React.useRef(onEvent);
  cbRef.current = onEvent;

  React.useEffect(() => {
    if (!token || typeof window === "undefined" || typeof EventSource === "undefined") {
      setStatus("disconnected");
      return;
    }

    let es: EventSource | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let closed = false;
    let connecting = false;
    let isConnected = false;
    let gen = 0; // Monotonic connection generation prevents stale onerror IIFEs from clobbering newer connections.
    let backoffMs = 1000;
    let activeToken = getAccessToken() || token;

    const clearRetry = () => {
      if (retryTimer) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }
    };

    const scheduleReconnect = (delayMs: number, expectedGen: number) => {
      if (closed || gen !== expectedGen) return;
      // Pause reconnect backoff while tab is backgrounded; visibilitychange reconnects immediately on return.
      if (typeof document !== "undefined" && document.hidden) return;
      clearRetry();
      retryTimer = setTimeout(() => {
        retryTimer = null;
        if (!closed && gen === expectedGen && !(typeof document !== "undefined" && document.hidden)) {
          void connect(false);
        }
      }, delayMs);
    };

    const connect = async (forceRefresh: boolean) => {
      if (closed || connecting) return;
      connecting = true;
      isConnected = false;
      const myGen = ++gen;
      clearRetry();
      if (es) {
        es.close();
        es = null;
      }
      setStatus("connecting");

      try {
        let current = getAccessToken() || activeToken;
        if (forceRefresh || isAccessTokenExpiringSoon(current, 30)) {
          const refreshed = await refreshAccessToken();
          if (closed || gen !== myGen) return;
          if (refreshed) {
            current = refreshed;
          }
        }
        activeToken = current;
        if (!activeToken) {
          setStatus("disconnected");
          return;
        }

        const dev = await resolveClientDeviceIdentity(250);
        if (closed || gen !== myGen) return;
        const qs = new URLSearchParams({
          device_id: dev.deviceId,
          device_name: dev.deviceName,
          platform: dev.platform,
        });
        if (dev.deviceModel) {
          qs.set("device_model", dev.deviceModel);
        }
        // Authenticate cleanly via the HttpOnly goshare_access cookie (never place JWTs in query strings).
        const source = new EventSource(`/api/v1/events?${qs.toString()}`, {
          withCredentials: true,
        });
        es = source;

        source.addEventListener("connected", () => {
          if (closed || es !== source || gen !== myGen) return;
          backoffMs = 1000;
          isConnected = true;
          setStatus("connected");
        });

        for (const evType of KNOWN_EVENTS) {
          source.addEventListener(evType, (e) => {
            if (closed || es !== source || gen !== myGen) return;
            try {
              const parsed = JSON.parse((e as MessageEvent).data || "{}");
              cbRef.current({
                id: parsed.id,
                type: evType,
                timestamp: parsed.timestamp,
                data: parsed.data,
              });
            } catch {
              cbRef.current({ type: evType });
            }
          });
        }

        source.onerror = () => {
          if (closed || es !== source || gen !== myGen) return;
          isConnected = false;
          setStatus("connecting");
          source.close();
          es = null;

          // If tab is hidden, defer reconnect until the user returns to save battery & CPU.
          if (typeof document !== "undefined" && document.hidden) {
            return;
          }

          void (async () => {
            const latestStored = getAccessToken();
            if (latestStored && latestStored !== activeToken && !isAccessTokenExpiringSoon(latestStored, 15)) {
              if (closed || gen !== myGen) return;
              activeToken = latestStored;
              backoffMs = 1000;
              scheduleReconnect(250, myGen);
              return;
            }
            const refreshed = await refreshAccessToken();
            if (closed || gen !== myGen) return;
            if (refreshed && refreshed !== activeToken) {
              activeToken = refreshed;
              backoffMs = 1000;
              scheduleReconnect(250, myGen);
              return;
            }
            const wait = backoffMs;
            backoffMs = Math.min(backoffMs * 2, 8000);
            scheduleReconnect(wait, myGen);
          })();
        };
      } finally {
        connecting = false;
      }
    };

    const reconnectOnWake = () => {
      if (closed) return;
      if (typeof document !== "undefined" && document.hidden) return;
      const latest = getAccessToken() || activeToken;
      const tokenExpired = isAccessTokenExpiringSoon(latest, 30);
      if (!isConnected || !es || es.readyState !== EventSource.OPEN || tokenExpired) {
        backoffMs = 1000;
        void connect(tokenExpired);
      }
    };

    const handleVisibility = () => {
      if (!document.hidden) {
        reconnectOnWake();
      } else {
        clearRetry();
      }
    };

    const handleTokensUpdated = () => {
      const latest = getAccessToken();
      if (latest && latest !== activeToken) {
        activeToken = latest;
        if (!isConnected && !(typeof document !== "undefined" && document.hidden)) {
          backoffMs = 1000;
          void connect(false);
        }
      }
    };

    const handleTokensCleared = () => {
      gen++;
      clearRetry();
      if (es) {
        es.close();
        es = null;
      }
      isConnected = false;
      setStatus("disconnected");
    };

    window.addEventListener("online", reconnectOnWake);
    window.addEventListener("focus", reconnectOnWake);
    document.addEventListener("visibilitychange", handleVisibility);
    window.addEventListener("goshare:tokens-updated", handleTokensUpdated);
    window.addEventListener("goshare:tokens-cleared", handleTokensCleared);

    void connect(false);

    return () => {
      closed = true;
      gen++;
      clearRetry();
      window.removeEventListener("online", reconnectOnWake);
      window.removeEventListener("focus", reconnectOnWake);
      document.removeEventListener("visibilitychange", handleVisibility);
      window.removeEventListener("goshare:tokens-updated", handleTokensUpdated);
      window.removeEventListener("goshare:tokens-cleared", handleTokensCleared);
      if (es) {
        es.close();
        es = null;
      }
      setStatus("disconnected");
    };
  }, [token]);

  return status;
}
