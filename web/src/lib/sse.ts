"use client";

import * as React from "react";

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
  "mesh.peer_online",
  "mesh.transfer_progress",
  "clipboard.updated",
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
    let backoffMs = 1500;

    const connect = () => {
      if (closed) return;
      setStatus("connecting");
      es = new EventSource(`/api/v1/events?access_token=${encodeURIComponent(token)}`);

      es.addEventListener("connected", () => {
        backoffMs = 1500;
        setStatus("connected");
      });

      for (const evType of KNOWN_EVENTS) {
        es.addEventListener(evType, (e) => {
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

      es.onerror = () => {
        if (closed) return;
        setStatus("connecting");
        es?.close();
        es = null;
        retryTimer = setTimeout(() => {
          backoffMs = Math.min(backoffMs * 2, 15000);
          connect();
        }, backoffMs);
      };
    };

    connect();

    return () => {
      closed = true;
      if (retryTimer) clearTimeout(retryTimer);
      es?.close();
      setStatus("disconnected");
    };
  }, [token]);

  return status;
}
