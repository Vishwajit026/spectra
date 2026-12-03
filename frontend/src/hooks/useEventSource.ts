import { useCallback, useEffect, useRef, useState } from "react";

export type EventHandler = (event: MessageEvent<string>) => void;
export type EventMap = Record<string, EventHandler>;
export type EventSourceStatus = "connecting" | "open" | "closed" | "error";

export interface UseEventSourceOptions {
  url: string;
  events?: EventMap;
  onOpen?: () => void;
  onError?: (error: Event) => void;
  reconnectInterval?: number;
  maxReconnectInterval?: number;
  enabled?: boolean;
}

export function useEventSource({
  url,
  events = {},
  onOpen,
  onError,
  reconnectInterval = 1000,
  maxReconnectInterval = 30000,
  enabled = true,
}: UseEventSourceOptions) {
  const [status, setStatus] = useState<EventSourceStatus>("closed");
  const esRef = useRef<EventSource | null>(null);
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const currentIntervalRef = useRef<number>(reconnectInterval);
  const unmountedRef = useRef<boolean>(false);

  const eventsRef = useRef<EventMap>(events);
  const onOpenRef = useRef(onOpen);
  const onErrorRef = useRef(onError);

  eventsRef.current = events;
  onOpenRef.current = onOpen;
  onErrorRef.current = onError;

  const connect = useCallback(() => {
    if (!enabled || unmountedRef.current || typeof EventSource === "undefined") {
      return;
    }
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
      reconnectTimeoutRef.current = null;
    }
    esRef.current?.close();
    setStatus("connecting");

    const es = new EventSource(url, { withCredentials: true });
    esRef.current = es;

    es.onopen = () => {
      if (unmountedRef.current) return;
      setStatus("open");
      currentIntervalRef.current = reconnectInterval;
      onOpenRef.current?.();
    };

    es.onerror = (err) => {
      if (unmountedRef.current) return;
      setStatus("error");
      onErrorRef.current?.(err);
      es.close();

      const delay = currentIntervalRef.current;
      currentIntervalRef.current = Math.min(delay * 2, maxReconnectInterval);
      reconnectTimeoutRef.current = setTimeout(() => {
        if (!unmountedRef.current) {
          connect();
        }
      }, delay);
    };

    Object.entries(eventsRef.current).forEach(([eventName, handler]) => {
      es.addEventListener(eventName, handler as EventListener);
    });
  }, [url, enabled, reconnectInterval, maxReconnectInterval]);

  useEffect(() => {
    unmountedRef.current = false;
    currentIntervalRef.current = reconnectInterval;
    if (enabled) {
      connect();
    } else {
      setStatus("closed");
    }
    return () => {
      unmountedRef.current = true;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      esRef.current?.close();
      esRef.current = null;
      setStatus("closed");
    };
  }, [connect, enabled, reconnectInterval]);

  return { status, reconnect: connect };
}
