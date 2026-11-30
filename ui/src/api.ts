import { Effect, Queue, Stream } from "effect";
import { mockStore } from "./mock.ts";
import type {
  ApiError,
  AuditResponse,
  DecideRequest,
  DecideResponse,
  EscalationDetail,
  HealthResponse,
  WsServerMessage,
} from "./types.ts";

export type ApiResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: ApiError };

async function extractErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const text = await res.text();
    if (!text) return fallback;
    try {
      const parsed = JSON.parse(text) as { error?: unknown; message?: unknown };
      if (typeof parsed.error === "string" && parsed.error.length > 0) return parsed.error;
      if (typeof parsed.message === "string" && parsed.message.length > 0) return parsed.message;
    } catch {
      // plain text error body
    }
    return text.slice(0, 300);
  } catch {
    return fallback;
  }
}

async function mapHttpError(res: Response): Promise<ApiError> {
  if (res.status === 401) {
    return {
      kind: "unauthorized",
      status: 401,
      message: await extractErrorMessage(
        res,
        "Capability token is invalid, expired, or has already been used."
      ),
    };
  }
  if (res.status === 409) {
    return {
      kind: "conflict",
      status: 409,
      message: await extractErrorMessage(res, "This escalation has already been resolved."),
    };
  }
  if (res.status === 400) {
    return {
      kind: "bad_request",
      status: 400,
      message: await extractErrorMessage(res, "Invalid decision payload."),
    };
  }
  if (res.status === 404) {
    return {
      kind: "not_found",
      status: 404,
      message: await extractErrorMessage(res, "Escalation not found."),
    };
  }
  return {
    kind: "network",
    status: res.status,
    message: await extractErrorMessage(res, `HTTP ${res.status} ${res.statusText}`),
  };
}

export async function fetchHealth(mock: boolean): Promise<ApiResult<HealthResponse>> {
  if (mock) {
    return { ok: true, data: mockStore.getHealth() };
  }
  try {
    const res = await fetch("/api/health", {
      headers: { accept: "application/json" },
    });
    if (!res.ok) {
      return { ok: false, error: await mapHttpError(res) };
    }
    const data = (await res.json()) as HealthResponse;
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: {
        kind: "network",
        status: null,
        message: err instanceof Error ? err.message : "Failed to reach Hyperion control plane",
      },
    };
  }
}

export async function fetchAudit(limit: number, mock: boolean): Promise<ApiResult<AuditResponse>> {
  if (mock) {
    return { ok: true, data: mockStore.getAudit(limit) };
  }
  try {
    const res = await fetch(`/api/audit?limit=${encodeURIComponent(String(limit))}`, {
      headers: { accept: "application/json" },
    });
    if (!res.ok) {
      return { ok: false, error: await mapHttpError(res) };
    }
    const data = (await res.json()) as AuditResponse;
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: {
        kind: "network",
        status: null,
        message: err instanceof Error ? err.message : "Failed to fetch audit stream",
      },
    };
  }
}

export async function fetchEscalation(
  id: string,
  token: string | null,
  mock: boolean
): Promise<ApiResult<EscalationDetail>> {
  if (mock) {
    return mockStore.getEscalation(id, token);
  }
  if (!token) {
    return {
      ok: false,
      error: {
        kind: "missing_token",
        status: 401,
        message: "Missing capability token (?token=...) in URL.",
      },
    };
  }
  try {
    const url = `/api/escalations/${encodeURIComponent(id)}?token=${encodeURIComponent(token)}`;
    const res = await fetch(url, {
      headers: {
        accept: "application/json",
        authorization: `Bearer ${token}`,
      },
    });
    if (!res.ok) {
      return { ok: false, error: await mapHttpError(res) };
    }
    const data = (await res.json()) as EscalationDetail;
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: {
        kind: "network",
        status: null,
        message: err instanceof Error ? err.message : "Failed to load escalation detail",
      },
    };
  }
}

export async function decideEscalation(
  id: string,
  token: string,
  payload: DecideRequest,
  mock: boolean
): Promise<ApiResult<DecideResponse>> {
  if (mock) {
    return mockStore.decideEscalation(id, token, payload);
  }
  try {
    const url = `/api/escalations/${encodeURIComponent(id)}/decide`;
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      return { ok: false, error: await mapHttpError(res) };
    }
    const data = (await res.json()) as DecideResponse;
    return { ok: true, data };
  } catch (err) {
    return {
      ok: false,
      error: {
        kind: "network",
        status: null,
        message: err instanceof Error ? err.message : "Network error while submitting decision",
      },
    };
  }
}

export type WsStreamEvent =
  | { readonly _tag: "Connected" }
  | { readonly _tag: "Reconnecting" }
  | { readonly _tag: "Message"; readonly payload: WsServerMessage };

function isWsServerMessage(value: unknown): value is WsServerMessage {
  if (typeof value !== "object" || value === null) return false;
  const tag = (value as { type?: unknown }).type;
  return (
    tag === "audit_event" ||
    tag === "escalation_created" ||
    tag === "escalation_resolved" ||
    tag === "lagged"
  );
}

export function createEventsStream(): Stream.Stream<WsStreamEvent, never, never> {
  return Stream.callback<WsStreamEvent>((queue) =>
    Effect.sync(() => {
      let closed = false;
      let ws: WebSocket | null = null;
      let retryTimer: ReturnType<typeof setTimeout> | null = null;
      let attempt = 0;

      const connect = () => {
        if (closed) return;
        const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        const url = `${protocol}//${window.location.host}/api/events`;
        try {
          ws = new WebSocket(url);
        } catch {
          scheduleReconnect();
          return;
        }

        ws.addEventListener("open", () => {
          if (closed) return;
          attempt = 0;
          Effect.runSync(Queue.offer(queue, { _tag: "Connected" }));
        });

        ws.addEventListener("message", (event) => {
          if (closed || typeof event.data !== "string") return;
          try {
            const parsed: unknown = JSON.parse(event.data);
            if (isWsServerMessage(parsed)) {
              Effect.runSync(Queue.offer(queue, { _tag: "Message", payload: parsed }));
            }
          } catch {
            // Ignore malformed frames
          }
        });

        ws.addEventListener("close", () => {
          if (closed) return;
          Effect.runSync(Queue.offer(queue, { _tag: "Reconnecting" }));
          scheduleReconnect();
        });

        ws.addEventListener("error", () => {
          if (closed) return;
          ws?.close();
        });
      };

      const scheduleReconnect = () => {
        if (closed) return;
        attempt += 1;
        const delayMs = Math.min(5_000, 500 * Math.pow(1.6, Math.min(attempt, 6)));
        retryTimer = setTimeout(() => {
          retryTimer = null;
          connect();
        }, delayMs);
      };

      connect();

      return Effect.sync(() => {
        closed = true;
        if (retryTimer !== null) {
          clearTimeout(retryTimer);
          retryTimer = null;
        }
        if (ws !== null) {
          ws.close();
          ws = null;
        }
      });
    })
  );
}
