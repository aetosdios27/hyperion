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

const OPERATOR_TOKEN_KEY = "hyperion.operatorToken";
const OPERATOR_TOKEN_HEADER = "x-hyperion-operator-token";

function readOperatorToken(): string | null {
  try {
    return window.sessionStorage.getItem(OPERATOR_TOKEN_KEY);
  } catch {
    return null;
  }
}

/** Adds the operator token header when this tab holds one. */
function withOperator(headers: Record<string, string>): Record<string, string> {
  const token = readOperatorToken();
  return token ? { ...headers, [OPERATOR_TOKEN_HEADER]: token } : headers;
}

/**
 * Moves a `#token=<operator_token>` URL fragment into `sessionStorage` and strips it from the
 * URL with `history.replaceState`. No cookie: browsers send cookies to every port on a host, so
 * any other loopback service opened in this browser could harvest one. `sessionStorage` is
 * scoped to this exact origin (including port) and this tab.
 */
export async function bootstrapOperatorSession(): Promise<boolean> {
  if (typeof window === "undefined") return false;
  const hash = window.location.hash;
  if (!hash || hash.length <= 1) return readOperatorToken() !== null;
  const params = new URLSearchParams(hash.slice(1));
  const token = params.get("token")?.trim();
  if (!token) return readOperatorToken() !== null;

  window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`);
  try {
    window.sessionStorage.setItem(OPERATOR_TOKEN_KEY, token);
    return true;
  } catch {
    return false;
  }
}

/**
 * Mints a single-use, short-lived WebSocket ticket (browsers cannot set upgrade headers).
 * Returns "locked" when this tab has no valid operator token, so callers stop retrying.
 */
async function fetchWsTicket(): Promise<string | "locked" | null> {
  if (readOperatorToken() === null) return "locked";
  try {
    const res = await fetch("/api/ws-ticket", {
      method: "POST",
      headers: withOperator({ accept: "application/json" }),
    });
    if (res.status === 401) return "locked";
    if (!res.ok) return null;
    const body = (await res.json()) as { ticket?: unknown };
    return typeof body.ticket === "string" ? body.ticket : null;
  } catch {
    return null;
  }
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
      headers: withOperator({ accept: "application/json" }),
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
  try {
    const url = token
      ? `/api/escalations/${encodeURIComponent(id)}?token=${encodeURIComponent(token)}`
      : `/api/escalations/${encodeURIComponent(id)}`;
    const headers: Record<string, string> = {
      accept: "application/json",
    };
    if (token) {
      headers.authorization = `Bearer ${token}`;
    }
    const res = await fetch(url, {
      headers: withOperator(headers),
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
  token: string | null,
  payload: DecideRequest,
  mock: boolean
): Promise<ApiResult<DecideResponse>> {
  if (mock) {
    return mockStore.decideEscalation(id, token ?? "", payload);
  }
  try {
    const url = `/api/escalations/${encodeURIComponent(id)}/decide`;
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
    };
    if (token) {
      headers.authorization = `Bearer ${token}`;
    }
    const res = await fetch(url, {
      method: "POST",
      headers: withOperator(headers),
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
  | { readonly _tag: "Locked" }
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

      const connect = async () => {
        if (closed) return;
        // Each (re)connect mints a fresh single-use ticket; it never appears in logs or history.
        const ticket = await fetchWsTicket();
        if (closed) return;
        if (ticket === "locked") {
          // No (valid) operator token in this tab: show a locked state instead of retrying.
          Effect.runSync(Queue.offer(queue, { _tag: "Locked" }));
          return;
        }
        if (ticket === null) {
          scheduleReconnect();
          return;
        }
        const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
        const url = `${protocol}//${window.location.host}/api/events`;
        try {
          // The ticket rides in an offered subprotocol, never the URL (browsers log failed
          // WebSocket URLs). The server only ever selects "hyperion.v1".
          ws = new WebSocket(url, ["hyperion.v1", `hyperion.ticket.${ticket}`]);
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
          void connect();
        }, delayMs);
      };

      void connect();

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
