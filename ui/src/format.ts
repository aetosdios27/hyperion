import type { AppRoute, EscalationStatus } from "./types.ts";

const GHOST_TOKEN_RE = /(HYP_GHOST_[A-Z0-9_]+)/g;

export interface TextSegment {
  readonly text: string;
  readonly isGhost: boolean;
}

export function splitGhostTokens(input: string): ReadonlyArray<TextSegment> {
  const parts = input.split(GHOST_TOKEN_RE);
  const result: Array<TextSegment> = [];
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part === undefined || part.length === 0) continue;
    result.push({
      text: part,
      isGhost: i % 2 === 1,
    });
  }
  return result;
}

export function formatTimestamp(tsMs: number): string {
  const d = new Date(tsMs);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatDateTime(tsMs: number): string {
  const d = new Date(tsMs);
  return d.toISOString().replace("T", " ").replace("Z", " UTC");
}

export function formatRemainingMs(remainingMs: number): string {
  if (remainingMs <= 0) return "00:00";
  const totalSec = Math.ceil(remainingMs / 1000);
  const hours = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hours > 0) {
    return `${String(hours).padStart(2, "0")}:${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
  }
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export function tryPrettyJson(raw: string): { readonly formatted: string; readonly isJson: boolean } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { formatted: raw, isJson: false };
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return { formatted: JSON.stringify(parsed, null, 2), isJson: true };
  } catch {
    return { formatted: raw, isJson: false };
  }
}

export function validateHeadersJson(
  raw: string
): { readonly ok: true; readonly headers: Record<string, string> } | { readonly ok: false; readonly error: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: true, headers: {} };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid JSON syntax";
    return { ok: false, error: `Invalid JSON: ${msg}` };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { ok: false, error: "Headers must be a JSON object mapping header names to string values." };
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed)) {
    if (k.trim().length === 0) {
      return { ok: false, error: "Header names cannot be empty." };
    }
    if (typeof v !== "string") {
      return { ok: false, error: `Header "${k}" must have a string value (got ${typeof v}).` };
    }
    out[k] = v;
  }
  return { ok: true, headers: out };
}

export function isTerminalStatus(status: EscalationStatus): boolean {
  return status !== "pending";
}

export function statusLabel(status: EscalationStatus): string {
  switch (status) {
    case "pending":
      return "Pending";
    case "approved":
      return "Approved";
    case "edited_and_approved":
      return "Edited & Approved";
    case "denied":
      return "Denied";
    case "timed_out":
      return "Timed Out";
    case "cancelled":
      return "Cancelled";
  }
}

export function parseLocation(pathname: string, search: string): AppRoute {
  const params = new URLSearchParams(search);
  const mock = params.get("mock") === "1" || params.get("mock") === "true";
  const match = /^\/escalate\/([^/?#]+)\/?$/.exec(pathname);
  if (match && match[1]) {
    const rawToken = params.get("token");
    return {
      _tag: "Escalate",
      id: decodeURIComponent(match[1]),
      token: rawToken && rawToken.length > 0 ? rawToken : null,
      mock,
    };
  }
  return {
    _tag: "Stream",
    mock,
  };
}

export function buildStreamHref(mock: boolean): string {
  return mock ? "/?mock=1" : "/";
}

export function buildEscalationHref(
  id: string,
  capabilityPath: string | null,
  mock: boolean
): string {
  if (capabilityPath) {
    if (!mock) return capabilityPath;
    return capabilityPath.includes("?")
      ? `${capabilityPath}&mock=1`
      : `${capabilityPath}?mock=1`;
  }
  const base = `/escalate/${encodeURIComponent(id)}`;
  return mock ? `${base}?mock=1` : base;
}
