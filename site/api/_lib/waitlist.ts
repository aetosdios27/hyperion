// Design-partner waitlist handler. Pure: takes (request, env, store) and
// returns a Response, so it can be tested without Vercel or Redis.
//
// Privacy rules for this file: never log or echo emails, IPs, tokens or any
// other request input. Logs carry a status code and an error category only.

import {
  type RedisConfig,
  type RedisClientOptions,
  type RedisEnv,
  RedisError,
  redisExec,
  resolveRedisConfig,
} from "./upstash.js";

export const MAX_BODY_BYTES = 2048;
export const MAX_EMAIL_LENGTH = 254;
export const MAX_AGENTS_LENGTH = 200;
export const RATE_LIMIT_MAX = 5;
export const RATE_LIMIT_WINDOW_SECONDS = 600;
export const INDEX_KEY = "waitlist:index";
export const TEAM_SIZES = ["1", "2-10", "11-50", "51+"] as const;

export type TeamSize = (typeof TEAM_SIZES)[number];

export interface WaitlistRecord {
  readonly email: string;
  readonly team_size: TeamSize;
  readonly agents: string;
}

export interface WaitlistStore {
  /** Count one hit against `key` and return the count in the current window. */
  hit(key: string, windowSeconds: number): Promise<number>;
  /** Create or update a signup. Keeps the first `created_at`; indexes the key. */
  upsert(key: string, record: WaitlistRecord, nowIso: string): Promise<void>;
}

export interface LogEntry {
  readonly route: "waitlist";
  readonly status: number;
  readonly category: string;
}

export interface WaitlistDeps {
  readonly now?: () => Date;
  readonly log?: (entry: LogEntry) => void;
}

const ALLOWED_ORIGIN = "https://runhyperion.dev";
// This deployment's own URLs, as Vercel reports them at runtime. Exact matches only:
// a hostname pattern can't prove a vercel.app alias belongs to this project.
const DEPLOYMENT_URL_VARS = ["VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"] as const;

const BASE_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
} as const;

function defaultLog(entry: LogEntry): void {
  const line = JSON.stringify(entry);
  if (entry.status >= 500) console.error(line);
  else console.log(line);
}

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...BASE_HEADERS, ...extra },
  });
}

// ---------------------------------------------------------------- helpers

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

export function isAllowedOrigin(origin: string, env: RedisEnv = {}): boolean {
  if (origin === ALLOWED_ORIGIN) return true;
  return DEPLOYMENT_URL_VARS.some((name) => {
    const host = env[name];
    return typeof host === "string" && host !== "" && origin === `https://${host}`;
  });
}

export function isJsonContentType(header: string | null): boolean {
  if (header === null) return false;
  const mediaType = header.split(";", 1)[0]?.trim().toLowerCase();
  return mediaType === "application/json";
}

export function clientIp(headers: Headers): string {
  const forwarded = headers.get("x-forwarded-for");
  const first = forwarded?.split(",", 1)[0]?.trim();
  if (first) return first;
  const real = headers.get("x-real-ip")?.trim();
  return real ? real : "unknown";
}

type BodyResult = { ok: true; bytes: Uint8Array } | { ok: false; reason: "too_large" | "unreadable" };

/** Read at most `max` bytes. Does not trust Content-Length, but honors it early. */
async function readBodyCapped(request: Request, max: number): Promise<BodyResult> {
  const declared = request.headers.get("content-length");
  if (declared !== null) {
    const n = Number(declared);
    if (Number.isFinite(n) && n > max) return { ok: false, reason: "too_large" };
  }
  if (request.body === null) return { ok: true, bytes: new Uint8Array(0) };

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > max) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, reason: "unreadable" };
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes };
}

// C0, DEL, C1, plus bidi overrides/isolates that can spoof how text renders.
const CONTROL_CHARS = /[\u0000-\u001F\u007F-\u009F‎‏‪-‮⁦-⁩]/g;
const EMAIL_LOCAL = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/;
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/** Returns the normalized email (domain lowercased) or null. */
export function normalizeEmail(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const email = raw.trim();
  if (email.length === 0 || email.length > MAX_EMAIL_LENGTH) return null;
  if (/[\s\u0000-\u001F\u007F-\u009F]/.test(email)) return null;
  const at = email.indexOf("@");
  if (at < 1 || at !== email.lastIndexOf("@")) return null;
  const local = email.slice(0, at);
  const domain = email.slice(at + 1).toLowerCase();
  if (local.length > 64 || !EMAIL_LOCAL.test(local)) return null;
  if (domain.length > 253) return null;
  const labels = domain.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((label) => DOMAIN_LABEL.test(label))) return null;
  if (!TLD.test(labels[labels.length - 1] ?? "")) return null;
  return `${local}@${domain}`;
}

export function isTeamSize(value: unknown): value is TeamSize {
  return typeof value === "string" && (TEAM_SIZES as readonly string[]).includes(value);
}

/** Returns the cleaned `agents` string, or null if invalid. Missing means "". */
export function cleanAgents(value: unknown): string | null {
  if (value === undefined || value === null) return "";
  if (typeof value !== "string") return null;
  const cleaned = value.replace(CONTROL_CHARS, "").trim();
  return Array.from(cleaned).length > MAX_AGENTS_LENGTH ? null : cleaned;
}

function honeypotTripped(value: unknown): boolean {
  if (value === undefined || value === null) return false;
  if (typeof value === "string") return value.trim() !== "";
  return true;
}

// ---------------------------------------------------------------- store

export function createUpstashStore(
  config: RedisConfig,
  options: RedisClientOptions = {},
): WaitlistStore {
  return {
    async hit(key, windowSeconds) {
      // Atomic INCR + EXPIRE. Refreshing the TTL on every hit means the
      // window closes 10 minutes after the last attempt, and a failed EXPIRE
      // can never leave a counter without a TTL.
      const [count] = await redisExec(
        config,
        "multi-exec",
        [
          ["INCR", key],
          ["EXPIRE", key, windowSeconds],
        ],
        options,
      );
      if (typeof count !== "number") throw new RedisError("bad_response");
      return count;
    },
    async upsert(key, record, nowIso) {
      await redisExec(
        config,
        "multi-exec",
        [
          // First signup wins: an unauthenticated resubmit can't rewrite someone's entry.
          ["HSETNX", key, "created_at", nowIso],
          ["HSETNX", key, "email", record.email],
          ["HSETNX", key, "team_size", record.team_size],
          ["HSETNX", key, "agents", record.agents],
          ["SADD", INDEX_KEY, key],
        ],
        options,
      );
    },
  };
}

// ---------------------------------------------------------------- handler

export async function handleWaitlist(
  request: Request,
  env: RedisEnv,
  store?: WaitlistStore,
  deps: WaitlistDeps = {},
): Promise<Response> {
  const log = deps.log ?? defaultLog;
  const now = deps.now ?? (() => new Date());

  const respond = (
    status: number,
    category: string,
    body: unknown,
    extra?: Record<string, string>,
  ): Response => {
    try {
      log({ route: "waitlist", status, category });
    } catch {
      // Logging must never change the outcome.
    }
    return json(status, body, extra);
  };

  try {
    if (request.method !== "POST") {
      return respond(405, "method", { error: "method not allowed" }, { Allow: "POST" });
    }

    const origin = request.headers.get("origin");
    // Browsers always send Origin on a POST; anything without one isn't our form.
    if (origin === null || !isAllowedOrigin(origin, env)) {
      return respond(403, "origin", { error: "forbidden" });
    }

    if (!isJsonContentType(request.headers.get("content-type"))) {
      return respond(415, "content_type", { error: "content type must be application/json" });
    }

    const body = await readBodyCapped(request, MAX_BODY_BYTES);
    if (!body.ok) {
      return body.reason === "too_large"
        ? respond(413, "too_large", { error: "request body too large" })
        : respond(400, "unreadable", { error: "invalid request body" });
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body.bytes));
    } catch {
      return respond(400, "json", { error: "invalid request body" });
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return respond(400, "json", { error: "invalid request body" });
    }
    const fields = parsed as Record<string, unknown>;

    // Bots get a silent success and nothing is stored.
    if (honeypotTripped(fields.website)) {
      return respond(200, "honeypot", { ok: true });
    }

    const email = normalizeEmail(fields.email);
    if (email === null) return respond(400, "email", { error: "enter a valid email address" });

    const teamSize = fields.team_size;
    if (!isTeamSize(teamSize)) return respond(400, "team_size", { error: "choose a team size" });

    const agents = cleanAgents(fields.agents);
    if (agents === null) {
      return respond(400, "agents", {
        error: `agents must be ${MAX_AGENTS_LENGTH} characters or fewer`,
      });
    }

    const config = resolveRedisConfig(env);
    if (config === null) return respond(503, "not_configured", { error: "signups not open yet" });
    const activeStore = store ?? createUpstashStore(config);

    try {
      const ipKey = `rl:waitlist:${await sha256Hex(clientIp(request.headers))}`;
      const count = await activeStore.hit(ipKey, RATE_LIMIT_WINDOW_SECONDS);
      if (count > RATE_LIMIT_MAX) {
        return respond(
          429,
          "rate_limited",
          { error: "too many requests" },
          { "Retry-After": String(RATE_LIMIT_WINDOW_SECONDS) },
        );
      }

      const key = `waitlist:${await sha256Hex(email.toLowerCase())}`;
      await activeStore.upsert(key, { email, team_size: teamSize, agents }, now().toISOString());
    } catch (error) {
      const category =
        error instanceof RedisError ? `store_${error.category}` : "store_unavailable";
      return respond(503, category, { error: "signups not open yet" });
    }

    return respond(200, "stored", { ok: true });
  } catch {
    return respond(500, "internal", { error: "internal error" });
  }
}
