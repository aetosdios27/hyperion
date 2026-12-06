// Minimal Upstash Redis REST client over `fetch`. No SDK, no runtime deps.
//
// Files under `api/_lib/` are not deployed as functions: Vercel skips
// underscore-prefixed paths inside `api/`.

export interface RedisConfig {
  /** Base URL, https only, no trailing slash. */
  readonly url: string;
  readonly token: string;
}

export type RedisEnv = Readonly<Record<string, string | undefined>>;

export type RedisCommand = readonly (string | number)[];

export type FetchLike = (input: string, init: RequestInit) => Promise<Response>;

export const REDIS_TIMEOUT_MS = 3000;

/** Thrown for any storage failure. Carries a category only, never payloads. */
export class RedisError extends Error {
  readonly category: string;
  constructor(category: string) {
    super(`redis: ${category}`);
    this.name = "RedisError";
    this.category = category;
  }
}

function nonEmpty(value: string | undefined): string | null {
  if (value === undefined) return null;
  const trimmed = value.trim();
  return trimmed === "" ? null : trimmed;
}

function parseBaseUrl(raw: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  // Never send the bearer token over plaintext or with embedded credentials.
  if (parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  if (parsed.search !== "" || parsed.hash !== "") return null;
  return `${parsed.origin}${parsed.pathname.replace(/\/+$/, "")}`;
}

/**
 * Resolve the Upstash REST endpoint from the environment.
 *
 * Prefers the `KV_REST_API_*` pair (Vercel Marketplace / legacy Vercel KV),
 * then the `UPSTASH_REDIS_REST_*` pair. A pair is never mixed across
 * providers. With `readOnly`, the read-only token is preferred when present.
 * Returns null when nothing usable is configured, so callers fail closed.
 */
export function resolveRedisConfig(
  env: RedisEnv,
  options: { readonly readOnly?: boolean } = {},
): RedisConfig | null {
  const pairs: [string | undefined, (string | undefined)[]][] = [
    [
      env.KV_REST_API_URL,
      options.readOnly
        ? [env.KV_REST_API_READ_ONLY_TOKEN, env.KV_REST_API_TOKEN]
        : [env.KV_REST_API_TOKEN],
    ],
    [env.UPSTASH_REDIS_REST_URL, [env.UPSTASH_REDIS_REST_TOKEN]],
  ];
  for (const [rawUrl, tokens] of pairs) {
    const urlValue = nonEmpty(rawUrl);
    const token = tokens.map(nonEmpty).find((t) => t !== null) ?? null;
    if (urlValue === null || token === null) continue;
    const url = parseBaseUrl(urlValue);
    if (url === null) return null;
    return { url, token };
  }
  return null;
}

export interface RedisClientOptions {
  readonly timeoutMs?: number;
  readonly fetch?: FetchLike;
}

/**
 * Run commands through `/pipeline` (independent) or `/multi-exec` (atomic).
 * Resolves to one result per command, or throws `RedisError`.
 */
export async function redisExec(
  config: RedisConfig,
  mode: "pipeline" | "multi-exec",
  commands: readonly RedisCommand[],
  options: RedisClientOptions = {},
): Promise<unknown[]> {
  const doFetch: FetchLike = options.fetch ?? ((input, init) => fetch(input, init));
  let response: Response;
  try {
    response = await doFetch(`${config.url}/${mode}`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${config.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(commands),
      // A redirect could forward the bearer token elsewhere.
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? REDIS_TIMEOUT_MS),
    });
  } catch (error) {
    const name = error instanceof Error ? error.name : "";
    throw new RedisError(name === "TimeoutError" || name === "AbortError" ? "timeout" : "network");
  }

  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    throw new RedisError(response.ok ? "bad_response" : `http_${response.status}`);
  }
  if (!response.ok) throw new RedisError(`http_${response.status}`);
  if (!Array.isArray(payload) || payload.length !== commands.length) {
    throw new RedisError("bad_response");
  }

  return payload.map((item: unknown) => {
    if (typeof item !== "object" || item === null) throw new RedisError("bad_response");
    if ("error" in item) throw new RedisError("command_error");
    if (!("result" in item)) throw new RedisError("bad_response");
    return (item as { result: unknown }).result;
  });
}
