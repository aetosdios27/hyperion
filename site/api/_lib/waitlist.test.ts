import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";

import {
  INDEX_KEY,
  type LogEntry,
  type WaitlistRecord,
  type WaitlistStore,
  createUpstashStore,
  handleWaitlist,
  normalizeEmail,
  sha256Hex,
} from "./waitlist.ts";
import { type FetchLike, resolveRedisConfig } from "./upstash.ts";

const ENV = {
  KV_REST_API_URL: "https://example-kv.upstash.io",
  KV_REST_API_TOKEN: "test-token-SECRET",
};
const EMAIL = "Founder.Person@Example.COM";
const IP = "203.0.113.77";
const NOW = new Date("2026-12-07T12:00:00.000Z");

// ------------------------------------------------------------ fake store

type Hash = Record<string, string>;

class MemoryStore implements WaitlistStore {
  readonly hashes = new Map<string, Hash>();
  readonly sets = new Map<string, Set<string>>();
  readonly counters = new Map<string, { count: number; ttl: number }>();

  async hit(key: string, windowSeconds: number): Promise<number> {
    const entry = this.counters.get(key) ?? { count: 0, ttl: -1 };
    entry.count += 1;
    entry.ttl = windowSeconds;
    this.counters.set(key, entry);
    return entry.count;
  }

  async upsert(key: string, record: WaitlistRecord, nowIso: string): Promise<void> {
    const hash = this.hashes.get(key) ?? {};
    hash.created_at ??= nowIso;
    hash.email ??= record.email;
    hash.team_size ??= record.team_size;
    hash.agents ??= record.agents;
    this.hashes.set(key, hash);
    const index = this.sets.get(INDEX_KEY) ?? new Set<string>();
    index.add(key);
    this.sets.set(INDEX_KEY, index);
  }
}

class FailingStore implements WaitlistStore {
  async hit(): Promise<number> {
    throw new Error("connection refused");
  }
  async upsert(): Promise<void> {
    throw new Error("connection refused");
  }
}

// ------------------------------------------------------------ helpers

function validBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { email: EMAIL, team_size: "2-10", agents: "Claude Code, Codex", website: "", ...overrides };
}

function post(
  body: unknown,
  headers: Record<string, string> = {},
  method = "POST",
): Request {
  const init: RequestInit = {
    method,
    headers: {
      "content-type": "application/json",
      origin: "https://runhyperion.dev",
      "x-forwarded-for": `${IP}, 10.0.0.1`,
      ...headers,
    },
  };
  if (method !== "GET" && method !== "HEAD") {
    init.body = typeof body === "string" ? body : JSON.stringify(body);
  }
  return new Request("https://runhyperion.dev/api/waitlist", init);
}

const logs: LogEntry[] = [];
const deps = { now: () => NOW, log: (entry: LogEntry) => logs.push(entry) };

async function call(
  request: Request,
  store: WaitlistStore = new MemoryStore(),
  env: Record<string, string | undefined> = ENV,
) {
  const response = await handleWaitlist(request, env, store, deps);
  return { response, status: response.status, body: (await response.json()) as Record<string, unknown> };
}

beforeEach(() => {
  logs.length = 0;
});

// ------------------------------------------------------------ happy path

describe("success", () => {
  test("stores a signup and indexes it", async () => {
    const store = new MemoryStore();
    const { status, body, response } = await call(post(validBody()), store);

    expect(status).toBe(200);
    expect(body).toEqual({ ok: true });
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();

    const key = `waitlist:${await sha256Hex(EMAIL.toLowerCase())}`;
    expect(store.hashes.get(key)).toEqual({
      email: "Founder.Person@example.com",
      team_size: "2-10",
      agents: "Claude Code, Codex",
      created_at: NOW.toISOString(),
    });
    expect([...(store.sets.get(INDEX_KEY) ?? [])]).toEqual([key]);

    const rlKey = `rl:waitlist:${await sha256Hex(IP)}`;
    expect(store.counters.get(rlKey)).toEqual({ count: 1, ttl: 600 });
  });

  test("agents is optional", async () => {
    const store = new MemoryStore();
    const { status } = await call(post(validBody({ agents: undefined })), store);
    expect(status).toBe(200);
    expect([...store.hashes.values()][0]?.agents).toBe("");
  });

  test("ignores unknown fields", async () => {
    const { status } = await call(post(validBody({ extra: "x", nested: { a: 1 } })));
    expect(status).toBe(200);
  });

  test("rejects someone else's vercel.app deployment", async () => {
    for (const origin of ["https://hyperion-git-x-team.vercel.app", "https://site-x-other-team.vercel.app", "https://evil-site-two-weld-91.vercel.app"]) {
      expect((await call(post(validBody(), { origin }))).status).toBe(403);
    }
  });

  test("accepts this deployment's own Vercel URLs, exactly", async () => {
    const env = {
      ...ENV,
      VERCEL_URL: "site-abc123-aetos-projects-270d64d3.vercel.app",
      VERCEL_BRANCH_URL: "site-git-feat-x-aetos-projects-270d64d3.vercel.app",
      VERCEL_PROJECT_PRODUCTION_URL: "runhyperion.dev",
    };
    for (const host of [env.VERCEL_URL, env.VERCEL_BRANCH_URL]) {
      expect((await call(post(validBody(), { origin: `https://${host}` }), new MemoryStore(), env)).status).toBe(200);
    }
    // A lookalike alias on the same team suffix is not this deployment.
    const lookalike = "https://site-evil-aetos-projects-270d64d3.vercel.app";
    expect((await call(post(validBody(), { origin: lookalike }), new MemoryStore(), env)).status).toBe(403);
    expect((await call(post(validBody(), { origin: `http://${env.VERCEL_URL}` }), new MemoryStore(), env)).status).toBe(403);
  });

  test("403 when Origin is missing", async () => {
    const noOrigin = post(validBody());
    noOrigin.headers.delete("origin");
    expect((await call(noOrigin)).status).toBe(403);
  });

  test("accepts content type with charset", async () => {
    const { status } = await call(post(validBody(), { "content-type": "Application/JSON; charset=utf-8" }));
    expect(status).toBe(200);
  });

  test("resubmit keeps the first entry untouched", async () => {
    const store = new MemoryStore();
    const later = new Date("2026-12-08T09:30:00.000Z");
    await handleWaitlist(post(validBody()), ENV, store, deps);
    await handleWaitlist(
      post(validBody({ email: "founder.person@example.com", team_size: "51+", agents: "Cursor" })),
      ENV,
      store,
      { ...deps, now: () => later },
    );

    expect(store.hashes.size).toBe(1);
    const [record] = [...store.hashes.values()];
    expect(record).toMatchObject({
      team_size: "2-10",
      agents: "Claude Code, Codex",
      created_at: NOW.toISOString(),
    });
    expect(store.sets.get(INDEX_KEY)?.size).toBe(1);
  });
});

// ------------------------------------------------------------ honeypot

describe("honeypot", () => {
  test("non-empty website returns ok and stores nothing", async () => {
    const store = new MemoryStore();
    const { status, body } = await call(post(validBody({ website: "https://spam.example" })), store);
    expect(status).toBe(200);
    expect(body).toEqual({ ok: true });
    expect(store.hashes.size).toBe(0);
    expect(store.sets.size).toBe(0);
    expect(store.counters.size).toBe(0);
  });

  test("honeypot wins even over invalid fields", async () => {
    const store = new MemoryStore();
    const { status } = await call(post({ email: "nope", website: "x" }), store);
    expect(status).toBe(200);
    expect(store.hashes.size).toBe(0);
  });

  test("non-string honeypot is treated as tripped", async () => {
    const store = new MemoryStore();
    expect((await call(post(validBody({ website: 1 })), store)).status).toBe(200);
    expect(store.hashes.size).toBe(0);
  });
});

// ------------------------------------------------------------ validation

describe("validation", () => {
  const badEmails: [string, unknown][] = [
    ["missing", undefined],
    ["not a string", 42],
    ["empty", "   "],
    ["no @", "founder.example.com"],
    ["two @", "a@b@example.com"],
    ["no dot in domain", "founder@localhost"],
    ["inner whitespace", "foun der@example.com"],
    ["control char", "founder\u0000@example.com"],
    ["newline", "founder@example.com\nBcc: x@y.com"],
    ["empty local", "@example.com"],
    ["leading dot domain", "a@.example.com"],
    ["double dot domain", "a@example..com"],
    ["numeric tld", "a@example.123"],
    ["too long", `${"a".repeat(64)}@${"b".repeat(186)}.com`],
  ];
  for (const [name, email] of badEmails) {
    test(`rejects email: ${name}`, async () => {
      const store = new MemoryStore();
      const { status, body } = await call(post(validBody({ email })), store);
      expect(status).toBe(400);
      expect(body).toEqual({ error: "enter a valid email address" });
      expect(store.hashes.size).toBe(0);
    });
  }

  test("accepts and trims a plus-addressed email, lowercasing only the domain", () => {
    expect(normalizeEmail("  Jane+Hyp@Sub.Example.IO ")).toBe("Jane+Hyp@sub.example.io");
  });

  test("email over 254 characters is rejected", () => {
    const email = `${"a".repeat(60)}@${"b".repeat(190)}.com`;
    expect(email.length).toBeGreaterThan(254);
    expect(normalizeEmail(email)).toBeNull();
  });

  for (const team_size of [undefined, "", "2-9", "51", 1, "1 ", null]) {
    test(`rejects team_size ${JSON.stringify(team_size)}`, async () => {
      const { status, body } = await call(post(validBody({ team_size })));
      expect(status).toBe(400);
      expect(body).toEqual({ error: "choose a team size" });
    });
  }

  for (const team_size of ["1", "2-10", "11-50", "51+"]) {
    test(`accepts team_size ${team_size}`, async () => {
      expect((await call(post(validBody({ team_size })))).status).toBe(200);
    });
  }

  test("rejects agents over 200 characters", async () => {
    const { status, body } = await call(post(validBody({ agents: "x".repeat(201) })));
    expect(status).toBe(400);
    expect(body.error).toBe("agents must be 200 characters or fewer");
  });

  test("rejects non-string agents", async () => {
    expect((await call(post(validBody({ agents: ["a"] })))).status).toBe(400);
  });

  test("strips control and bidi characters from agents", async () => {
    const store = new MemoryStore();
    await call(post(validBody({ agents: "Claude\u0007 Code\r\n‮txt.exe\u0000" })), store);
    expect([...store.hashes.values()][0]?.agents).toBe("Claude Codetxt.exe");
  });

  test("rejects invalid JSON", async () => {
    const { status, body } = await call(post("{not json"));
    expect(status).toBe(400);
    expect(body).toEqual({ error: "invalid request body" });
  });

  for (const payload of ["[]", "null", '"str"', "42", ""]) {
    test(`rejects non-object JSON ${JSON.stringify(payload)}`, async () => {
      expect((await call(post(payload))).status).toBe(400);
    });
  }

  test("rejects invalid UTF-8", async () => {
    const request = new Request("https://runhyperion.dev/api/waitlist", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://runhyperion.dev" },
      body: new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]),
    });
    expect((await call(request)).status).toBe(400);
  });

  test("errors never echo input", async () => {
    const marker = "ECHO-MARKER-9f2c";
    for (const body of [
      validBody({ email: `${marker}@@x` }),
      validBody({ team_size: marker }),
      validBody({ agents: marker.repeat(30) }),
      `{"${marker}"`,
    ]) {
      const response = await handleWaitlist(post(body), ENV, new MemoryStore(), deps);
      expect(await response.text()).not.toContain(marker);
    }
  });
});

// ------------------------------------------------------------ transport

describe("transport", () => {
  test("405 for non-POST with Allow header", async () => {
    for (const method of ["GET", "PUT", "DELETE", "OPTIONS", "PATCH"]) {
      const { status, response } = await call(post(validBody(), {}, method));
      expect(status).toBe(405);
      expect(response.headers.get("allow")).toBe("POST");
      expect(response.headers.get("access-control-allow-origin")).toBeNull();
    }
  });

  test("415 for non-JSON content types", async () => {
    for (const contentType of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data", "application/jsonp"]) {
      const { status } = await call(post(validBody(), { "content-type": contentType }));
      expect(status).toBe(415);
    }
    const missing = post(JSON.stringify(validBody()));
    missing.headers.delete("content-type");
    expect((await call(missing)).status).toBe(415);
  });

  test("413 when the body exceeds 2 KB", async () => {
    const store = new MemoryStore();
    const { status, body } = await call(post(validBody({ pad: "x".repeat(2100) })), store);
    expect(status).toBe(413);
    expect(body).toEqual({ error: "request body too large" });
    expect(store.counters.size).toBe(0);
  });

  test("413 for a streamed body without Content-Length", async () => {
    const chunk = new TextEncoder().encode("x".repeat(1024));
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 4; i++) controller.enqueue(chunk);
        controller.close();
      },
    });
    const request = new Request("https://runhyperion.dev/api/waitlist", {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://runhyperion.dev" },
      body: stream,
      duplex: "half",
    } as RequestInit);
    expect(request.headers.get("content-length")).toBeNull();
    expect((await call(request)).status).toBe(413);
  });

  test("a body of exactly 2048 bytes is accepted", async () => {
    const base = JSON.stringify(validBody({ pad: "" }));
    const padded = JSON.stringify(validBody({ pad: "x".repeat(2048 - base.length) }));
    expect(new TextEncoder().encode(padded).byteLength).toBe(2048);
    expect((await call(post(padded))).status).toBe(200);
  });

  test("403 for foreign origins", async () => {
    for (const origin of [
      "https://evil.example",
      "http://runhyperion.dev",
      "https://runhyperion.dev.evil.example",
      "https://evil.runhyperion.dev",
      "https://runhyperion.dev:8443",
      "http://preview.vercel.app",
      "https://a.b.vercel.app",
      "https://vercel.app",
      "https://x.vercel.app.evil.example",
      "null",
      "",
    ]) {
      const store = new MemoryStore();
      const { status, body } = await call(post(validBody(), { origin }), store);
      expect({ origin, status }).toEqual({ origin, status: 403 });
      expect(body).toEqual({ error: "forbidden" });
      expect(store.hashes.size).toBe(0);
    }
  });
});

// ------------------------------------------------------------ rate limit

describe("rate limit", () => {
  test("429 after 5 requests per IP, per-IP isolation", async () => {
    const store = new MemoryStore();
    for (let i = 0; i < 5; i++) {
      expect((await call(post(validBody()), store)).status).toBe(200);
    }
    const { status, body, response } = await call(post(validBody()), store);
    expect(status).toBe(429);
    expect(body).toEqual({ error: "too many requests" });
    expect(response.headers.get("retry-after")).toBe("600");

    // A different IP is unaffected.
    const other = await call(post(validBody(), { "x-forwarded-for": "198.51.100.1" }), store);
    expect(other.status).toBe(200);
  });

  test("falls back to x-real-ip, and keys never contain the raw IP", async () => {
    const store = new MemoryStore();
    const request = post(validBody(), { "x-real-ip": "192.0.2.9" });
    request.headers.delete("x-forwarded-for");
    await call(request, store);
    const keys = [...store.counters.keys()];
    expect(keys).toEqual([`rl:waitlist:${await sha256Hex("192.0.2.9")}`]);
    expect(keys.join()).not.toContain("192.0.2.9");
  });
});

// ------------------------------------------------------------ fail closed

describe("storage failures fail closed", () => {
  test("503 when env is missing", async () => {
    const store = new MemoryStore();
    for (const env of [
      {},
      { KV_REST_API_URL: ENV.KV_REST_API_URL },
      { KV_REST_API_TOKEN: ENV.KV_REST_API_TOKEN },
      { KV_REST_API_URL: "", KV_REST_API_TOKEN: "" },
      { KV_REST_API_URL: "http://insecure.example", KV_REST_API_TOKEN: "t" },
    ]) {
      const { status, body } = await call(post(validBody()), store, env);
      expect(status).toBe(503);
      expect(body).toEqual({ error: "signups not open yet" });
    }
    expect(store.hashes.size).toBe(0);
  });

  test("UPSTASH_REDIS_REST_* fallback is accepted", async () => {
    const { status } = await call(post(validBody()), new MemoryStore(), {
      UPSTASH_REDIS_REST_URL: "https://x.upstash.io",
      UPSTASH_REDIS_REST_TOKEN: "t",
    });
    expect(status).toBe(200);
  });

  test("503 when the store throws", async () => {
    const { status, body } = await call(post(validBody()), new FailingStore());
    expect(status).toBe(503);
    expect(body).toEqual({ error: "signups not open yet" });
  });

  test("503 when Redis times out", async () => {
    const hangingFetch: FetchLike = (_input, init) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener("abort", () => reject(init.signal?.reason));
      });
    const config = resolveRedisConfig(ENV);
    if (config === null) throw new Error("config");
    const store = createUpstashStore(config, { fetch: hangingFetch, timeoutMs: 30 });
    const started = Date.now();
    const { status } = await call(post(validBody()), store);
    expect(status).toBe(503);
    expect(Date.now() - started).toBeLessThan(1000);
    expect(logs.at(-1)).toEqual({ route: "waitlist", status: 503, category: "store_timeout" });
  });

  test("503 on Redis HTTP error and on per-command errors", async () => {
    const config = resolveRedisConfig(ENV);
    if (config === null) throw new Error("config");
    const http500: FetchLike = async () => Response.json({ error: "boom" }, { status: 500 });
    const cmdErr: FetchLike = async () => Response.json([{ error: "WRONGTYPE" }, { result: 1 }]);
    const garbage: FetchLike = async () => new Response("<html>", { status: 200 });
    for (const fetchImpl of [http500, cmdErr, garbage]) {
      const { status } = await call(post(validBody()), createUpstashStore(config, { fetch: fetchImpl }));
      expect(status).toBe(503);
    }
  });
});

// ------------------------------------------------------------ Upstash wire format

describe("upstash store", () => {
  test("sends atomic INCR+EXPIRE and HSETNX/SADD with bearer auth", async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    const fakeFetch: FetchLike = async (url, init) => {
      calls.push({ url, init });
      const commands = JSON.parse(String(init.body)) as unknown[][];
      return Response.json(commands.map((c) => ({ result: c[0] === "INCR" ? 1 : 1 })));
    };
    const config = resolveRedisConfig({ ...ENV, KV_REST_API_URL: "https://example-kv.upstash.io/" });
    if (config === null) throw new Error("config");
    const { status } = await call(post(validBody()), createUpstashStore(config, { fetch: fakeFetch }));
    expect(status).toBe(200);

    expect(calls.map((c) => c.url)).toEqual([
      "https://example-kv.upstash.io/multi-exec",
      "https://example-kv.upstash.io/multi-exec",
    ]);
    for (const { init } of calls) {
      expect(new Headers(init.headers).get("authorization")).toBe("Bearer test-token-SECRET");
      expect(init.redirect).toBe("error");
      expect(init.signal).toBeInstanceOf(AbortSignal);
    }
    const rlHash = await sha256Hex(IP);
    expect(JSON.parse(String(calls[0]?.init.body))).toEqual([
      ["INCR", `rl:waitlist:${rlHash}`],
      ["EXPIRE", `rl:waitlist:${rlHash}`, 600],
    ]);
    const key = `waitlist:${await sha256Hex(EMAIL.toLowerCase())}`;
    expect(JSON.parse(String(calls[1]?.init.body))).toEqual([
      ["HSETNX", key, "created_at", NOW.toISOString()],
      ["HSETNX", key, "email", "Founder.Person@example.com"],
      ["HSETNX", key, "team_size", "2-10"],
      ["HSETNX", key, "agents", "Claude Code, Codex"],
      ["SADD", INDEX_KEY, key],
    ]);
  });

  test("config prefers KV_* and never mixes pairs", () => {
    expect(
      resolveRedisConfig({
        KV_REST_API_URL: "https://kv.example",
        KV_REST_API_TOKEN: "kv",
        UPSTASH_REDIS_REST_URL: "https://up.example",
        UPSTASH_REDIS_REST_TOKEN: "up",
      }),
    ).toEqual({ url: "https://kv.example", token: "kv" });
    expect(
      resolveRedisConfig({ KV_REST_API_URL: "https://kv.example", UPSTASH_REDIS_REST_TOKEN: "up" }),
    ).toBeNull();
    expect(
      resolveRedisConfig(
        { KV_REST_API_URL: "https://kv.example", KV_REST_API_TOKEN: "rw", KV_REST_API_READ_ONLY_TOKEN: "ro" },
        { readOnly: true },
      ),
    ).toEqual({ url: "https://kv.example", token: "ro" });
    expect(resolveRedisConfig({ KV_REST_API_URL: "https://u:p@kv.example", KV_REST_API_TOKEN: "t" })).toBeNull();
  });
});

// ------------------------------------------------------------ logging privacy

describe("logging", () => {
  const captured: string[] = [];
  const spies: { mockRestore(): void }[] = [];

  beforeEach(() => {
    captured.length = 0;
    for (const method of ["log", "info", "warn", "error", "debug"] as const) {
      spies.push(
        spyOn(console, method).mockImplementation((...args: unknown[]) => {
          captured.push(args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" "));
        }),
      );
    }
  });

  afterEach(() => {
    for (const spy of spies.splice(0)) spy.mockRestore();
  });

  test("default logger emits only status and category, never email, IP or token", async () => {
    const config = resolveRedisConfig(ENV);
    if (config === null) throw new Error("config");
    const ok: FetchLike = async (_u, init) =>
      Response.json((JSON.parse(String(init.body)) as unknown[]).map(() => ({ result: 1 })));
    const timeout: FetchLike = (_u, init) =>
      new Promise((_r, reject) => init.signal?.addEventListener("abort", () => reject(init.signal?.reason)));
    const scenarios: [Request, WaitlistStore, Record<string, string | undefined>][] = [
      [post(validBody()), createUpstashStore(config, { fetch: ok }), ENV],
      [post(validBody()), new MemoryStore(), {}],
      [post(validBody()), new FailingStore(), ENV],
      [post(validBody()), createUpstashStore(config, { fetch: timeout, timeoutMs: 10 }), ENV],
      [post(validBody({ email: `${EMAIL}x@` })), new MemoryStore(), ENV],
      [post(validBody({ website: "spam" })), new MemoryStore(), ENV],
      [post(validBody(), { origin: "https://evil.example" }), new MemoryStore(), ENV],
      [post("x".repeat(3000)), new MemoryStore(), ENV],
    ];
    for (const [request, store, env] of scenarios) {
      await handleWaitlist(request, env, store); // default logger
    }

    expect(captured.length).toBe(scenarios.length);
    const all = captured.join("\n").toLowerCase();
    for (const secret of [EMAIL, "founder.person", "example.com", IP, "test-token-secret", "claude code"]) {
      expect(all).not.toContain(secret.toLowerCase());
    }
    for (const line of captured) {
      const entry = JSON.parse(line) as Record<string, unknown>;
      expect(Object.keys(entry).sort()).toEqual(["category", "route", "status"]);
    }
  });
});
