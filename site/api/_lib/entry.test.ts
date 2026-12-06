import { afterEach, expect, spyOn, test } from "bun:test";

import handler from "../waitlist.ts";

const KEYS = [
  "KV_REST_API_URL",
  "KV_REST_API_TOKEN",
  "UPSTASH_REDIS_REST_URL",
  "UPSTASH_REDIS_REST_TOKEN",
] as const;
const saved = Object.fromEntries(KEYS.map((k) => [k, process.env[k]]));

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

test("Vercel entrypoint exports a fetch handler that fails closed without env", async () => {
  for (const k of KEYS) delete process.env[k];
  const spy = spyOn(console, "error").mockImplementation(() => {});
  try {
    const response = await handler.fetch(
      new Request("https://runhyperion.dev/api/waitlist", {
        method: "POST",
        headers: { "content-type": "application/json", origin: "https://runhyperion.dev" },
        body: JSON.stringify({ email: "a@example.com", team_size: "1", agents: "", website: "" }),
      }),
    );
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "signups not open yet" });
  } finally {
    spy.mockRestore();
  }
});
