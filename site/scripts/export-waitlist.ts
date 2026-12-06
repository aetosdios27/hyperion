#!/usr/bin/env bun
// Export design-partner signups as CSV on stdout.
//
//   cd site
//   vercel env pull .env.local          # bun auto-loads .env.local
//   bun scripts/export-waitlist.ts > waitlist.csv
//
// Uses KV_REST_API_READ_ONLY_TOKEN when present (least privilege), otherwise
// the same env vars as the API. Writes nothing to Redis. Delete .env.local
// and the CSV when done; both hold sensitive data.

import { redisExec, resolveRedisConfig } from "../api/_lib/upstash.ts";
import { INDEX_KEY } from "../api/_lib/waitlist.ts";

const COLUMNS = ["email", "team_size", "agents", "created_at", "updated_at"] as const;
const BATCH = 100;

// Neutralize spreadsheet formula injection, then RFC 4180 quote.
function csvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return /[",\r\n]/.test(safe) ? `"${safe.replace(/"/g, '""')}"` : safe;
}

function toRecord(flat: unknown): Record<string, string> {
  const record: Record<string, string> = {};
  if (!Array.isArray(flat)) return record;
  for (let i = 0; i + 1 < flat.length; i += 2) {
    record[String(flat[i])] = String(flat[i + 1]);
  }
  return record;
}

async function main(): Promise<void> {
  const config = resolveRedisConfig(process.env, { readOnly: true });
  if (config === null) {
    console.error("missing or invalid KV_REST_API_URL / KV_REST_API_TOKEN (or UPSTASH_REDIS_REST_*)");
    process.exit(1);
  }

  const [members] = await redisExec(config, "pipeline", [["SMEMBERS", INDEX_KEY]], { timeoutMs: 10_000 });
  const keys = (Array.isArray(members) ? members.map(String) : []).sort();

  const rows: Record<string, string>[] = [];
  for (let i = 0; i < keys.length; i += BATCH) {
    const batch = keys.slice(i, i + BATCH);
    const results = await redisExec(
      config,
      "pipeline",
      batch.map((key) => ["HGETALL", key]),
      { timeoutMs: 10_000 },
    );
    for (const flat of results) {
      const record = toRecord(flat);
      if (record.email) rows.push(record);
    }
  }
  rows.sort((a, b) => (a.created_at ?? "").localeCompare(b.created_at ?? ""));

  const lines = [COLUMNS.join(",")];
  for (const row of rows) lines.push(COLUMNS.map((c) => csvCell(row[c] ?? "")).join(","));
  process.stdout.write(`${lines.join("\n")}\n`);
  console.error(`exported ${rows.length} signups`);
}

main().catch((error: unknown) => {
  const category = error instanceof Error && "category" in error ? String(error.category) : "unknown";
  console.error(`export failed: ${category}`);
  process.exit(1);
});
