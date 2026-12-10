export interface RequestIntentInput {
  readonly method: string;
  readonly host: string;
  readonly path: string;
  readonly body_preview: string | null;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface RequestIntent {
  readonly headline: string;
  readonly detailLine: string | null;
}

const ZERO_DECIMAL_CURRENCIES = new Set([
  "bif",
  "clp",
  "djf",
  "gnf",
  "jpy",
  "kmf",
  "krw",
  "mga",
  "pyg",
  "rwf",
  "ugx",
  "vnd",
  "vuv",
  "xaf",
  "xof",
  "xpf",
]);

const CURRENCY_SYMBOLS: Record<string, string> = {
  usd: "$",
  eur: "€",
  gbp: "£",
  jpy: "¥",
  cad: "CA$",
  aud: "A$",
};

function cleanHost(rawHost: string): string {
  const trimmed = rawHost.trim().toLowerCase();
  const withoutPort = trimmed.replace(/:\d+$/, "");
  return withoutPort.replace(/^www\./, "");
}

function stripQuery(rawPath: string): string {
  const idx = rawPath.indexOf("?");
  const withoutQuery = idx === -1 ? rawPath : rawPath.slice(0, idx);
  return withoutQuery.length > 0 ? withoutQuery : "/";
}

function parseBodySafely(bodyPreview: string | null): Record<string, unknown> | null {
  if (!bodyPreview) return null;
  const trimmed = bodyPreview.trim();
  if (trimmed.length === 0) return null;

  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fall through to form-urlencoded attempt
  }

  if (trimmed.includes("=") && !trimmed.startsWith("{") && !trimmed.startsWith("[")) {
    try {
      const params = new URLSearchParams(trimmed);
      const out: Record<string, unknown> = {};
      let count = 0;
      for (const [k, v] of params.entries()) {
        out[k] = v;
        count++;
        if (count >= 64) break;
      }
      if (count > 0) return out;
    } catch {
      return null;
    }
  }

  return null;
}

function readString(obj: Record<string, unknown> | null, key: string): string | null {
  if (!obj) return null;
  const val = obj[key];
  if (typeof val === "string" && val.trim().length > 0) {
    return val.trim();
  }
  return null;
}

function readNumber(obj: Record<string, unknown> | null, key: string): number | null {
  if (!obj) return null;
  const val = obj[key];
  if (typeof val === "number" && Number.isFinite(val)) {
    return val;
  }
  if (typeof val === "string" && /^-?\d+(\.\d+)?$/.test(val.trim())) {
    const n = Number(val.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function formatStripeAmount(amount: number | null, currency: string | null): string | null {
  if (amount === null || !Number.isFinite(amount) || amount < 0) return null;
  // The headline only ever carries digits and a strict 3-letter ISO-shaped code; any other
  // body-supplied "currency" is free text and keeps the fixed, amount-less headline.
  if (currency === null || !/^[A-Za-z]{3}$/.test(currency)) return null;
  const curr = currency.toLowerCase();
  const code = curr.toUpperCase();
  const symbol = CURRENCY_SYMBOLS[curr] ?? "";
  const isZeroDecimal = ZERO_DECIMAL_CURRENCIES.has(curr);
  const value = isZeroDecimal ? amount : amount / 100;
  const formatted = isZeroDecimal
    ? Math.round(value).toLocaleString("en-US")
    : value.toLocaleString("en-US", {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2,
      });

  if (symbol.length > 0) {
    return `${symbol}${formatted} ${code}`;
  }
  return `${formatted} ${code}`;
}

function truncateText(input: string, maxLen: number): string {
  if (input.length <= maxLen) return input;
  return `${input.slice(0, maxLen - 1)}…`;
}

function decodeStripe(
  method: string,
  path: string,
  body: Record<string, unknown> | null
): RequestIntent | null {
  const amount = readNumber(body, "amount");
  // Validated raw (untrimmed, no default): only an explicit 3-letter code shows an amount.
  const rawCurrency = body?.["currency"];
  const currency = typeof rawCurrency === "string" ? rawCurrency : null;
  const formattedAmount = formatStripeAmount(amount, currency);
  const description = readString(body, "description");
  const customer = readString(body, "customer");

  if (path === "/v1/charges" || path.startsWith("/v1/charges/")) {
    const headline = formattedAmount
      ? `Charge ${formattedAmount} on Stripe`
      : "Create charge on Stripe";
    const detailLine = description ?? (customer ? `Customer ${customer}` : null);
    return { headline, detailLine };
  }

  if (path === "/v1/refunds" || path.startsWith("/v1/refunds/")) {
    const headline = formattedAmount
      ? `Issue ${formattedAmount} refund on Stripe`
      : "Issue refund on Stripe";
    const charge = readString(body, "charge");
    const reason = readString(body, "reason");
    const detailLine = reason ?? (charge ? `Charge ${charge}` : null);
    return { headline, detailLine };
  }

  if (path === "/v1/transfers" || path.startsWith("/v1/transfers/")) {
    const headline = formattedAmount
      ? `Transfer ${formattedAmount} on Stripe`
      : "Transfer funds on Stripe";
    const destination = readString(body, "destination");
    const detailLine = destination ? `Destination ${destination}` : description;
    return { headline, detailLine };
  }

  if (path === "/v1/payouts" || path.startsWith("/v1/payouts/")) {
    const headline = formattedAmount
      ? `Create ${formattedAmount} payout on Stripe`
      : "Create payout on Stripe";
    return { headline, detailLine: description };
  }

  if (path === "/v1/subscriptions" || path.startsWith("/v1/subscriptions/")) {
    const headline =
      method === "DELETE" ? "Cancel Stripe subscription" : "Modify Stripe subscription";
    const detailLine = customer ? `Customer ${customer}` : description;
    return { headline, detailLine };
  }

  return null;
}

function decodeGitHub(
  method: string,
  path: string,
  body: Record<string, unknown> | null
): RequestIntent | null {
  const repoDelete = /^\/repos\/([^/]+)\/([^/]+)\/?$/.exec(path);
  if (repoDelete && method === "DELETE") {
    return {
      headline: `Delete GitHub repo ${repoDelete[1]}/${repoDelete[2]}`,
      detailLine: null,
    };
  }

  const prMerge = /^\/repos\/([^/]+)\/([^/]+)\/pulls\/(\d+)\/merge\/?$/.exec(path);
  if (prMerge) {
    const title = readString(body, "commit_title");
    const mergeMethod = readString(body, "merge_method");
    return {
      headline: `Merge GitHub PR #${prMerge[3]} in ${prMerge[1]}/${prMerge[2]}`,
      detailLine: title ? truncateText(title, 90) : mergeMethod ? `Method: ${mergeMethod}` : null,
    };
  }

  const release = /^\/repos\/([^/]+)\/([^/]+)\/releases(?:\/.*)?$/.exec(path);
  if (release) {
    const tag = readString(body, "tag_name");
    const name = readString(body, "name");
    const detailLine = tag && name && tag !== name ? `${tag} — ${name}` : (tag ?? name);
    return {
      headline: `Publish GitHub release in ${release[1]}/${release[2]}`,
      detailLine: detailLine ? truncateText(detailLine, 90) : null,
    };
  }

  const gitRefs = /^\/repos\/([^/]+)\/([^/]+)\/git\/refs(?:\/(.+))?$/.exec(path);
  if (gitRefs) {
    const refFromPath = gitRefs[3] ?? null;
    const refFromBody = readString(body, "ref");
    const refLabel = refFromPath ?? refFromBody;
    return {
      headline: `Mutate git ref in ${gitRefs[1]}/${gitRefs[2]}`,
      detailLine: refLabel ? `${method} ${refLabel}` : null,
    };
  }

  return null;
}

function decodeSlack(
  path: string,
  body: Record<string, unknown> | null
): RequestIntent | null {
  if (path === "/api/chat.postMessage" || path.startsWith("/api/chat.postMessage/")) {
    const channel = readString(body, "channel");
    const text = readString(body, "text");
    // Body values never enter the headline: they belong in the labeled, untrusted detail.
    const shortText = text ? truncateText(text, 90) : null;
    const detailLine = channel
      ? shortText
        ? `To ${channel}: ${shortText}`
        : `To ${channel}`
      : shortText;
    return { headline: "Post Slack message", detailLine };
  }
  return null;
}

function decodeVercel(
  method: string,
  path: string,
  body: Record<string, unknown> | null
): RequestIntent {
  const name = readString(body, "name");
  const target = readString(body, "target");

  if (method === "DELETE") {
    if (path.includes("/deployments")) {
      return { headline: "Delete Vercel deployment", detailLine: name };
    }
    if (path.includes("/projects")) {
      return { headline: "Delete Vercel project", detailLine: name };
    }
    return { headline: "Delete Vercel resource", detailLine: name };
  }

  if (path.includes("/deployments")) {
    const detailLine = [name, target ? `target: ${target}` : null].filter(Boolean).join(" · ") || null;
    return { headline: "Deploy on Vercel", detailLine };
  }

  return { headline: "Update Vercel project", detailLine: name };
}

function decodeCloudflare(
  method: string,
  path: string,
  body: Record<string, unknown> | null
): RequestIntent {
  const name = readString(body, "name");

  if (method === "DELETE") {
    if (path.includes("/dns_records")) {
      return { headline: "Delete Cloudflare DNS record", detailLine: name };
    }
    if (path.includes("/workers")) {
      return { headline: "Delete Cloudflare Worker", detailLine: name };
    }
    return { headline: "Delete Cloudflare resource", detailLine: name };
  }

  if (path.includes("/workers")) {
    return { headline: "Deploy Cloudflare Worker", detailLine: name };
  }
  if (path.includes("/dns_records")) {
    const type = readString(body, "type");
    const detailLine = [type, name].filter(Boolean).join(" ") || null;
    return { headline: "Update Cloudflare DNS record", detailLine };
  }

  return { headline: "Modify Cloudflare configuration", detailLine: name };
}

function decodeFly(
  method: string,
  path: string,
  body: Record<string, unknown> | null
): RequestIntent {
  const appMatch = /^\/v1\/apps\/([^/]+)/.exec(path);
  const appName = appMatch?.[1] ?? null;
  // A body-supplied name is untrusted and goes to the labeled detail line, not the headline.
  const bodyApp = appName === null ? readString(body, "name") : null;
  const detailLine = bodyApp ? `App ${bodyApp}` : null;

  if (method === "DELETE") {
    return {
      headline: appName ? `Delete Fly.io machine in ${appName}` : "Delete Fly.io machine",
      detailLine,
    };
  }

  return {
    headline: appName ? `Deploy Fly.io machine in ${appName}` : "Deploy Fly.io machine",
    detailLine,
  };
}

function decodeEmail(body: Record<string, unknown> | null): RequestIntent {
  const subject = readString(body, "subject");
  const rawTo = body?.["to"];
  let recipient: string | null = null;
  if (typeof rawTo === "string" && rawTo.trim().length > 0) {
    recipient = rawTo.trim();
  } else if (Array.isArray(rawTo) && rawTo.length > 0 && typeof rawTo[0] === "string") {
    recipient = rawTo.length === 1 ? rawTo[0] : `${rawTo[0]} (+${rawTo.length - 1})`;
  }

  const parts = [recipient ? `To ${recipient}` : null, subject ? `"${truncateText(subject, 60)}"` : null].filter(
    Boolean
  );
  return {
    headline: "Send outbound email",
    detailLine: parts.length > 0 ? parts.join(" · ") : null,
  };
}

/**
 * Decodes an intercepted HTTP request into a concise, plain-English
 * headline and optional detail line. Pure and total (never throws).
 */
export function decodeRequestIntent(detail: RequestIntentInput): RequestIntent {
  // Postgres cards lead with the statement itself. The HTTP proxy strips the protocol marker
  // from agent requests, so a request cannot pose as SQL to hide its host.
  const sql = detail.headers?.["x-hyperion-sql-statement"];
  if (detail.headers?.["x-hyperion-protocol"] === "postgres" && sql) {
    return { headline: sql, detailLine: null };
  }

  const method = (detail.method || "REQUEST").trim().toUpperCase();
  const host = cleanHost(detail.host || "unknown");
  const path = stripQuery(detail.path || "/");
  const body = parseBodySafely(detail.body_preview);

  if (host === "api.stripe.com") {
    const decoded = decodeStripe(method, path, body);
    if (decoded) return decoded;
  }

  if (host === "api.github.com") {
    const decoded = decodeGitHub(method, path, body);
    if (decoded) return decoded;
  }

  if (host === "slack.com" || host.endsWith(".slack.com")) {
    const decoded = decodeSlack(path, body);
    if (decoded) return decoded;
  }

  if (host === "api.vercel.com") {
    return decodeVercel(method, path, body);
  }

  if (host === "api.cloudflare.com") {
    return decodeCloudflare(method, path, body);
  }

  if (host === "api.machines.dev") {
    return decodeFly(method, path, body);
  }

  if (host === "api.resend.com" || host === "api.sendgrid.com") {
    return decodeEmail(body);
  }

  const displayPath = path === "/" ? "" : path;
  return {
    headline: `Allow ${method} to ${host}${displayPath}?`,
    detailLine: null,
  };
}
