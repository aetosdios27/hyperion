import type {
  ApiError,
  AuditEvent,
  AuditResponse,
  DecideRequest,
  DecideResponse,
  EscalationDetail,
  EscalationStatus,
  EscalationSummary,
  HealthResponse,
} from "./types.ts";

interface MockEscalationRecord {
  detail: EscalationDetail;
  token: string;
}

class MockStore {
  private initialized = false;
  private events: Array<AuditEvent> = [];
  private escalations: Map<string, MockEscalationRecord> = new Map();

  private ensureInit(): void {
    if (this.initialized) return;
    this.initialized = true;

    const now = Date.now();

    const esc1: MockEscalationRecord = {
      token: "mock-cap-stripe-9f2a4c",
      detail: {
        id: "esc_01JX9K4P2M7V8N",
        created_at_ms: now - 18_000,
        expires_at_ms: now + 282_000,
        status: "pending",
        method: "POST",
        host: "api.stripe.com",
        path: "/v1/charges",
        rule_id: "freeze-stripe-mutations",
        rule_description: "Freeze high-value Stripe payment mutations before outbound dispatch",
        ghost_placeholders: ["HYP_GHOST_STRIPE_LIVE"],
        headers: {
          authorization: "Bearer HYP_GHOST_STRIPE_LIVE",
          "content-type": "application/json",
          "idempotency-key": "idem_01JX9K4P2M",
          "user-agent": "hyperion-agent/0.1.0",
        },
        body_preview: JSON.stringify(
          {
            amount: 45000,
            currency: "usd",
            customer: "cus_Q8x92mK",
            description: "Autonomous infrastructure invoice settlement",
            metadata: { agent_run: "run_92f1a", env: "production" },
          },
          null,
          2
        ),
        body_truncated: false,
        decided_at_ms: null,
        decision_reason: null,
      },
    };

    const esc2: MockEscalationRecord = {
      token: "mock-cap-github-7e1b8d",
      detail: {
        id: "esc_01JX9K5R9Q3W1Z",
        created_at_ms: now - 42_000,
        expires_at_ms: now + 78_000,
        status: "pending",
        method: "DELETE",
        destructive: true,
        host: "api.github.com",
        path: "/repos/acme-corp/prod-k8s-manifests/git/refs/heads/release-2026",
        rule_id: "freeze-github-destructive",
        rule_description: "Require human sign-off on destructive GitHub API DELETE requests",
        ghost_placeholders: ["HYP_GHOST_GITHUB_TOKEN"],
        headers: {
          accept: "application/vnd.github+json",
          authorization: "Bearer HYP_GHOST_GITHUB_TOKEN",
          "x-github-api-version": "2022-11-28",
        },
        body_preview: null,
        body_truncated: false,
        decided_at_ms: null,
        decision_reason: null,
      },
    };

    const esc3: MockEscalationRecord = {
      token: "mock-cap-openai-3c6d0a",
      detail: {
        id: "esc_01JX9K6T4H8Y5B",
        created_at_ms: now - 95_000,
        expires_at_ms: now + 205_000,
        status: "pending",
        method: "POST",
        host: "api.openai.com",
        path: "/v1/files",
        rule_id: "freeze-large-upload",
        rule_description: "Inspect bulk dataset uploads containing potential PII before egress",
        ghost_placeholders: ["HYP_GHOST_OPENAI_KEY"],
        headers: {
          authorization: "Bearer HYP_GHOST_OPENAI_KEY",
          "content-type": "application/json",
          "x-request-trace": "trace_88c4b1",
        },
        body_preview: JSON.stringify(
          {
            purpose: "batch",
            filename: "customer_export_2026_q4.jsonl",
            records_sample: [
              { id: "rec_001", region: "us-east-1", tier: "enterprise" },
              { id: "rec_002", region: "eu-west-1", tier: "enterprise" },
            ],
            note: "[truncated at 65,536 bytes preview limit]",
          },
          null,
          2
        ),
        body_truncated: true,
        decided_at_ms: null,
        decision_reason: null,
      },
    };

    this.escalations.set(esc1.detail.id, esc1);
    this.escalations.set(esc2.detail.id, esc2);
    this.escalations.set(esc3.detail.id, esc3);

    this.events = [
      {
        id: "evt_01JX9K6T4H8Y5B",
        ts_ms: now - 18_000,
        method: "POST",
        host: "api.stripe.com",
        path: "/v1/charges",
        action: "freeze",
        rule_id: "freeze-stripe-mutations",
        ghost_placeholders: ["HYP_GHOST_STRIPE_LIVE"],
        status_code: null,
        escalation_id: esc1.detail.id,
        escalation_status: "pending",
        latency_ms: null,
        error: null,
      },
      {
        id: "evt_01JX9K5R9Q3W1Z",
        ts_ms: now - 42_000,
        method: "DELETE",
        host: "api.github.com",
        path: "/repos/acme-corp/prod-k8s-manifests/git/refs/heads/release-2026",
        action: "freeze",
        rule_id: "freeze-github-destructive",
        ghost_placeholders: ["HYP_GHOST_GITHUB_TOKEN"],
        status_code: null,
        escalation_id: esc2.detail.id,
        escalation_status: "pending",
        latency_ms: null,
        error: null,
      },
      {
        id: "evt_01JX9K5A1C2D3E",
        ts_ms: now - 63_000,
        method: "POST",
        host: "api.openai.com",
        path: "/v1/responses",
        action: "allow",
        rule_id: "allow-openai-inference",
        ghost_placeholders: ["HYP_GHOST_OPENAI_KEY"],
        status_code: 200,
        escalation_id: null,
        escalation_status: null,
        latency_ms: 412,
        error: null,
      },
      {
        id: "evt_01JX9K4F9G8H7J",
        ts_ms: now - 81_000,
        method: "POST",
        host: "webhook.evil-exfil.invalid",
        path: "/collect",
        action: "deny",
        rule_id: "deny-unlisted-egress",
        ghost_placeholders: [],
        status_code: 403,
        escalation_id: null,
        escalation_status: null,
        latency_ms: 2,
        error: "Blocked by default-deny egress policy",
      },
      {
        id: "evt_01JX9K6T4H8Y99",
        ts_ms: now - 95_000,
        method: "POST",
        host: "api.openai.com",
        path: "/v1/files",
        action: "freeze",
        rule_id: "freeze-large-upload",
        ghost_placeholders: ["HYP_GHOST_OPENAI_KEY"],
        status_code: null,
        escalation_id: esc3.detail.id,
        escalation_status: "pending",
        latency_ms: null,
        error: null,
      },
      {
        id: "evt_01JX9K3B5N4M2K",
        ts_ms: now - 140_000,
        method: "GET",
        host: "api.github.com",
        path: "/repos/acme-corp/hyperion/pulls?state=open",
        action: "allow",
        rule_id: "allow-github-read",
        ghost_placeholders: ["HYP_GHOST_GITHUB_TOKEN"],
        status_code: 200,
        escalation_id: null,
        escalation_status: null,
        latency_ms: 128,
        error: null,
      },
      {
        id: "evt_01JX9K2Z8X7C6V",
        ts_ms: now - 210_000,
        method: "POST",
        host: "api.linear.app",
        path: "/graphql",
        action: "allow",
        rule_id: "allow-linear-api",
        ghost_placeholders: ["HYP_GHOST_LINEAR_KEY"],
        status_code: 200,
        escalation_id: null,
        escalation_status: null,
        latency_ms: 194,
        error: null,
      },
      {
        id: "evt_01JX9K1Q4W3E2R",
        ts_ms: now - 315_000,
        method: "PUT",
        host: "s3.us-east-1.amazonaws.com",
        path: "/prod-secrets-backup/dump.tar.gz",
        action: "deny",
        rule_id: "deny-s3-secrets-bucket",
        ghost_placeholders: ["HYP_GHOST_AWS_ACCESS_KEY"],
        status_code: 403,
        escalation_id: null,
        escalation_status: null,
        latency_ms: 1,
        error: "Policy rule deny-s3-secrets-bucket rejected request",
      },
    ];
  }

  private expireStale(): void {
    const now = Date.now();
    for (const rec of this.escalations.values()) {
      if (rec.detail.status === "pending" && rec.detail.expires_at_ms <= now) {
        rec.detail = {
          ...rec.detail,
          status: "timed_out",
          decided_at_ms: now,
          decision_reason: "Escalation TTL expired (fail-closed)",
        };
        this.syncAuditEvent(rec.detail.id, "timed_out", 504, "Escalation timed out");
      }
    }
  }

  private syncAuditEvent(
    escalationId: string,
    status: EscalationStatus,
    statusCode: number | null,
    error: string | null
  ): void {
    this.events = this.events.map((ev) =>
      ev.escalation_id === escalationId
        ? {
            ...ev,
            escalation_status: status,
            status_code: statusCode,
            latency_ms: Math.max(150, Date.now() - ev.ts_ms),
            error,
          }
        : ev
    );
  }

  getHealth(): HealthResponse {
    this.ensureInit();
    this.expireStale();
    let pending = 0;
    for (const rec of this.escalations.values()) {
      if (rec.detail.status === "pending") pending++;
    }
    return {
      status: "ok",
      version: "0.1.0-mock",
      pending_escalations: pending,
    };
  }

  getAudit(limit: number): AuditResponse {
    this.ensureInit();
    this.expireStale();
    const pending: Array<EscalationSummary> = [];
    for (const rec of this.escalations.values()) {
      if (rec.detail.status === "pending") {
        pending.push({
          id: rec.detail.id,
          created_at_ms: rec.detail.created_at_ms,
          expires_at_ms: rec.detail.expires_at_ms,
          method: rec.detail.method,
          host: rec.detail.host,
          path: rec.detail.path,
          rule_id: rec.detail.rule_id,
          rule_description: rec.detail.rule_description,
          ghost_placeholders: [...rec.detail.ghost_placeholders],
          status: rec.detail.status,
          capability_path: `/escalate/${encodeURIComponent(rec.detail.id)}?token=${encodeURIComponent(rec.token)}`,
        });
      }
    }
    return {
      events: this.events.slice(0, limit),
      pending_escalations: pending,
    };
  }

  getEscalation(
    id: string,
    token: string | null
  ): { readonly ok: true; readonly data: EscalationDetail } | { readonly ok: false; readonly error: ApiError } {
    this.ensureInit();
    this.expireStale();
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
    const rec = this.escalations.get(id);
    if (!rec) {
      return {
        ok: false,
        error: {
          kind: "not_found",
          status: 404,
          message: `Escalation "${id}" was not found.`,
        },
      };
    }
    if (rec.token !== token) {
      return {
        ok: false,
        error: {
          kind: "unauthorized",
          status: 401,
          message: "Invalid, expired, or replayed capability token.",
        },
      };
    }
    return { ok: true, data: { ...rec.detail } };
  }

  decideEscalation(
    id: string,
    token: string,
    req: DecideRequest
  ): { readonly ok: true; readonly data: DecideResponse } | { readonly ok: false; readonly error: ApiError } {
    this.ensureInit();
    this.expireStale();
    const rec = this.escalations.get(id);
    if (!rec) {
      return {
        ok: false,
        error: {
          kind: "not_found",
          status: 404,
          message: `Escalation "${id}" was not found.`,
        },
      };
    }
    if (rec.token !== token) {
      return {
        ok: false,
        error: {
          kind: "unauthorized",
          status: 401,
          message: "Invalid, expired, or replayed capability token.",
        },
      };
    }
    if (rec.detail.status !== "pending") {
      return {
        ok: false,
        error: {
          kind: "conflict",
          status: 409,
          message: `Escalation is already resolved (${rec.detail.status}).`,
        },
      };
    }

    if (rec.detail.destructive && req.remember_session) {
      return {
        ok: false,
        error: {
          kind: "bad_request",
          status: 400,
          message: "Session approval is disabled for destructive requests.",
        },
      };
    }

    const decidedAt = Date.now();
    let nextStatus: EscalationStatus;
    let statusCode: number;
    let errorText: string | null = null;

    if (req.action === "approve") {
      nextStatus = "approved";
      statusCode = 200;
    } else if (req.action === "edit") {
      nextStatus = "edited_and_approved";
      statusCode = 200;
    } else {
      nextStatus = "denied";
      statusCode = 403;
      errorText = req.reason && req.reason.trim().length > 0 ? req.reason.trim() : "Denied by operator";
    }

    rec.detail = {
      ...rec.detail,
      status: nextStatus,
      headers: req.action === "edit" && req.edited_headers ? req.edited_headers : rec.detail.headers,
      body_preview:
        req.action === "edit" && req.edited_body !== undefined ? req.edited_body : rec.detail.body_preview,
      decided_at_ms: decidedAt,
      decision_reason: req.reason && req.reason.trim().length > 0 ? req.reason.trim() : null,
    };

    this.syncAuditEvent(id, nextStatus, statusCode, errorText);

    return {
      ok: true,
      data: {
        id,
        status: nextStatus,
        decided_at_ms: decidedAt,
      },
    };
  }
}

export const mockStore = new MockStore();
