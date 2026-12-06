import { Schema } from "effect";

export const MAX_BODY_PREVIEW_BYTES = 65_536;
export const DEFAULT_ESCALATION_TIMEOUT_SECS = 300;
export const MAX_ESCALATION_TIMEOUT_SECS = 3_600;

export const EscalationStatusSchema = Schema.Literals([
  "pending",
  "approved",
  "edited_and_approved",
  "denied",
  "timed_out",
  "cancelled",
]);
export type EscalationStatus = typeof EscalationStatusSchema.Type;

export const AuditActionSchema = Schema.Literals(["allow", "deny", "freeze"]);
export type AuditAction = typeof AuditActionSchema.Type;

export const AuditEventSchema = Schema.Struct({
  id: Schema.String,
  ts_ms: Schema.Number,
  method: Schema.String,
  host: Schema.String,
  path: Schema.String,
  action: AuditActionSchema,
  rule_id: Schema.NullOr(Schema.String),
  ghost_placeholders: Schema.Array(Schema.String),
  status_code: Schema.NullOr(Schema.Number),
  escalation_id: Schema.NullOr(Schema.String),
  escalation_status: Schema.NullOr(EscalationStatusSchema),
  latency_ms: Schema.NullOr(Schema.Number),
  error: Schema.NullOr(Schema.String),
});
export type AuditEvent = typeof AuditEventSchema.Type;

export const EscalationSummarySchema = Schema.Struct({
  id: Schema.String,
  created_at_ms: Schema.Number,
  expires_at_ms: Schema.Number,
  method: Schema.String,
  host: Schema.String,
  path: Schema.String,
  rule_id: Schema.NullOr(Schema.String),
  rule_description: Schema.NullOr(Schema.String),
  ghost_placeholders: Schema.Array(Schema.String),
  status: EscalationStatusSchema,
  capability_path: Schema.NullOr(Schema.String),
});
export type EscalationSummary = typeof EscalationSummarySchema.Type;

export const HeadersRecordSchema = Schema.Record(Schema.String, Schema.String);
export type HeadersRecord = typeof HeadersRecordSchema.Type;

export const EscalationDetailSchema = Schema.Struct({
  id: Schema.String,
  created_at_ms: Schema.Number,
  expires_at_ms: Schema.Number,
  status: EscalationStatusSchema,
  method: Schema.String,
  host: Schema.String,
  path: Schema.String,
  rule_id: Schema.NullOr(Schema.String),
  rule_description: Schema.NullOr(Schema.String),
  ghost_placeholders: Schema.Array(Schema.String),
  headers: HeadersRecordSchema,
  body_preview: Schema.NullOr(Schema.String),
  body_truncated: Schema.Boolean,
  destructive: Schema.optional(Schema.Boolean),
  decided_at_ms: Schema.NullOr(Schema.Number),
  decision_reason: Schema.NullOr(Schema.String),
});
export type EscalationDetail = typeof EscalationDetailSchema.Type;

export const HealthResponseSchema = Schema.Struct({
  status: Schema.String,
  version: Schema.String,
  pending_escalations: Schema.Number,
});
export type HealthResponse = typeof HealthResponseSchema.Type;

export const AuditResponseSchema = Schema.Struct({
  events: Schema.Array(AuditEventSchema),
  pending_escalations: Schema.Array(EscalationSummarySchema),
});
export type AuditResponse = typeof AuditResponseSchema.Type;

export const DecideActionSchema = Schema.Literals(["approve", "deny", "edit"]);
export type DecideAction = typeof DecideActionSchema.Type;

export const DecideRequestSchema = Schema.Struct({
  action: DecideActionSchema,
  edited_headers: Schema.optional(Schema.NullOr(HeadersRecordSchema)),
  edited_body: Schema.optional(Schema.NullOr(Schema.String)),
  reason: Schema.optional(Schema.NullOr(Schema.String)),
  remember_session: Schema.optional(Schema.Boolean),
});
export type DecideRequest = typeof DecideRequestSchema.Type;

export const DecideResponseSchema = Schema.Struct({
  id: Schema.String,
  status: EscalationStatusSchema,
  decided_at_ms: Schema.Number,
});
export type DecideResponse = typeof DecideResponseSchema.Type;

export type WsServerMessage =
  | { readonly type: "audit_event"; readonly event: AuditEvent }
  | { readonly type: "escalation_created"; readonly escalation: EscalationSummary }
  | {
      readonly type: "escalation_resolved";
      readonly id: string;
      readonly status: EscalationStatus;
      readonly decided_at_ms: number;
      readonly reason: string | null;
    }
  | { readonly type: "lagged"; readonly skipped: number };

export const ConnectionStatusSchema = Schema.Literals([
  "connected",
  "reconnecting",
  "locked",
  "mock",
]);
export type ConnectionStatus = typeof ConnectionStatusSchema.Type;

export const RouteSchema = Schema.Union([
  Schema.Struct({
    _tag: Schema.Literal("Stream"),
    mock: Schema.Boolean,
  }),
  Schema.Struct({
    _tag: Schema.Literal("Escalate"),
    id: Schema.String,
    token: Schema.NullOr(Schema.String),
    mock: Schema.Boolean,
  }),
]);
export type AppRoute = typeof RouteSchema.Type;

export const ApiErrorKindSchema = Schema.Literals([
  "missing_token",
  "unauthorized",
  "conflict",
  "bad_request",
  "not_found",
  "network",
]);
export type ApiErrorKind = typeof ApiErrorKindSchema.Type;

export const ApiErrorSchema = Schema.Struct({
  kind: ApiErrorKindSchema,
  status: Schema.NullOr(Schema.Number),
  message: Schema.String,
});
export type ApiError = typeof ApiErrorSchema.Type;
