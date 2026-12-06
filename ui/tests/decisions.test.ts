import { expect, test } from "bun:test";
import { Schema } from "effect";
import { decisionShortcut, editDecisionPayload, editedBodyChange } from "../src/decisions.ts";
import { EscalationDetailSchema } from "../src/types.ts";

test("destructive dashboard approval requires Shift+A and blocks session approval", () => {
  const detail = Schema.decodeUnknownSync(EscalationDetailSchema)({
    id: "esc_delete",
    created_at_ms: 1000,
    expires_at_ms: 2000,
    status: "pending",
    method: "DELETE",
    host: "api.example.com",
    path: "/fixture",
    rule_id: null,
    rule_description: null,
    ghost_placeholders: [],
    headers: {},
    body_preview: null,
    body_truncated: false,
    destructive: true,
    decided_at_ms: null,
    decision_reason: null,
  });
  const destructive = detail.destructive === true;

  expect(decisionShortcut("a", destructive)).toBeNull();
  expect(decisionShortcut("s", destructive)).toBeNull();
  expect(decisionShortcut("A", destructive)).toEqual({ action: "approve", rememberSession: false });
  expect(decisionShortcut("d", destructive)).toEqual({ action: "deny", rememberSession: false });
  expect(decisionShortcut("s", false)).toEqual({ action: "approve", rememberSession: true });
});

test("header-only dashboard edits omit the body and allow explicit empty replacements", () => {
  const preview = '{"value":"[REDACTED]"}';
  const headers = { "x-fixture": "updated" };

  expect(editDecisionPayload(headers, editedBodyChange(preview, preview), null)).toEqual({
    action: "edit",
    edited_headers: headers,
    reason: null,
  });
  expect(editDecisionPayload(headers, editedBodyChange(preview, ""), null).edited_body).toBe("");
  expect(editDecisionPayload(headers, editedBodyChange(null, ""), null)).not.toHaveProperty("edited_body");
});
