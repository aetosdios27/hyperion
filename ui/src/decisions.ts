import type { DecideRequest, HeadersRecord } from "./types.ts";

export function decisionShortcut(
  key: "a" | "A" | "s" | "d",
  destructive: boolean
): { action: "approve" | "deny"; rememberSession: boolean } | null {
  if (key === "d") return { action: "deny", rememberSession: false };
  if (destructive && key !== "A") return null;
  return { action: "approve", rememberSession: key === "s" };
}

export function editedBodyChange(preview: string | null, body: string): string | null {
  return body === (preview ?? "") ? null : body;
}

export function editDecisionPayload(
  headers: HeadersRecord | null,
  editedBody: string | null,
  reason: string | null
): DecideRequest {
  return {
    action: "edit",
    edited_headers: headers,
    ...(editedBody === null ? {} : { edited_body: editedBody }),
    reason,
  };
}
