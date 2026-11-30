import type { Html } from "@effect/ui/html";
import {
  buildStreamHref,
  formatDateTime,
  formatRemainingMs,
  isTerminalStatus,
  splitGhostTokens,
  statusLabel,
  tryPrettyJson,
  validateHeadersJson,
} from "../format.ts";
import {
  MAX_BODY_PREVIEW_BYTES,
  type ApiError,
  type EscalationDetail,
  type EscalationStatus,
} from "../types.ts";

export interface EscalationDetailViewProps<M> {
  readonly id: string;
  readonly token: string | null;
  readonly mock: boolean;
  readonly loading: boolean;
  readonly detail: EscalationDetail | null;
  readonly error: ApiError | null;
  readonly submitError: ApiError | null;
  readonly submitting: boolean;
  readonly nowMs: number;
  readonly reason: string;
  readonly editMode: boolean;
  readonly editedHeadersText: string;
  readonly editedBodyText: string;
  readonly rawBodyView: boolean;
  readonly onNavigate: (href: string) => M;
  readonly onRetry: M;
  readonly onReasonChange: (value: string) => M;
  readonly onToggleEditMode: M;
  readonly onEditedHeadersChange: (value: string) => M;
  readonly onEditedBodyChange: (value: string) => M;
  readonly onToggleRawBody: M;
  readonly onApprove: M;
  readonly onDeny: M;
  readonly onEditApprove: M;
}

function statusBannerClass(status: EscalationStatus): string {
  switch (status) {
    case "pending":
      return "border-amber-500/40 bg-amber-950/30 text-amber-200";
    case "approved":
      return "border-emerald-500/40 bg-emerald-950/30 text-emerald-200";
    case "edited_and_approved":
      return "border-cyan-500/40 bg-cyan-950/30 text-cyan-200";
    case "denied":
      return "border-rose-500/40 bg-rose-950/30 text-rose-200";
    case "timed_out":
      return "border-orange-500/40 bg-orange-950/30 text-orange-200";
    case "cancelled":
      return "border-zinc-700 bg-zinc-900/80 text-zinc-300";
  }
}

function statusPillClass(status: EscalationStatus): string {
  switch (status) {
    case "pending":
      return "border-amber-500/50 bg-amber-500/15 text-amber-300";
    case "approved":
      return "border-emerald-500/50 bg-emerald-500/15 text-emerald-300";
    case "edited_and_approved":
      return "border-cyan-500/50 bg-cyan-500/15 text-cyan-300";
    case "denied":
      return "border-rose-500/50 bg-rose-500/15 text-rose-300";
    case "timed_out":
      return "border-orange-500/50 bg-orange-500/15 text-orange-300";
    case "cancelled":
      return "border-zinc-600 bg-zinc-800 text-zinc-300";
  }
}

function HighlightedValue<M>(h: Html.H<M>, value: string) {
  const segments = splitGhostTokens(value);
  return h.span.class("break-all").children(
    segments.map((seg) =>
      seg.isGhost
        ? h.span
            .class(
              "mx-0.5 inline-flex items-center rounded border border-cyan-400/40 bg-cyan-500/15 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-200"
            )
            .children(seg.text)
        : seg.text
    )
  );
}

function ErrorPanel<M>(
  h: Html.H<M>,
  error: ApiError,
  onRetry: M,
  streamHref: string,
  onNavigate: (href: string) => M
) {
  let heading = "UNABLE TO LOAD ESCALATION";
  let hint = "Verify the Hyperion proxy is running and try again.";

  if (error.kind === "missing_token") {
    heading = "MISSING CAPABILITY TOKEN";
    hint = "Open the full signed capability URL emitted by Hyperion (including ?token=...).";
  } else if (error.kind === "unauthorized") {
    heading = "INVALID, EXPIRED, OR REPLAYED TOKEN (401)";
    hint = "Capability tokens are cryptographically random, single-use, and short-lived.";
  } else if (error.kind === "conflict") {
    heading = "ESCALATION ALREADY RESOLVED (409)";
    hint = "Another operator or timeout already finalized this request.";
  } else if (error.kind === "not_found") {
    heading = "ESCALATION NOT FOUND (404)";
    hint = "The escalation ID does not exist or has been purged from memory.";
  }

  return h.div
    .class("rounded-lg border border-rose-500/40 bg-rose-950/25 p-6 space-y-4")
    .children(
      h.div.class("space-y-1").children(
        h.div.class("font-mono text-sm font-bold text-rose-300").children(heading),
        h.p.class("font-mono text-xs text-rose-200/90").children(error.message),
        h.p.class("text-xs text-zinc-400").children(hint)
      ),
      h.div.class("flex flex-wrap items-center gap-2").children(
        error.kind === "network"
          ? h.button
              .attr("type", "button")
              .class(
                "rounded border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 font-mono text-xs text-rose-200 hover:bg-rose-500/25 cursor-pointer"
              )
              .on("click", onRetry)
              .children("RETRY FETCH")
          : null,
        h.a
          .attr("href", streamHref)
          .class(
            "rounded border border-zinc-700 bg-zinc-900 px-3 py-1.5 font-mono text-xs text-zinc-200 hover:border-zinc-500"
          )
          .on("click", () => onNavigate(streamHref), { preventDefault: true })
          .children("← BACK TO COMMAND STREAM")
      )
    );
}

export function EscalationDetailView<M>(h: Html.H<M>, props: EscalationDetailViewProps<M>) {
  const streamHref = buildStreamHref(props.mock);
  const detail = props.detail;

  return h.div.class("min-h-screen bg-zinc-950 text-zinc-100 bg-grid-pattern").children(
    // Header
    h.header.class("sticky top-0 z-20 border-b border-zinc-800/90 bg-zinc-950/90 backdrop-blur").children(
      h.div.class("mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6").children(
        h.div.class("flex items-center gap-3").children(
          h.a
            .attr("href", streamHref)
            .class(
              "rounded border border-zinc-800 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-300 hover:border-zinc-600 hover:text-zinc-100 transition"
            )
            .on("click", () => props.onNavigate(streamHref), { preventDefault: true })
            .children("← STREAM"),
          h.div.class("flex items-center gap-2").children(
            h.span.class("font-mono text-xs font-semibold tracking-wider text-amber-400 uppercase").children("FREEZE & ESCALATE"),
            h.span.class("font-mono text-xs text-zinc-500").children(`/ ${props.id}`)
          )
        ),
        props.mock
          ? h.span
              .class(
                "rounded border border-violet-500/40 bg-violet-500/15 px-2.5 py-1 font-mono text-[11px] font-semibold text-violet-300"
              )
              .children("MOCK MODE")
          : null
      )
    ),

    h.main.class("mx-auto max-w-5xl space-y-5 px-4 py-6 sm:px-6").children(
      props.loading && !detail
        ? h.div
            .class("rounded-lg border border-zinc-800 bg-zinc-900/60 p-8 text-center font-mono text-xs text-zinc-400")
            .children("Verifying capability token and loading frozen request...")
        : props.error && !detail
          ? ErrorPanel(h, props.error, props.onRetry, streamHref, props.onNavigate)
          : detail
            ? renderDetailBody(h, props, detail)
            : null
    )
  );
}

function renderDetailBody<M>(
  h: Html.H<M>,
  props: EscalationDetailViewProps<M>,
  detail: EscalationDetail
) {
  const totalTtlMs = Math.max(1_000, detail.expires_at_ms - detail.created_at_ms);
  const remainingMs = Math.max(0, detail.expires_at_ms - props.nowMs);
  const ttlPct = Math.max(0, Math.min(100, Math.round((remainingMs / totalTtlMs) * 100)));
  const expired = detail.status === "pending" && remainingMs <= 0;
  const terminal = isTerminalStatus(detail.status);
  const canDecide = !terminal && !expired && props.token !== null;

  const headerEntries = Object.entries(detail.headers);
  const prettyBody = detail.body_preview !== null ? tryPrettyJson(detail.body_preview) : null;
  const headersValidation = props.editMode ? validateHeadersJson(props.editedHeadersText) : null;
  const editValid = headersValidation === null || headersValidation.ok;

  return h.div.class("space-y-5").children(
    // Request Summary & TTL Card
    h.section.class("rounded-lg border border-zinc-800 bg-zinc-900/80 p-5 space-y-4").children(
      h.div.class("flex flex-wrap items-start justify-between gap-4").children(
        h.div.class("space-y-2 min-w-0 flex-1").children(
          h.div.class("flex flex-wrap items-center gap-2").children(
            h.span
              .class(
                `rounded border px-2 py-0.5 font-mono text-xs font-bold ${statusPillClass(detail.status)}`
              )
              .children(statusLabel(detail.status)),
            h.span
              .class(
                "rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 font-mono text-xs font-bold text-amber-300"
              )
              .children(detail.method),
            h.span.class("font-mono text-xs text-zinc-500").children(detail.id)
          ),
          h.div.class("font-mono text-base font-semibold text-zinc-100 break-all").children(
            `${detail.host}${detail.path}`
          ),
          detail.rule_id
            ? h.div.class("flex flex-wrap items-center gap-2 text-xs").children(
                h.span
                  .class("rounded border border-zinc-700 bg-zinc-950 px-2 py-0.5 font-mono text-amber-300")
                  .children(`policy: ${detail.rule_id}`),
                detail.rule_description
                  ? h.span.class("text-zinc-400").children(detail.rule_description)
                  : null
              )
            : null
        ),

        // Live TTL block
        !terminal
          ? h.div
              .class(
                "min-w-36 rounded border border-zinc-800 bg-zinc-950/90 px-3.5 py-2.5 text-right space-y-1"
              )
              .children(
                h.div.class("font-mono text-[10px] uppercase tracking-wider text-zinc-500").children("REMAINING TTL"),
                h.div
                  .class(
                    expired
                      ? "font-mono text-xl font-bold tabular-nums text-rose-400"
                      : remainingMs < 30_000
                        ? "font-mono text-xl font-bold tabular-nums text-rose-300 animate-pulse"
                        : "font-mono text-xl font-bold tabular-nums text-amber-300"
                  )
                  .children(formatRemainingMs(remainingMs)),
                h.div.class("h-1.5 w-full overflow-hidden rounded-full bg-zinc-800").children(
                  h.div
                    .class(
                      remainingMs < 30_000 ? "h-full bg-rose-500 transition-all" : "h-full bg-amber-400 transition-all"
                    )
                    .style({ width: `${ttlPct}%` })
                )
              )
          : null
      ),

      // Ghost placeholders strip
      detail.ghost_placeholders.length > 0
        ? h.div.class("flex flex-wrap items-center gap-2 border-t border-zinc-800/80 pt-3").children(
            h.span
              .class("font-mono text-[11px] uppercase tracking-wider text-zinc-500")
              .children("Ghost Credentials In-Flight:"),
            detail.ghost_placeholders.map((tok) =>
              h.span
                .class(
                  "inline-flex items-center rounded border border-cyan-500/40 bg-cyan-950/60 px-2 py-0.5 font-mono text-xs text-cyan-200"
                )
                .children(tok)
            )
          )
        : null
    ),

    // Terminal state banner
    terminal
      ? h.div
          .class(`rounded-lg border px-4 py-3.5 space-y-1 ${statusBannerClass(detail.status)}`)
          .children(
            h.div.class("flex flex-wrap items-center justify-between gap-2").children(
              h.span.class("font-mono text-xs font-bold uppercase").children(`ESCALATION ${statusLabel(detail.status)}`),
              detail.decided_at_ms
                ? h.span.class("font-mono text-[11px] opacity-80").children(formatDateTime(detail.decided_at_ms))
                : null
            ),
            detail.decision_reason
              ? h.p.class("font-mono text-xs opacity-90").children(`Reason: ${detail.decision_reason}`)
              : h.p.class("text-xs opacity-80").children("This request has reached a terminal state and can no longer be modified.")
          )
      : expired
        ? h.div
            .class("rounded-lg border border-orange-500/40 bg-orange-950/30 px-4 py-3 font-mono text-xs text-orange-200")
            .children("TTL expired — Hyperion fails closed and denies timed-out requests.")
        : null,

    // Submit error banner
    props.submitError
      ? h.div
          .class("rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-3 space-y-0.5")
          .children(
            h.div
              .class("font-mono text-xs font-bold text-rose-300")
              .children(
                props.submitError.status
                  ? `DECISION REJECTED (HTTP ${props.submitError.status})`
                  : "DECISION FAILED"
              ),
            h.div.class("font-mono text-xs text-rose-200/90").children(props.submitError.message)
          )
      : null,

    // Interactive Decision Controls (only while pending & not expired)
    canDecide
      ? h.section.class("rounded-lg border border-amber-500/35 bg-zinc-900/90 p-5 space-y-4").children(
          h.div.class("flex flex-wrap items-center justify-between gap-2").children(
            h.h2.class("font-mono text-xs font-semibold tracking-wider text-amber-300 uppercase").children("OPERATOR DECISION"),
            h.span.class("font-mono text-[11px] text-zinc-500").children("Single-use capability token will be consumed on submit")
          ),

          h.div.class("space-y-1.5").children(
            h.label
              .attr("for", "decision-reason")
              .class("block font-mono text-[11px] uppercase tracking-wider text-zinc-400")
              .children("Audit Reason (optional)"),
            h.input
              .attr("id", "decision-reason")
              .attr("type", "text")
              .attr("placeholder", "e.g. Verified invoice amount with finance / Rejected destructive ref delete")
              .class(
                "w-full rounded border border-zinc-700 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-amber-500/60 focus:outline-none"
              )
              .value(props.reason)
              .on("input", ({ value }) => props.onReasonChange(value))
          ),

          h.div.class("flex flex-wrap items-center gap-2.5").children(
            h.button
              .attr("type", "button")
              .attr("disabled", props.submitting ? "true" : undefined)
              .class(
                "rounded border border-emerald-500/60 bg-emerald-600/20 px-4 py-2 font-mono text-xs font-bold text-emerald-200 hover:bg-emerald-600/35 disabled:opacity-50 transition cursor-pointer"
              )
              .on("click", props.onApprove)
              .children(props.submitting ? "SUBMITTING..." : "APPROVE & RELEASE"),
            h.button
              .attr("type", "button")
              .attr("disabled", props.submitting ? "true" : undefined)
              .class(
                "rounded border border-rose-500/60 bg-rose-600/20 px-4 py-2 font-mono text-xs font-bold text-rose-200 hover:bg-rose-600/35 disabled:opacity-50 transition cursor-pointer"
              )
              .on("click", props.onDeny)
              .children("DENY REQUEST"),
            h.button
              .attr("type", "button")
              .class(
                props.editMode
                  ? "rounded border border-cyan-500/60 bg-cyan-500/20 px-4 py-2 font-mono text-xs font-bold text-cyan-200 hover:bg-cyan-500/30 transition cursor-pointer"
                  : "rounded border border-zinc-700 bg-zinc-950 px-4 py-2 font-mono text-xs font-semibold text-zinc-300 hover:border-cyan-500/50 hover:text-cyan-200 transition cursor-pointer"
              )
              .on("click", props.onToggleEditMode)
              .children(props.editMode ? "HIDE EDITOR" : "EDIT & APPROVE...")
          ),

          // Expandable Edit & Approve panel
          props.editMode
            ? h.div.class("mt-3 space-y-4 rounded-lg border border-cyan-500/30 bg-zinc-950/80 p-4").children(
                h.div.class("space-y-1.5").children(
                  h.div.class("flex items-center justify-between").children(
                    h.label
                      .attr("for", "edit-headers-json")
                      .class("font-mono text-[11px] font-semibold uppercase tracking-wider text-cyan-300")
                      .children("Edited Headers (JSON object)"),
                    headersValidation && !headersValidation.ok
                      ? h.span.class("font-mono text-[11px] text-rose-400").children("INVALID JSON")
                      : h.span.class("font-mono text-[11px] text-emerald-400").children("VALID JSON")
                  ),
                  h.textarea
                    .attr("id", "edit-headers-json")
                    .attr("rows", "6")
                    .attr("spellcheck", "false")
                    .class(
                      headersValidation && !headersValidation.ok
                        ? "w-full rounded border border-rose-500/60 bg-zinc-900 p-3 font-mono text-xs text-zinc-100 focus:outline-none"
                        : "w-full rounded border border-zinc-700 bg-zinc-900 p-3 font-mono text-xs text-zinc-100 focus:border-cyan-500/60 focus:outline-none"
                    )
                    .value(props.editedHeadersText)
                    .on("input", ({ value }) => props.onEditedHeadersChange(value)),
                  headersValidation && !headersValidation.ok
                    ? h.div.class("font-mono text-xs text-rose-400").children(headersValidation.error)
                    : null
                ),

                h.div.class("space-y-1.5").children(
                  h.label
                    .attr("for", "edit-body-text")
                    .class("block font-mono text-[11px] font-semibold uppercase tracking-wider text-cyan-300")
                    .children("Edited Body"),
                  h.textarea
                    .attr("id", "edit-body-text")
                    .attr("rows", "8")
                    .attr("spellcheck", "false")
                    .class(
                      "w-full rounded border border-zinc-700 bg-zinc-900 p-3 font-mono text-xs text-zinc-100 focus:border-cyan-500/60 focus:outline-none"
                    )
                    .value(props.editedBodyText)
                    .on("input", ({ value }) => props.onEditedBodyChange(value))
                ),

                h.div.class("flex items-center justify-end gap-2").children(
                  h.button
                    .attr("type", "button")
                    .attr("disabled", props.submitting || !editValid ? "true" : undefined)
                    .class(
                      "rounded border border-cyan-500/60 bg-cyan-500/20 px-4 py-2 font-mono text-xs font-bold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-40 disabled:cursor-not-allowed transition cursor-pointer"
                    )
                    .on("click", props.onEditApprove)
                    .children(props.submitting ? "APPLYING..." : "APPLY EDITS & APPROVE")
                )
              )
            : null
        )
      : null,

    // Headers Inspector
    h.section.class("rounded-lg border border-zinc-800 bg-zinc-900/60 overflow-hidden").children(
      h.div.class("flex items-center justify-between border-b border-zinc-800 bg-zinc-950/70 px-4 py-2.5").children(
        h.h3.class("font-mono text-xs font-semibold uppercase tracking-wider text-zinc-300").children("SANITIZED REQUEST HEADERS"),
        h.span.class("font-mono text-[11px] text-zinc-500").children(`${headerEntries.length} headers`)
      ),
      headerEntries.length === 0
        ? h.div.class("px-4 py-5 font-mono text-xs text-zinc-500").children("No headers captured.")
        : h.div.class("divide-y divide-zinc-800/70 font-mono text-xs").children(
            headerEntries.map(([k, v]) =>
              h.div.class("grid grid-cols-1 gap-1 px-4 py-2 sm:grid-cols-12 sm:gap-3").children(
                h.div.class("sm:col-span-4 text-zinc-400 break-all").children(k),
                h.div.class("sm:col-span-8 text-zinc-100").children(HighlightedValue(h, v))
              )
            )
          )
    ),

    // Body Preview Inspector
    h.section.class("rounded-lg border border-zinc-800 bg-zinc-900/60 overflow-hidden").children(
      h.div.class("flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 bg-zinc-950/70 px-4 py-2.5").children(
        h.div.class("flex items-center gap-2").children(
          h.h3.class("font-mono text-xs font-semibold uppercase tracking-wider text-zinc-300").children("REQUEST BODY PREVIEW"),
          detail.body_truncated
            ? h.span
                .class("rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10px] font-semibold text-amber-300")
                .children(`TRUNCATED AT ${MAX_BODY_PREVIEW_BYTES.toLocaleString()} BYTES`)
            : null
        ),
        prettyBody && prettyBody.isJson
          ? h.button
              .attr("type", "button")
              .class("font-mono text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer")
              .on("click", props.onToggleRawBody)
              .children(props.rawBodyView ? "PRETTY JSON" : "RAW")
          : null
      ),
      detail.body_truncated
        ? h.div
            .class("border-b border-amber-500/30 bg-amber-950/25 px-4 py-2 font-mono text-[11px] text-amber-200/90")
            .children(
              "Body preview was truncated by the proxy's 64 KiB buffer cap. Submitting an edited body will replace the outbound payload."
            )
        : null,
      detail.body_preview === null || detail.body_preview.length === 0
        ? h.div.class("px-4 py-6 font-mono text-xs text-zinc-500").children("Empty request body.")
        : h.pre
            .class("max-h-[28rem] overflow-auto p-4 font-mono text-xs leading-relaxed text-zinc-200 whitespace-pre-wrap break-words")
            .children(
              HighlightedValue(
                h,
                prettyBody && !props.rawBodyView ? prettyBody.formatted : detail.body_preview
              )
            )
    )
  );
}
