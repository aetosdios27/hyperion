import type { Html } from "@effect/ui/html";
import {
  MAX_HEADLINE_CHARS,
  UNTRUSTED_AGENT_CONTEXT_LABEL,
  sanitizeAgentText,
  sanitizeUntrustedLine,
} from "../untrusted.ts";
import { HyperionLogo } from "../components/Logo.ts";
import { decodeRequestIntent } from "../decode.ts";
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
  readonly detailsOpen: boolean;
  readonly onNavigate: (href: string) => M;
  readonly onRetry: M;
  readonly onReasonChange: (value: string) => M;
  readonly onToggleEditMode: M;
  readonly onEditedHeadersChange: (value: string) => M;
  readonly onEditedBodyChange: (value: string) => M;
  readonly onToggleRawBody: M;
  readonly onToggleDetails: M;
  readonly onCloseWindow: M;
  readonly onApprove: M;
  readonly onApproveSession: M;
  readonly onDeny: M;
  readonly onEditApprove: M;
}

function KeyHint<M>(h: Html.H<M>, key: string, inverted = false) {
  return h.kbd
    .class(
      inverted
        ? "ml-1.5 inline-flex h-4 min-w-4 items-center justify-center rounded border border-[#0B0C0E]/20 bg-[#0B0C0E]/10 px-1 font-mono text-[10px] font-medium text-[#0B0C0E]/75"
        : "ml-1.5 inline-flex h-4 min-w-4 items-center justify-center rounded border border-[#2A2E37] bg-[#0B0C0E]/60 px-1 font-mono text-[10px] font-normal text-[#8B909A]"
    )
    .children(key);
}

function HighlightedValue<M>(h: Html.H<M>, value: string) {
  const segments = splitGhostTokens(value);
  return h.span.class("break-all").children(
    segments.map((seg) =>
      seg.isGhost
        ? h.span
            .class(
              "mx-0.5 inline-flex items-center rounded border border-[#2E323B] bg-[#1A1D24] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#ECEAE4]"
            )
            .children(seg.text)
        : seg.text
    )
  );
}

function terminalAccent(status: EscalationStatus): {
  readonly dotClass: string;
  readonly textClass: string;
  readonly borderClass: string;
  readonly summary: string;
} {
  switch (status) {
    case "approved":
      return {
        dotClass: "bg-[#22C55E]",
        textClass: "text-[#22C55E]",
        borderClass: "border-[#22C55E]/25 bg-[#22C55E]/[0.06]",
        summary: "Request released to the upstream host.",
      };
    case "edited_and_approved":
      return {
        dotClass: "bg-[#22C55E]",
        textClass: "text-[#22C55E]",
        borderClass: "border-[#22C55E]/25 bg-[#22C55E]/[0.06]",
        summary: "Edited request released to the upstream host.",
      };
    case "denied":
      return {
        dotClass: "bg-[#EF4444]",
        textClass: "text-[#EF4444]",
        borderClass: "border-[#EF4444]/25 bg-[#EF4444]/[0.06]",
        summary: "Request blocked and rejected.",
      };
    case "timed_out":
      return {
        dotClass: "bg-[#EF4444]",
        textClass: "text-[#EF4444]",
        borderClass: "border-[#EF4444]/25 bg-[#EF4444]/[0.06]",
        summary: "TTL expired. Hyperion failed closed and denied this request.",
      };
    case "cancelled":
    case "pending":
      return {
        dotClass: "bg-[#8B909A]",
        textClass: "text-[#ECEAE4]",
        borderClass: "border-[#23262D] bg-[#171A1F]",
        summary: "Request was cancelled before a decision was recorded.",
      };
  }
}

function ErrorCard<M>(
  h: Html.H<M>,
  error: ApiError,
  onRetry: M,
  streamHref: string,
  onNavigate: (href: string) => M
) {
  let heading = "Unable to load request";
  let hint = "Verify that the Hyperion proxy is running and try again.";

  if (error.kind === "missing_token") {
    heading = "Missing capability token";
    hint = "Open the full signed link emitted by Hyperion (including ?token=...).";
  } else if (error.kind === "unauthorized") {
    heading = "Invalid or expired link";
    hint = "Capability tokens are single-use and short-lived.";
  } else if (error.kind === "conflict") {
    heading = "Already resolved";
    hint = "Another decision or timeout already finalized this request.";
  } else if (error.kind === "not_found") {
    heading = "Request not found";
    hint = "This escalation ID does not exist or has expired from memory.";
  }

  return h.div.class("p-5 sm:p-6 space-y-4").children(
    h.div.class("space-y-1.5").children(
      h.div.class("flex items-center gap-2").children(
        h.span.class("h-2 w-2 rounded-full bg-[#EF4444]"),
        h.h1.class("text-base font-semibold text-[#ECEAE4]").children(heading)
      ),
      h.p.class("font-mono text-xs text-[#EF4444]/90 break-words").children(error.message),
      h.p.class("text-xs text-[#8B909A] leading-relaxed").children(hint)
    ),
    h.div.class("flex flex-wrap items-center gap-2 pt-1").children(
      error.kind === "network"
        ? h.button
            .attr("type", "button")
            .class(
              "rounded-lg border border-[#23262D] bg-[#171A1F] px-3.5 py-2 text-xs font-medium text-[#ECEAE4] hover:border-[#363A45] transition cursor-pointer"
            )
            .on("click", onRetry)
            .children("Retry")
        : null,
      h.a
        .attr("href", streamHref)
        .class(
          "rounded-lg border border-[#23262D] px-3.5 py-2 text-xs text-[#8B909A] hover:text-[#ECEAE4] hover:border-[#363A45] transition"
        )
        .on("click", () => onNavigate(streamHref), { preventDefault: true })
        .children("Back to stream")
    )
  );
}

export function EscalationDetailView<M>(h: Html.H<M>, props: EscalationDetailViewProps<M>) {
  const streamHref = buildStreamHref(props.mock);
  const detail = props.detail;

  const totalTtlMs = detail ? Math.max(1_000, detail.expires_at_ms - detail.created_at_ms) : 1_000;
  const remainingMs = detail ? Math.max(0, detail.expires_at_ms - props.nowMs) : 0;
  const ttlPct = detail ? Math.max(0, Math.min(100, Math.round((remainingMs / totalTtlMs) * 100))) : 0;
  const isPending = detail !== null && detail.status === "pending";
  const expired = isPending && remainingMs <= 0;
  const paused = isPending && !expired;

  return h.div
    .class(
      "min-h-screen bg-[#0B0C0E] text-[#ECEAE4] flex flex-col items-center justify-start sm:justify-center px-3 py-4 sm:px-6 sm:py-8"
    )
    .children(
      h.main
        .class(
          "w-full max-w-lg rounded-xl border border-[#23262D] bg-[#121417] overflow-hidden shadow-2xl shadow-black/40"
        )
        .children(
          // Hairline TTL countdown bar (amber while pending, red if expired)
          isPending
            ? h.div.class("h-[2px] w-full bg-[#1C1F26]").children(
                h.div
                  .class(
                    expired
                      ? "h-full bg-[#EF4444] transition-all duration-500"
                      : "h-full bg-[#F59E0B] transition-all duration-500"
                  )
                  .style({ width: `${ttlPct}%` })
              )
            : null,

          // Minimal Card Top Bar
          h.header
            .class(
              "flex items-center justify-between gap-3 border-b border-[#23262D] px-5 py-3.5"
            )
            .children(
              h.div.class("flex items-center gap-2.5 min-w-0").children(
                HyperionLogo(h, { size: 18, paused }),
                h.span
                  .class("text-sm font-medium tracking-tight text-[#ECEAE4]")
                  .children("hyperion"),
                props.mock
                  ? h.span
                      .class(
                        "rounded border border-[#23262D] bg-[#171A1F] px-1.5 py-0.5 font-mono text-[10px] text-[#8B909A]"
                      )
                      .children("demo")
                  : null
              ),
              detail
                ? isPending
                  ? h.div
                      .class(
                        expired
                          ? "font-mono text-xs tabular-nums text-[#EF4444]"
                          : "font-mono text-xs tabular-nums text-[#F59E0B]"
                      )
                      .children(expired ? "Expired" : `${formatRemainingMs(remainingMs)} left`)
                  : h.span
                      .class("font-mono text-xs text-[#8B909A]")
                      .children(statusLabel(detail.status))
                : h.span.class("font-mono text-[11px] text-[#8B909A] truncate").children(props.id)
            ),

          // Card Body
          props.loading && !detail
            ? h.div
                .class("px-5 py-10 text-center text-xs text-[#8B909A]")
                .children("Loading frozen request…")
            : props.error && !detail
              ? ErrorCard(h, props.error, props.onRetry, streamHref, props.onNavigate)
              : detail
                ? renderCardContent(h, props, detail, expired)
                : null
        ),

      // Quiet footer outside the card
      h.footer
        .class(
          "mt-3 flex w-full max-w-lg items-center justify-between px-1 text-[11px] text-[#8B909A]"
        )
        .children(
          h.a
            .attr("href", streamHref)
            .class("hover:text-[#ECEAE4] transition")
            .on("click", () => props.onNavigate(streamHref), { preventDefault: true })
            .children("← Command stream"),
          h.span.class("font-mono text-[#4A4D55] truncate max-w-[220px]").children(props.id)
        )
    );
}

function renderCardContent<M>(
  h: Html.H<M>,
  props: EscalationDetailViewProps<M>,
  detail: EscalationDetail,
  expired: boolean
) {
  const terminal = isTerminalStatus(detail.status);
  const canDecide = !terminal && !expired;
  const isTofu = detail.rule_id === "tofu-secret-host-pin" && detail.ghost_placeholders.length > 0;
  const intent =
    isTofu
      ? {
          headline: `Send ${detail.ghost_placeholders
            .map((p) => p.replace(/^HYP_GHOST_/, ""))
            .join(", ")} to ${detail.host.replace(/:\d+$/, "").replace(/^www\./, "")} for the first time?`,
          detailLine: "Approving pins this secret to this host for the rest of the session.",
        }
      : decodeRequestIntent(detail);
  // Lifted from the agent's request body: sanitized, capped, and labeled as untrusted.
  const agentDetail =
    !isTofu && intent.detailLine ? sanitizeAgentText(intent.detailLine) : null;
  const headerEntries = Object.entries(detail.headers);
  const prettyBody = detail.body_preview !== null ? tryPrettyJson(detail.body_preview) : null;
  const headersValidation = props.editMode ? validateHeadersJson(props.editedHeadersText) : null;
  const editValid = headersValidation === null || headersValidation.ok;

  const hasBody = detail.body_preview !== null && detail.body_preview.length > 0;
  const detailsMeta = [
    `${headerEntries.length} ${headerEntries.length === 1 ? "header" : "headers"}`,
    hasBody ? (prettyBody?.isJson ? "JSON body" : "body") : "no body",
  ].join(" · ");

  return h.div.class("divide-y divide-[#23262D]").children(
    // Hero + Facts + Primary Actions (or Terminal Confirmation)
    h.section.class("p-5 space-y-4").children(
      // Hero
      h.div.class("space-y-1.5").children(
        h.h1
          .class("text-lg sm:text-[21px] font-semibold tracking-tight text-[#ECEAE4] leading-snug")
          .children(sanitizeUntrustedLine(intent.headline, MAX_HEADLINE_CHARS)),
        intent.detailLine && isTofu
          ? h.p.class("text-sm text-[#8B909A] leading-snug break-words").children(intent.detailLine)
          : null,
        agentDetail !== null
          ? h.p
              .class("text-sm text-[#8B909A] leading-snug break-words")
              .children(
                h.span
                  .class(
                    "mr-1.5 rounded border border-[#23262D] px-1 py-px font-mono text-[10px] uppercase tracking-wide text-[#8B909A]"
                  )
                  .children(UNTRUSTED_AGENT_CONTEXT_LABEL),
                agentDetail
              )
          : null,
        h.div
          .class("pt-1 font-mono text-xs text-[#8B909A] break-all")
          .children(
            h.span.class("text-[#ECEAE4] font-medium mr-1.5").children(detail.method),
            `${detail.host}${detail.path}`
          )
      ),

      // Compact Fact Strip (rule + ghost credentials)
      detail.rule_id || detail.ghost_placeholders.length > 0
        ? h.div.class("flex flex-wrap items-center gap-1.5 pt-0.5").children(
            detail.rule_id
              ? h.span
                  .attr("title", detail.rule_description ?? detail.rule_id)
                  .class(
                    "inline-flex items-center gap-1.5 rounded-md border border-[#23262D] bg-[#171A1F] px-2 py-1 font-mono text-[11px] text-[#8B909A]"
                  )
                  .children(
                    h.span.class("text-[#4A4D55]").children("rule"),
                    h.span.class("text-[#ECEAE4]").children(detail.rule_id)
                  )
              : null,
            ...detail.ghost_placeholders.map((tok) =>
              h.span
                .class(
                  "inline-flex items-center rounded-md border border-[#23262D] bg-[#171A1F] px-2 py-1 font-mono text-[11px] text-[#ECEAE4]"
                )
                .children(tok)
            )
          )
        : null,

      // Submit Error Banner
      props.submitError
        ? h.div
            .class(
              "rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/[0.08] px-3.5 py-2.5 space-y-0.5"
            )
            .children(
              h.div
                .class("text-xs font-medium text-[#EF4444]")
                .children(
                  props.submitError.status
                    ? `Decision rejected (HTTP ${props.submitError.status})`
                    : "Decision failed"
                ),
              h.div
                .class("font-mono text-[11px] text-[#ECEAE4]/85 break-words")
                .children(props.submitError.message)
            )
        : null,

      // Primary Actions (when pending) OR Terminal Confirmation Card
      canDecide
        ? renderDecisionControls(h, props, headersValidation, editValid)
        : renderTerminalCard(h, detail, expired, props.onCloseWindow)
    ),

    // Collapsible Request Details
    h.section.class("bg-[#101215]").children(
      h.button
        .attr("type", "button")
        .attr("aria-expanded", props.detailsOpen ? "true" : "false")
        .class(
          "flex w-full items-center justify-between gap-2 px-5 py-3 text-left hover:bg-[#171A1F]/60 transition cursor-pointer"
        )
        .on("click", props.onToggleDetails)
        .children(
          h.div.class("flex items-center gap-2 min-w-0").children(
            h.span
              .class("font-mono text-[11px] text-[#8B909A]")
              .children(props.detailsOpen ? "▾" : "▸"),
            h.span.class("text-xs font-medium text-[#ECEAE4]").children("Request details"),
            h.span.class("font-mono text-[11px] text-[#8B909A]").children(detailsMeta)
          ),
          detail.body_truncated
            ? h.span
                .class("font-mono text-[10px] text-[#F59E0B]")
                .children("truncated")
            : null
        ),

      props.detailsOpen
        ? h.div.class("border-t border-[#23262D] px-5 py-4 space-y-4").children(
            // Sanitized Headers
            h.div.class("space-y-2").children(
              h.div.class("flex items-center justify-between").children(
                h.h2.class("text-xs font-medium text-[#8B909A]").children("Sanitized headers"),
                h.span
                  .class("font-mono text-[11px] text-[#4A4D55]")
                  .children(`${headerEntries.length}`)
              ),
              headerEntries.length === 0
                ? h.div.class("font-mono text-xs text-[#4A4D55]").children("No headers captured.")
                : h.div
                    .class(
                      "rounded-lg border border-[#23262D] bg-[#0B0C0E] divide-y divide-[#23262D]/70 font-mono text-[11px]"
                    )
                    .children(
                      headerEntries.map(([k, v]) =>
                        h.div.class("px-3 py-2 space-y-0.5 sm:grid sm:grid-cols-12 sm:gap-2 sm:space-y-0").children(
                          h.div.class("sm:col-span-4 text-[#8B909A] break-all").children(k),
                          h.div.class("sm:col-span-8 text-[#ECEAE4]").children(HighlightedValue(h, v))
                        )
                      )
                    )
            ),

            // Body Preview
            h.div.class("space-y-2").children(
              h.div.class("flex items-center justify-between gap-2").children(
                h.h2.class("text-xs font-medium text-[#8B909A]").children("Body preview"),
                prettyBody && prettyBody.isJson
                  ? h.button
                      .attr("type", "button")
                      .class(
                        "font-mono text-[11px] text-[#8B909A] hover:text-[#ECEAE4] transition cursor-pointer"
                      )
                      .on("click", props.onToggleRawBody)
                      .children(props.rawBodyView ? "Pretty" : "Raw")
                  : null
              ),
              detail.body_truncated
                ? h.div
                    .class(
                      "rounded-md border border-[#F59E0B]/25 bg-[#F59E0B]/[0.06] px-3 py-2 text-[11px] text-[#ECEAE4]/85"
                    )
                    .children(
                      `Preview truncated at ${MAX_BODY_PREVIEW_BYTES.toLocaleString()} bytes. Submitting an edited body will replace the outbound payload.`
                    )
                : null,
              !hasBody
                ? h.div.class("font-mono text-xs text-[#4A4D55]").children("Empty request body.")
                : h.pre
                    .class(
                      "max-h-72 overflow-auto rounded-lg border border-[#23262D] bg-[#0B0C0E] p-3 font-mono text-[11px] leading-relaxed text-[#ECEAE4]/90 whitespace-pre-wrap break-words"
                    )
                    .children(
                      HighlightedValue(
                        h,
                        prettyBody && !props.rawBodyView ? prettyBody.formatted : (detail.body_preview ?? "")
                      )
                    )
            )
          )
        : null
    )
  );
}

function renderDecisionControls<M>(
  h: Html.H<M>,
  props: EscalationDetailViewProps<M>,
  headersValidation: ReturnType<typeof validateHeadersJson> | null,
  editValid: boolean
) {
  const destructive = props.detail?.destructive === true;
  return h.div.class("space-y-3 pt-1").children(
    // Primary action row
    h.div.class("flex flex-wrap items-center gap-2").children(
      h.button
        .attr("type", "button")
        .attr("disabled", props.submitting ? "true" : undefined)
        .class(
          "flex-1 min-w-[120px] inline-flex items-center justify-center rounded-lg bg-[#ECEAE4] px-4 py-2.5 text-sm font-medium text-[#0B0C0E] hover:bg-white disabled:opacity-50 transition cursor-pointer"
        )
        .on("click", props.onApprove)
        .children(
          props.submitting ? "Submitting…" : "Approve",
          !props.submitting ? KeyHint(h, destructive ? "Shift+A" : "a", true) : null
        ),
      h.button
        .attr("type", "button")
        .attr("disabled", props.submitting ? "true" : undefined)
        .class(
          "flex-1 min-w-[104px] inline-flex items-center justify-center rounded-lg border border-[#23262D] bg-[#171A1F] px-4 py-2.5 text-sm font-medium text-[#ECEAE4] hover:border-[#EF4444]/50 hover:text-[#EF4444] disabled:opacity-50 transition cursor-pointer"
        )
        .on("click", props.onDeny)
        .children("Deny", KeyHint(h, "d")),
      h.button
        .attr("type", "button")
        .attr("aria-expanded", props.editMode ? "true" : "false")
        .class(
          props.editMode
            ? "inline-flex items-center justify-center rounded-lg border border-[#F59E0B]/45 bg-[#171A1F] px-3.5 py-2.5 text-sm font-medium text-[#ECEAE4] transition cursor-pointer"
            : "inline-flex items-center justify-center rounded-lg border border-[#23262D] bg-transparent px-3.5 py-2.5 text-sm font-medium text-[#8B909A] hover:border-[#363A45] hover:text-[#ECEAE4] transition cursor-pointer"
        )
        .on("click", props.onToggleEditMode)
        .children(props.editMode ? "Hide" : "Edit", KeyHint(h, "e"))
    ),

    // Quiet secondary session-scoped approval action
    destructive
      ? null
      : h.div.class("flex items-center").children(
            h.button
              .attr("type", "button")
              .attr("disabled", props.submitting ? "true" : undefined)
              .class(
                "w-full inline-flex items-center justify-center rounded-lg border border-[#23262D] bg-transparent px-3.5 py-2 text-xs font-medium text-[#8B909A] hover:border-[#363A45] hover:bg-[#171A1F] hover:text-[#ECEAE4] disabled:opacity-50 transition cursor-pointer"
              )
              .on("click", props.onApproveSession)
              .children("Allow for session", KeyHint(h, "s"))
        ),

    // Expandable Edit & Reason panel
    props.editMode
      ? h.div
          .class("rounded-lg border border-[#23262D] bg-[#0B0C0E] p-3.5 space-y-3")
          .children(
            h.div.class("space-y-1").children(
              h.label
                .attr("for", "decision-reason")
                .class("block text-xs text-[#8B909A]")
                .children("Reason (optional)"),
              h.input
                .attr("id", "decision-reason")
                .attr("type", "text")
                .attr("placeholder", "e.g. Verified invoice amount")
                .class(
                  "w-full rounded-md border border-[#23262D] bg-[#121417] px-3 py-2 text-xs text-[#ECEAE4] placeholder:text-[#4A4D55] focus:border-[#F59E0B]/50 focus:outline-none"
                )
                .value(props.reason)
                .on("input", ({ value }) => props.onReasonChange(value))
            ),

            h.div.class("space-y-1").children(
              h.div.class("flex items-center justify-between").children(
                h.label
                  .attr("for", "edit-headers-json")
                  .class("text-xs text-[#8B909A]")
                  .children("Headers (JSON)"),
                headersValidation && !headersValidation.ok
                  ? h.span.class("font-mono text-[11px] text-[#EF4444]").children("Invalid JSON")
                  : h.span.class("font-mono text-[11px] text-[#8B909A]").children("Valid JSON")
              ),
              h.textarea
                .attr("id", "edit-headers-json")
                .attr("rows", "5")
                .attr("spellcheck", "false")
                .class(
                  headersValidation && !headersValidation.ok
                    ? "w-full rounded-md border border-[#EF4444]/60 bg-[#121417] p-2.5 font-mono text-[11px] text-[#ECEAE4] focus:outline-none"
                    : "w-full rounded-md border border-[#23262D] bg-[#121417] p-2.5 font-mono text-[11px] text-[#ECEAE4] focus:border-[#F59E0B]/50 focus:outline-none"
                )
                .value(props.editedHeadersText)
                .on("input", ({ value }) => props.onEditedHeadersChange(value)),
              headersValidation && !headersValidation.ok
                ? h.div.class("font-mono text-[11px] text-[#EF4444]").children(headersValidation.error)
                : null
            ),

            h.div.class("space-y-1").children(
              h.label
                .attr("for", "edit-body-text")
                .class("block text-xs text-[#8B909A]")
                .children("Body"),
              h.textarea
                .attr("id", "edit-body-text")
                .attr("rows", "6")
                .attr("spellcheck", "false")
                .class(
                  "w-full rounded-md border border-[#23262D] bg-[#121417] p-2.5 font-mono text-[11px] text-[#ECEAE4] focus:border-[#F59E0B]/50 focus:outline-none"
                )
                .value(props.editedBodyText)
                .on("input", ({ value }) => props.onEditedBodyChange(value))
            ),

            h.div.class("flex items-center justify-end gap-2 pt-1").children(
              h.button
                .attr("type", "button")
                .attr("disabled", props.submitting || !editValid ? "true" : undefined)
                .class(
                  "rounded-lg bg-[#ECEAE4] px-3.5 py-2 text-xs font-medium text-[#0B0C0E] hover:bg-white disabled:opacity-40 disabled:cursor-not-allowed transition cursor-pointer"
                )
                .on("click", props.onEditApprove)
                .children(props.submitting ? "Applying…" : "Apply edits & approve")
            )
          )
      : null
  );
}

function renderTerminalCard<M>(
  h: Html.H<M>,
  detail: EscalationDetail,
  expired: boolean,
  onCloseWindow: M
) {
  const effectiveStatus: EscalationStatus =
    expired && detail.status === "pending" ? "timed_out" : detail.status;
  const accent = terminalAccent(effectiveStatus);

  return h.div
    .class(`rounded-lg border p-4 space-y-3 ${accent.borderClass}`)
    .children(
      h.div.class("flex items-center justify-between gap-2").children(
        h.div.class("flex items-center gap-2").children(
          h.span.class(`h-2 w-2 rounded-full ${accent.dotClass}`),
          h.span.class(`text-sm font-semibold ${accent.textClass}`).children(statusLabel(effectiveStatus))
        ),
        detail.decided_at_ms
          ? h.span
              .class("font-mono text-[11px] text-[#8B909A]")
              .children(formatDateTime(detail.decided_at_ms))
          : null
      ),
      h.p.class("text-xs text-[#ECEAE4]/85 leading-relaxed").children(accent.summary),
      detail.decision_reason
        ? h.p
            .class("font-mono text-[11px] text-[#8B909A]")
            .children(`Reason: ${detail.decision_reason}`)
        : null,
      h.div.class("flex items-center justify-between gap-2 pt-1").children(
        h.button
          .attr("type", "button")
          .class(
            "inline-flex items-center rounded-md border border-[#23262D] bg-[#121417] px-3 py-1.5 text-xs font-medium text-[#ECEAE4] hover:border-[#363A45] transition cursor-pointer"
          )
          .on("click", onCloseWindow)
          .children("Close window", KeyHint(h, "Esc")),
        h.span.class("text-[11px] text-[#8B909A]").children("You can close this tab")
      )
    );
}
