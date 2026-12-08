import type { Html } from "@effect/ui/html";
import {
  MAX_HEADLINE_CHARS,
  UNTRUSTED_AGENT_CONTEXT_LABEL,
  sanitizeAgentText,
  sanitizeUntrustedLine,
} from "../untrusted.ts";
import { HyperionLogo, HyperionWordmark } from "../components/Logo.ts";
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

function KeyHint<M>(h: Html.H<M>, key: string) {
  return h.kbd.class("kbd").children(key);
}

function HighlightedValue<M>(h: Html.H<M>, value: string) {
  const segments = splitGhostTokens(value);
  return h.span.class("break-all").children(
    segments.map((seg) =>
      seg.isGhost
        ? h.span.class("tag tag-ghost mx-0.5 py-px text-[11px]").children(seg.text)
        : seg.text
    )
  );
}

type Tone = "violet" | "red" | "neutral";

function terminalAccent(status: EscalationStatus): {
  readonly tone: Tone;
  readonly summary: string;
} {
  switch (status) {
    case "approved":
      return { tone: "violet", summary: "Request released to the upstream host." };
    case "edited_and_approved":
      return { tone: "violet", summary: "Edited request released to the upstream host." };
    case "denied":
      return { tone: "red", summary: "Request blocked and rejected." };
    case "timed_out":
      return { tone: "red", summary: "TTL expired. Hyperion failed closed and denied this request." };
    case "cancelled":
    case "pending":
      return { tone: "neutral", summary: "Request was cancelled before a decision was recorded." };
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

  return h.div.class("space-y-5 p-6 sm:p-7").children(
    h.div.class("space-y-2.5").children(
      h.p
        .class("flex items-center gap-2 font-mono text-[11px] tracking-[0.08em] uppercase text-red")
        .children(h.span.class("frozen-square"), "error"),
      h.h1.class("text-[22px] leading-tight font-semibold tracking-[-0.02em] text-fg").children(heading),
      h.p.class("font-mono text-[12px] break-words text-red").children(error.message),
      h.p.class("text-[13px] leading-relaxed text-muted").children(hint)
    ),
    h.div.class("flex flex-wrap items-center gap-2").children(
      error.kind === "network"
        ? h.button
            .attr("type", "button")
            .class("btn btn-quiet h-9 px-3.5")
            .on("click", onRetry)
            .children("retry")
        : null,
      h.a
        .attr("href", streamHref)
        .class("btn btn-quiet h-9 px-3.5")
        .on("click", () => onNavigate(streamHref), { preventDefault: true })
        .children("← command stream")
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

  const telemetryTop = !detail
    ? props.loading
      ? "loading…"
      : "escalation"
    : paused
      ? "frozen · awaiting you"
      : expired
        ? "expired · denied"
        : statusLabel(detail.status).toLowerCase();

  const frameClass = paused
    ? "reticle frozen"
    : "reticle frozen-expired";

  return h.div.class("flex min-h-screen flex-col bg-bg text-fg").children(
    // Top bar: same instrument as the command stream.
    h.header.class("glass sticky top-0 z-20 border-b border-border").children(
      h.div.attr("aria-hidden", "true").class("scan-rail"),
      h.div.class("wrap flex h-16 items-center justify-between gap-4").children(
        h.div.class("flex min-w-0 items-center gap-5").children(
          h.div.class("flex items-center gap-2.5").children(
            HyperionLogo(h, { size: 18, paused }),
            h.span.class("hidden sm:inline-flex").children(HyperionWordmark(h, 19))
          ),
          h.div
            .attr("role", "status")
            .class(
              "hidden h-8 min-w-0 flex-col justify-center gap-[5px] border-l border-border pl-4 font-mono text-[10.5px] leading-none tracking-[0.08em] uppercase sm:flex"
            )
            .children(
              h.span
                .class(paused ? "flex items-center gap-1.5 text-red" : "flex items-center gap-1.5 text-soft")
                .children(
                  paused
                    ? h.span.attr("aria-hidden", "true").class("frozen-square h-[6px] w-[6px]")
                    : h.span.attr("aria-hidden", "true").class("live-dot").attr("data-tone", "idle"),
                  telemetryTop
                ),
              h.span
                .class("truncate text-muted")
                .children(props.mock ? `demo · ${props.id}` : props.id)
            )
        ),
        h.a
          .attr("href", streamHref)
          .class("btn btn-quiet h-9 shrink-0 px-3")
          .on("click", () => props.onNavigate(streamHref), { preventDefault: true })
          .children("← command stream")
      )
    ),

    h.div.class("wrap flex flex-1 justify-center py-8 sm:py-14").children(
      h.main.class(`w-full max-w-[680px] self-start ${frameClass}`).children(
        // TTL rail: crimson while frozen.
        isPending
          ? h.div.class("ttl-track").children(
              h.div.class("ttl-fill").style({ width: `${ttlPct}%` })
            )
          : null,

        props.loading && !detail
          ? h.div
              .class("px-6 py-14 text-center font-mono text-[12px] text-muted")
              .children("loading frozen request…")
          : props.error && !detail
            ? ErrorCard(h, props.error, props.onRetry, streamHref, props.onNavigate)
            : detail
              ? renderCardContent(h, props, detail, expired, remainingMs)
              : null
      )
    )
  );
}

function renderCardContent<M>(
  h: Html.H<M>,
  props: EscalationDetailViewProps<M>,
  detail: EscalationDetail,
  expired: boolean,
  remainingMs: number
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
  const destructive = detail.destructive === true;

  const hasBody = detail.body_preview !== null && detail.body_preview.length > 0;
  const detailsMeta = [
    `${headerEntries.length} ${headerEntries.length === 1 ? "header" : "headers"}`,
    hasBody ? (prettyBody?.isJson ? "JSON body" : "body") : "no body",
  ].join(" · ");

  return h.div.class("divide-y divide-border").children(
    // Status strip: what state this is and how long is left, readable at a glance.
    canDecide
      ? h.div.class("flex items-center justify-between gap-4 px-6 py-4 sm:px-7").children(
          h.p
            .class("flex items-center gap-2.5 font-mono text-[11px] tracking-[0.08em] uppercase text-red")
            .children(
              h.span.attr("aria-hidden", "true").class("frozen-square"),
              destructive ? "frozen · destructive request" : "frozen · awaiting your decision"
            ),
          h.p
            .attr("aria-label", "Time left before Hyperion denies this request")
            .class("flex items-baseline gap-1.5 font-mono tabular-nums")
            .children(
              h.span
                .class("text-[22px] leading-none font-medium tracking-[-0.02em] text-red")
                .children(formatRemainingMs(remainingMs)),
              h.span.class("text-[11px] tracking-[0.08em] uppercase text-muted").children("left")
            )
        )
      : null,

    // Hero + Facts + Primary Actions (or Terminal Confirmation)
    h.section.class("space-y-5 px-6 py-6 sm:px-7").children(
      h.div.class("space-y-3").children(
        h.h1
          .class("text-[22px] leading-[1.25] font-semibold tracking-[-0.02em] text-fg sm:text-[26px]")
          .children(sanitizeUntrustedLine(intent.headline, MAX_HEADLINE_CHARS)),
        intent.detailLine && isTofu
          ? h.p.class("text-[14px] leading-snug break-words text-soft").children(intent.detailLine)
          : null,
        agentDetail !== null
          ? h.p
              .class("text-[14px] leading-snug break-words text-soft")
              .children(
                h.span
                  .class(
                    "mr-2 border border-border-strong px-1.5 py-px align-[1px] font-mono text-[10px] tracking-[0.08em] uppercase text-muted"
                  )
                  .children(UNTRUSTED_AGENT_CONTEXT_LABEL),
                agentDetail
              )
          : null,
        h.div.class("flex min-w-0 items-start gap-2.5 pt-1").children(
          h.span
            .class(destructive ? "tag tag-red-solid shrink-0" : "tag shrink-0 text-fg")
            .children(detail.method),
          h.span
            .class("min-w-0 pt-[3px] font-mono text-[12.5px] leading-snug break-all text-soft")
            .children(`${detail.host}${detail.path}`)
        )
      ),

      // Fact strip (rule + ghost credentials)
      detail.rule_id || detail.ghost_placeholders.length > 0
        ? h.div.class("flex flex-wrap items-center gap-1.5").children(
            detail.rule_id
              ? h.span
                  .attr("title", detail.rule_description ?? detail.rule_id)
                  .class("tag text-fg")
                  .children(h.span.class("text-quiet").children("rule"), detail.rule_id)
              : null,
            ...detail.ghost_placeholders.map((tok) =>
              h.span.class("tag tag-ghost").children(tok)
            )
          )
        : null,

      // Submit Error Banner
      props.submitError
        ? h.div
            .attr("role", "alert")
            .class("space-y-1 border border-red-line bg-red-wash px-4 py-3")
            .children(
              h.div
                .class("font-mono text-[11px] tracking-[0.08em] uppercase text-red")
                .children(
                  props.submitError.status
                    ? `Decision rejected (HTTP ${props.submitError.status})`
                    : "Decision failed"
                ),
              h.div
                .class("font-mono text-[12px] break-words text-soft")
                .children(props.submitError.message)
            )
        : null,

      canDecide
        ? renderDecisionControls(h, props, headersValidation, editValid)
        : renderTerminalCard(h, detail, expired, props.onCloseWindow)
    ),

    // Collapsible Request Details
    h.section.children(
      h.button
        .attr("type", "button")
        .attr("aria-expanded", props.detailsOpen ? "true" : "false")
        .class(
          "flex w-full cursor-pointer items-center justify-between gap-2 px-6 py-4 text-left transition-colors hover:bg-white/[0.02] sm:px-7"
        )
        .on("click", props.onToggleDetails)
        .children(
          h.div.class("flex min-w-0 items-center gap-3").children(
            h.span
              .attr("aria-hidden", "true")
              .class("w-3 font-mono text-[11px] text-muted")
              .children(props.detailsOpen ? "−" : "+"),
            h.span.class("eyebrow text-soft").children("request details"),
            h.span.class("font-mono text-[11px] text-muted").children(detailsMeta)
          ),
          detail.body_truncated
            ? h.span.class("tag py-px text-[10.5px] text-soft").children("truncated")
            : null
        ),

      props.detailsOpen
        ? h.div.class("space-y-5 border-t border-border px-6 py-5 sm:px-7").children(
            // Sanitized Headers
            h.div.class("space-y-2").children(
              h.div.class("flex items-center justify-between").children(
                h.h2.class("eyebrow").children("sanitized headers"),
                h.span.class("font-mono text-[11px] text-quiet").children(`${headerEntries.length}`)
              ),
              headerEntries.length === 0
                ? h.div.class("font-mono text-[12px] text-quiet").children("No headers captured.")
                : h.div
                    .class("divide-y divide-border border border-border bg-bg font-mono text-[11.5px]")
                    .children(
                      headerEntries.map(([k, v]) =>
                        h.div.class("space-y-0.5 px-3 py-2 sm:grid sm:grid-cols-12 sm:gap-3 sm:space-y-0").children(
                          h.div.class("break-all text-muted sm:col-span-4").children(k),
                          h.div.class("text-fg sm:col-span-8").children(HighlightedValue(h, v))
                        )
                      )
                    )
            ),

            // Body Preview
            h.div.class("space-y-2").children(
              h.div.class("flex items-center justify-between gap-2").children(
                h.h2.class("eyebrow").children("body preview"),
                prettyBody && prettyBody.isJson
                  ? h.button
                      .attr("type", "button")
                      .class("cursor-pointer font-mono text-[11px] text-muted transition-colors hover:text-fg")
                      .on("click", props.onToggleRawBody)
                      .children(props.rawBodyView ? "pretty" : "raw")
                  : null
              ),
              detail.body_truncated
                ? h.div
                    .class("border border-border-strong px-3 py-2 font-mono text-[11px] text-soft")
                    .children(
                      `Preview truncated at ${MAX_BODY_PREVIEW_BYTES.toLocaleString()} bytes. Submitting an edited body will replace the outbound payload.`
                    )
                : null,
              !hasBody
                ? h.div.class("font-mono text-[12px] text-quiet").children("Empty request body.")
                : h.pre
                    .class(
                      "max-h-72 overflow-auto border border-border bg-bg p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap break-words text-soft"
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
  return h.div.class("space-y-2.5").children(
    // Primary action row
    h.div.class("grid grid-cols-2 gap-2.5 sm:grid-cols-[1fr_1fr_auto]").children(
      h.button
        .attr("type", "button")
        .attr("disabled", props.submitting ? "true" : undefined)
        // A destructive request gets no filled "yes": approve and deny carry equal weight.
        .class(destructive ? "btn btn-cta hud h-12 gap-2 px-3 text-[14px] sm:gap-2.5 sm:px-5" : "btn btn-approve h-12 gap-2 px-3 text-[14px] sm:gap-2.5 sm:px-5")
        .on("click", props.onApprove)
        .children(
          props.submitting ? "submitting…" : "approve",
          !props.submitting ? KeyHint(h, destructive ? "shift+a" : "a") : null
        ),
      h.button
        .attr("type", "button")
        .attr("disabled", props.submitting ? "true" : undefined)
        .class("btn btn-deny h-12 gap-2 px-3 text-[14px] sm:gap-2.5 sm:px-5")
        .on("click", props.onDeny)
        .children("deny", KeyHint(h, "d")),
      h.button
        .attr("type", "button")
        .attr("aria-expanded", props.editMode ? "true" : "false")
        .class("btn btn-quiet col-span-2 h-12 px-5 text-[14px] sm:col-span-1")
        .on("click", props.onToggleEditMode)
        .children(props.editMode ? "hide" : "edit", KeyHint(h, "e"))
    ),

    // Quiet secondary session-scoped approval action
    destructive
      ? h.p
          .class("font-mono text-[11px] text-muted")
          .children("Session approval is disabled for destructive requests. Approving asks you to confirm.")
      : h.button
          .attr("type", "button")
          .attr("disabled", props.submitting ? "true" : undefined)
          .class("btn btn-quiet h-10 w-full px-4 text-[12.5px]")
          .on("click", props.onApproveSession)
          .children("allow for this session", KeyHint(h, "s")),

    // Expandable Edit & Reason panel
    props.editMode
      ? h.div.class("mt-2 space-y-4 border border-border-strong bg-bg p-4").children(
          h.div.class("space-y-1.5").children(
            h.label
              .attr("for", "decision-reason")
              .class("eyebrow block")
              .children("reason (optional)"),
            h.input
              .attr("id", "decision-reason")
              .attr("type", "text")
              .attr("placeholder", "e.g. Verified invoice amount")
              .class("field h-9 bg-surface px-3")
              .value(props.reason)
              .on("input", ({ value }) => props.onReasonChange(value))
          ),

          h.div.class("space-y-1.5").children(
            h.div.class("flex items-center justify-between").children(
              h.label
                .attr("for", "edit-headers-json")
                .class("eyebrow")
                .children("headers (json)"),
              headersValidation && !headersValidation.ok
                ? h.span.class("font-mono text-[11px] text-red").children("invalid json")
                : h.span.class("font-mono text-[11px] text-muted").children("valid json")
            ),
            h.textarea
              .attr("id", "edit-headers-json")
              .attr("rows", "5")
              .attr("spellcheck", "false")
              .attr("aria-invalid", headersValidation && !headersValidation.ok ? "true" : "false")
              .class("field bg-surface p-3 text-[11.5px]")
              .value(props.editedHeadersText)
              .on("input", ({ value }) => props.onEditedHeadersChange(value)),
            headersValidation && !headersValidation.ok
              ? h.div.class("font-mono text-[11px] text-red").children(headersValidation.error)
              : null
          ),

          h.div.class("space-y-1.5").children(
            h.label
              .attr("for", "edit-body-text")
              .class("eyebrow block")
              .children("body"),
            h.textarea
              .attr("id", "edit-body-text")
              .attr("rows", "6")
              .attr("spellcheck", "false")
              .class("field bg-surface p-3 text-[11.5px]")
              .value(props.editedBodyText)
              .on("input", ({ value }) => props.onEditedBodyChange(value))
          ),

          h.div.class("flex items-center justify-end gap-2").children(
            h.button
              .attr("type", "button")
              .attr("disabled", props.submitting || !editValid ? "true" : undefined)
              .class("btn btn-approve h-10 px-4")
              .on("click", props.onEditApprove)
              .children(props.submitting ? "applying…" : "apply edits & approve")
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
  const frame =
    accent.tone === "violet"
      ? "border-violet/50 bg-violet-wash"
      : accent.tone === "red"
        ? "border-red-line bg-red-wash"
        : "border-border-strong bg-bg";
  const ink =
    accent.tone === "violet" ? "text-violet-lit" : accent.tone === "red" ? "text-red" : "text-soft";
  const marker =
    accent.tone === "violet" ? "tick bg-violet-lit" : accent.tone === "red" ? "frozen-square" : "tick";

  return h.div
    .attr("role", "status")
    .class(`space-y-3 border p-5 ${frame}`)
    .children(
      h.div.class("flex items-center justify-between gap-2").children(
        h.div
          .class(`flex items-center gap-2.5 font-mono text-[12px] font-medium tracking-[0.08em] uppercase ${ink}`)
          .children(h.span.class(marker), statusLabel(effectiveStatus)),
        detail.decided_at_ms
          ? h.span.class("font-mono text-[11px] text-muted").children(formatDateTime(detail.decided_at_ms))
          : null
      ),
      h.p.class("text-[14px] leading-relaxed text-fg").children(accent.summary),
      detail.decision_reason
        ? h.p.class("font-mono text-[12px] text-muted").children(`Reason: ${detail.decision_reason}`)
        : null,
      h.div.class("flex items-center justify-between gap-2 pt-1").children(
        h.button
          .attr("type", "button")
          .class("btn btn-quiet h-9 px-3.5")
          .on("click", onCloseWindow)
          .children("close window", KeyHint(h, "Esc")),
        h.span.class("text-[12px] text-muted").children("You can close this tab")
      )
    );
}
