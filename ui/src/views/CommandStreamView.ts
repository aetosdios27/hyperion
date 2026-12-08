import type { Html } from "@effect/ui/html";
import { HyperionLogo, HyperionWordmark } from "../components/Logo.ts";
import { decodeRequestIntent } from "../decode.ts";
import { MAX_HEADLINE_CHARS, sanitizeUntrustedLine } from "../untrusted.ts";
import {
  buildEscalationHref,
  formatRemainingMs,
  formatTimestamp,
  statusLabel,
} from "../format.ts";
import type {
  ApiError,
  AuditAction,
  AuditEvent,
  ConnectionStatus,
  EscalationStatus,
  EscalationSummary,
  HealthResponse,
} from "../types.ts";

export type ActionFilter = "all" | AuditAction;

export interface CommandStreamViewProps<M> {
  readonly mock: boolean;
  readonly connection: ConnectionStatus;
  readonly health: HealthResponse | null;
  readonly loading: boolean;
  readonly error: ApiError | null;
  readonly events: ReadonlyArray<AuditEvent>;
  readonly pendingEscalations: ReadonlyArray<EscalationSummary>;
  readonly laggedSkipped: number;
  readonly actionFilter: ActionFilter;
  readonly searchQuery: string;
  readonly nowMs: number;
  readonly onRefresh: M;
  readonly onDismissLag: M;
  readonly onToggleMock: (nextMock: boolean) => M;
  readonly onFilterChange: (filter: ActionFilter) => M;
  readonly onSearchChange: (value: string) => M;
  readonly onNavigate: (href: string) => M;
}

/** Audit action marker: violet for released, crimson for blocked or held. */
function ActionMark<M>(h: Html.H<M>, action: AuditAction) {
  switch (action) {
    case "allow":
      return h.span
        .class("inline-flex items-center gap-2 text-violet-hi")
        .children(h.span.class("tick bg-violet-hi"), "allow");
    case "deny":
      return h.span
        .class("inline-flex items-center gap-2 text-red")
        .children(h.span.class("tick border border-red bg-transparent"), "deny");
    case "freeze":
      return h.span
        .class("inline-flex items-center gap-2 text-red")
        .children(h.span.class("frozen-square"), "frozen");
  }
}

function escalationStatusClass(status: EscalationStatus): string {
  switch (status) {
    case "pending":
      return "tag tag-red";
    case "approved":
    case "edited_and_approved":
      return "tag tag-ghost";
    case "denied":
    case "timed_out":
      return "tag text-red border-red-line";
    case "cancelled":
      return "tag text-muted";
  }
}

/** DELETE reads as destructive at a glance; everything else is quiet ink. */
function MethodTag<M>(h: Html.H<M>, method: string) {
  return h.span
    .class(method.toUpperCase() === "DELETE" ? "tag tag-red-solid" : "tag text-fg")
    .children(method);
}

function GhostPill<M>(h: Html.H<M>, token: string) {
  return h.span.class("tag tag-ghost").children(token);
}

/** Telemetry block: connection state on top, build and policy underneath. */
function Telemetry<M>(
  h: Html.H<M>,
  connection: ConnectionStatus,
  health: HealthResponse | null
) {
  const version = health ? `v${health.version}` : "v—";
  const live = connection === "connected";
  const label =
    connection === "connected"
      ? "live"
      : connection === "mock"
        ? "demo data"
        : connection === "locked"
          ? "locked"
          : "reconnecting…";
  const bottom =
    connection === "locked" ? "open the dashboard link printed by hyp up" : `${version} · fail-closed`;
  const dot = h.span.attr("aria-hidden", "true").class("live-dot");
  const top = h.span
    .class("flex items-center gap-1.5 text-soft")
    .children(live ? dot : dot.attr("data-tone", "idle"), label);
  return h.div
    .attr("role", "status")
    .class(
      "flex h-8 min-w-0 flex-col justify-center gap-[5px] border-l border-border pl-3 font-mono sm:pl-4 text-[10.5px] leading-none tracking-[0.08em] uppercase"
    )
    .children(top, h.span.class("truncate text-muted").children(bottom));
}

export function CommandStreamView<M>(h: Html.H<M>, props: CommandStreamViewProps<M>) {
  const query = props.searchQuery.trim().toLowerCase();
  const filteredEvents = props.events.filter((ev) => {
    if (props.actionFilter !== "all" && ev.action !== props.actionFilter) {
      return false;
    }
    if (query.length === 0) return true;
    const haystack = [
      ev.method,
      ev.host,
      ev.path,
      ev.rule_id ?? "",
      ev.error ?? "",
      ...ev.ghost_placeholders,
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });

  const activePending = props.pendingEscalations.filter((e) => e.status === "pending");
  const frozenCount = activePending.length;

  return h.div.class("min-h-screen bg-bg text-fg").children(
    // Top bar: the site's cockpit telemetry instrument.
    h.header.class("glass sticky top-0 z-20 border-b border-border").children(
      h.div.attr("aria-hidden", "true").class("scan-rail"),
      h.div.class("wrap flex h-16 items-center justify-between gap-4").children(
        h.div.class("flex min-w-0 items-center gap-3 sm:gap-5").children(
          h.div.class("flex items-center gap-2.5").children(
            HyperionLogo(h, { size: 18, paused: frozenCount > 0 }),
            h.span.class("hidden sm:inline-flex").children(HyperionWordmark(h, 19)),
            h.h1.class("sr-only").children("Hyperion command stream")
          ),
          Telemetry(h, props.connection, props.health)
        ),
        h.div.class("flex shrink-0 items-center gap-2 sm:gap-3").children(
          frozenCount > 0
            ? h.span
                .attr("role", "status")
                .class(
                  "frozen-readout hidden h-9 items-center gap-2.5 px-3 font-mono text-[12px] font-medium tracking-[0.08em] uppercase tabular-nums sm:inline-flex"
                )
                .children(h.span.attr("aria-hidden", "true").class("frozen-square"), `${frozenCount} frozen`)
            : null,
          h.button
            .attr("type", "button")
            .class("btn btn-quiet h-9 px-3")
            .on("click", props.onRefresh)
            .children(props.loading ? "syncing…" : "refresh"),
          h.button
            .attr("type", "button")
            .attr("aria-pressed", props.mock ? "true" : "false")
            .class("btn btn-quiet h-9 px-3")
            .on("click", props.onToggleMock(!props.mock))
            .children(props.mock ? "exit demo" : "demo")
        )
      )
    ),

    h.main.class("wrap space-y-12 pt-10 pb-16").children(
      // Lagged WS warning
      props.laggedSkipped > 0
        ? h.div
            .attr("role", "alert")
            .class(
              "flex flex-wrap items-center justify-between gap-3 border border-border-strong bg-surface px-4 py-3"
            )
            .children(
              h.div.class("flex items-center gap-2.5 font-mono text-[12px] text-soft").children(
                h.span.class("tick bg-soft"),
                `${props.laggedSkipped} real-time event${props.laggedSkipped === 1 ? "" : "s"} skipped by broadcast buffer.`
              ),
              h.div.class("flex items-center gap-2").children(
                h.button
                  .attr("type", "button")
                  .class("btn btn-quiet h-8 px-3 text-[12px]")
                  .on("click", props.onRefresh)
                  .children("resync"),
                h.button
                  .attr("type", "button")
                  .class("btn h-8 px-2 text-[12px] text-muted hover:text-fg")
                  .on("click", props.onDismissLag)
                  .children("dismiss")
              )
            )
        : null,

      // Network / fetch error banner
      props.error
        ? h.div
            .attr("role", "alert")
            .class(
              "flex flex-wrap items-center justify-between gap-3 border border-red-line bg-red-wash px-4 py-3"
            )
            .children(
              h.div.class("min-w-0 space-y-1").children(
                h.div
                  .class("flex items-center gap-2 font-mono text-[11px] tracking-[0.08em] uppercase text-red")
                  .children(h.span.class("frozen-square"), "control plane unreachable"),
                h.div.class("font-mono text-[12px] break-words text-soft").children(props.error.message)
              ),
              h.div.class("flex items-center gap-2").children(
                h.button
                  .attr("type", "button")
                  .class("btn btn-quiet h-8 px-3 text-[12px]")
                  .on("click", props.onRefresh)
                  .children("retry"),
                !props.mock
                  ? h.button
                      .attr("type", "button")
                      .class("btn btn-quiet h-8 px-3 text-[12px]")
                      .on("click", props.onToggleMock(true))
                      .children("try demo")
                  : null
              )
            )
        : null,

      // Frozen requests
      h.section.attr("aria-labelledby", "frozen-title").class("space-y-5").children(
        h.div.class("flex flex-wrap items-end justify-between gap-x-6 gap-y-2").children(
          h.div.class("space-y-2").children(
            h.p.class("eyebrow").children("awaiting decision"),
            h.h2
              .attr("id", "frozen-title")
              .class("flex items-baseline gap-3 text-[28px] leading-none font-semibold tracking-[-0.03em]")
              .children(
                h.span
                  .class(frozenCount > 0 ? "tabular-nums text-red" : "tabular-nums text-quiet")
                  .children(String(frozenCount)),
                h.span
                  .class(frozenCount > 0 ? "text-fg" : "text-soft")
                  .children(frozenCount === 1 ? "request frozen" : "requests frozen")
              )
          ),
          h.p
            .class("font-mono text-[12px] text-muted")
            .children("fail-closed · expired requests are denied automatically")
        ),

        frozenCount === 0
          ? h.div
              .class(
                "flex items-center gap-3 border border-border bg-surface px-5 py-6 font-mono text-[12px] text-muted"
              )
              .children(
                h.span.class("tick bg-violet-hi"),
                "all clear · no requests are paused for human review"
              )
          : h.div.class("grid gap-4 md:grid-cols-2 xl:grid-cols-3").children(
              activePending.map((esc) => {
                const totalTtlMs = Math.max(1_000, esc.expires_at_ms - esc.created_at_ms);
                const remainingMs = Math.max(0, esc.expires_at_ms - props.nowMs);
                const ttlPct = Math.max(0, Math.min(100, Math.round((remainingMs / totalTtlMs) * 100)));
                const expired = remainingMs <= 0;
                const href = buildEscalationHref(esc.id, esc.capability_path, props.mock);
                const intent = decodeRequestIntent({
                  method: esc.method,
                  host: esc.host,
                  path: esc.path,
                  body_preview: null,
                });

                return h.article
                  .class(
                    `reticle flex flex-col justify-between ${expired ? "frozen-expired" : "frozen"}`
                  )
                  .children(
                    h.div.children(
                      h.div.class("ttl-track").children(
                        h.div.class("ttl-fill").style({ width: `${ttlPct}%` })
                      ),
                      h.div.class("space-y-3 p-5").children(
                        h.div.class("flex items-center justify-between gap-2").children(
                          h.span
                            .class(
                              expired
                                ? "flex items-center gap-2 font-mono text-[11px] tracking-[0.08em] uppercase text-muted"
                                : "flex items-center gap-2 font-mono text-[11px] tracking-[0.08em] uppercase text-red"
                            )
                            .children(
                              h.span.class(expired ? "tick" : "frozen-square"),
                              expired ? "expired · denied" : "frozen"
                            ),
                          h.span
                            .class(
                              expired
                                ? "font-mono text-[13px] tabular-nums text-muted"
                                : "font-mono text-[13px] font-medium tabular-nums text-red"
                            )
                            .children(expired ? "00:00" : formatRemainingMs(remainingMs))
                        ),
                        h.h3
                          .class("text-[16px] leading-snug font-medium tracking-[-0.01em] text-fg")
                          .children(sanitizeUntrustedLine(intent.headline, MAX_HEADLINE_CHARS)),
                        h.div.class("flex min-w-0 items-start gap-2").children(
                          MethodTag(h, esc.method),
                          h.span
                            .class("min-w-0 pt-[3px] font-mono text-[12px] leading-snug text-muted break-all line-clamp-2")
                            .children(`${esc.host}${esc.path}`)
                        ),
                        esc.rule_id || esc.ghost_placeholders.length > 0
                          ? h.div.class("flex flex-wrap gap-1.5").children(
                              esc.rule_id
                                ? h.span
                                    .class("tag text-muted")
                                    .children(h.span.class("text-quiet").children("rule"), esc.rule_id)
                                : null,
                              ...esc.ghost_placeholders.map((tok) => GhostPill(h, tok))
                            )
                          : null
                      )
                    ),

                    h.div
                      .class("flex items-center justify-between gap-3 border-t border-border px-5 py-3")
                      .children(
                        h.span.class("truncate font-mono text-[11px] text-quiet").children(esc.id),
                        h.a
                          .attr("href", href)
                          .class("btn btn-cta hud h-8 shrink-0 px-3.5")
                          .on("click", () => props.onNavigate(href), { preventDefault: true })
                          .children("review", h.span.attr("aria-hidden", "true").class("text-violet-lit").children("→"))
                      )
                  );
              })
            )
      ),

      // Audit stream
      h.section.attr("aria-labelledby", "audit-title").class("space-y-5").children(
        h.div.class("flex flex-wrap items-end justify-between gap-3").children(
          h.div.class("space-y-2").children(
            h.p.class("eyebrow").children("audit stream"),
            h.h2
              .attr("id", "audit-title")
              .class("flex items-baseline gap-3 text-[28px] leading-none font-semibold tracking-[-0.03em]")
              .children(
                "Every request",
                h.span
                  .class("font-mono text-[13px] font-normal tracking-normal text-muted tabular-nums")
                  .children(`${filteredEvents.length} / ${props.events.length}`)
              )
          ),
          h.div.class("flex flex-wrap items-center gap-2 md:flex-nowrap").children(
            h.div
              .attr("role", "group")
              .attr("aria-label", "Filter by action")
              .class("inline-flex border border-border-strong")
              .children(
                (["all", "freeze", "deny", "allow"] as const).map((f) =>
                  h.button
                    .attr("type", "button")
                    .attr("aria-pressed", props.actionFilter === f ? "true" : "false")
                    .class(
                      props.actionFilter === f
                        ? "h-8 cursor-pointer bg-raised px-3 font-mono text-[12px] text-fg shadow-[inset_0_-1.5px_0_var(--violet-hi)]"
                        : "h-8 cursor-pointer px-3 font-mono text-[12px] text-muted transition-colors hover:text-fg"
                    )
                    .on("click", props.onFilterChange(f))
                    .children(f === "freeze" ? "frozen" : f)
                )
              ),
            h.input
              .attr("type", "search")
              .attr("placeholder", "filter host, path, rule, HYP_GHOST_*")
              .attr("aria-label", "Filter audit log")
              .class("field h-8 w-full px-3 sm:w-72 sm:shrink-0")
              .value(props.searchQuery)
              .on("input", ({ value }) => props.onSearchChange(value))
          )
        ),

        h.div.class("overflow-x-auto border border-border bg-surface").children(
          h.table.class("w-full border-collapse text-left").children(
            h.thead
              .class("border-b border-border font-mono text-[10.5px] tracking-[0.08em] uppercase text-muted")
              .children(
                h.tr.children(
                  h.th.class("px-4 py-3 font-normal").children("time"),
                  h.th.class("px-4 py-3 font-normal").children("method"),
                  h.th.class("px-4 py-3 font-normal").children("target"),
                  h.th.class("px-4 py-3 font-normal").children("action"),
                  h.th.class("px-4 py-3 font-normal").children("credentials"),
                  h.th.class("px-4 py-3 text-right font-normal").children("status"),
                  h.th.class("px-4 py-3 text-right font-normal").children("latency"),
                  h.th.class("px-4 py-3 font-normal").children("detail")
                )
              ),
            h.tbody.class("divide-y divide-border font-mono text-[12px]").children(
              filteredEvents.length === 0
                ? h.tr.children(
                    h.td
                      .attr("colspan", "8")
                      .class("px-4 py-10 text-center text-[12px] text-muted")
                      .children(props.loading ? "loading audit stream…" : "no matching audit events")
                  )
                : filteredEvents.map((ev) => {
                    const matchingPending = ev.escalation_id
                      ? props.pendingEscalations.find((p) => p.id === ev.escalation_id)
                      : undefined;
                    const escHref = ev.escalation_id
                      ? buildEscalationHref(
                          ev.escalation_id,
                          matchingPending?.capability_path ?? null,
                          props.mock
                        )
                      : null;
                    const heldNow = ev.escalation_status === "pending";

                    return h.tr
                      .class(
                        heldNow
                          ? "align-top bg-red-wash shadow-[inset_2px_0_0_var(--red)]"
                          : "align-top transition-colors hover:bg-white/[0.02]"
                      )
                      .children(
                        h.td
                          .class("whitespace-nowrap px-4 py-3 text-muted tabular-nums")
                          .children(formatTimestamp(ev.ts_ms)),
                        h.td
                          .class(
                            ev.method.toUpperCase() === "DELETE"
                              ? "whitespace-nowrap px-4 py-3 font-medium text-red"
                              : "whitespace-nowrap px-4 py-3 font-medium text-fg"
                          )
                          .children(ev.method),
                        h.td.class("max-w-xs px-4 py-3 sm:max-w-md").children(
                          h.div.class("truncate text-fg").children(ev.host),
                          h.div.class("truncate text-[11px] text-muted").children(ev.path),
                          ev.rule_id
                            ? h.div.class("mt-0.5 text-[10.5px] text-quiet").children(ev.rule_id)
                            : null
                        ),
                        h.td.class("whitespace-nowrap px-4 py-3").children(ActionMark(h, ev.action)),
                        h.td.class("px-4 py-3").children(
                          ev.ghost_placeholders.length === 0
                            ? h.span.class("text-quiet").children("—")
                            : h.div.class("flex flex-wrap gap-1").children(
                                ev.ghost_placeholders.map((tok) => GhostPill(h, tok))
                              )
                        ),
                        h.td
                          .class(
                            `whitespace-nowrap px-4 py-3 text-right tabular-nums ${
                              ev.status_code === null
                                ? "text-quiet"
                                : ev.status_code >= 400
                                  ? "text-red"
                                  : "text-soft"
                            }`
                          )
                          .children(ev.status_code === null ? "—" : String(ev.status_code)),
                        h.td
                          .class("whitespace-nowrap px-4 py-3 text-right text-muted tabular-nums")
                          .children(ev.latency_ms === null ? "—" : `${ev.latency_ms}ms`),
                        h.td.class("space-y-1 px-4 py-3").children(
                          ev.escalation_status && ev.escalation_id
                            ? h.div.class("flex flex-wrap items-center gap-2").children(
                                h.span
                                  .class(escalationStatusClass(ev.escalation_status))
                                  .children(statusLabel(ev.escalation_status)),
                                escHref && heldNow
                                  ? h.a
                                      .attr("href", escHref)
                                      .class("text-[11px] text-red underline decoration-red/40 underline-offset-[3px] hover:decoration-red")
                                      .on("click", () => props.onNavigate(escHref), { preventDefault: true })
                                      .children("review →")
                                  : null
                              )
                            : null,
                          ev.error
                            ? h.div.class("max-w-xs text-[11px] break-words text-red/90").children(ev.error)
                            : ev.escalation_status
                              ? null
                              : h.span.class("text-quiet").children("—")
                        )
                      );
                  })
            )
          )
        )
      )
    )
  );
}
