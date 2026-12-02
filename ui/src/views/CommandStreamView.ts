import type { Html } from "@effect/ui/html";
import { HyperionLogo } from "../components/Logo.ts";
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

function actionBadgeClass(action: AuditAction): string {
  switch (action) {
    case "allow":
      return "text-[#22C55E] border-[#22C55E]/25 bg-[#22C55E]/[0.07]";
    case "deny":
      return "text-[#EF4444] border-[#EF4444]/25 bg-[#EF4444]/[0.07]";
    case "freeze":
      return "text-[#F59E0B] border-[#F59E0B]/30 bg-[#F59E0B]/[0.08]";
  }
}

function actionLabel(action: AuditAction): string {
  switch (action) {
    case "allow":
      return "Allow";
    case "deny":
      return "Deny";
    case "freeze":
      return "Freeze";
  }
}

function escalationStatusClass(status: EscalationStatus): string {
  switch (status) {
    case "pending":
      return "text-[#F59E0B] border-[#F59E0B]/30 bg-[#F59E0B]/[0.08]";
    case "approved":
    case "edited_and_approved":
      return "text-[#22C55E] border-[#22C55E]/25 bg-[#22C55E]/[0.07]";
    case "denied":
    case "timed_out":
      return "text-[#EF4444] border-[#EF4444]/25 bg-[#EF4444]/[0.07]";
    case "cancelled":
      return "text-[#8B909A] border-[#23262D] bg-[#171A1F]";
  }
}

function ConnectionIndicator<M>(h: Html.H<M>, connection: ConnectionStatus) {
  if (connection === "mock") {
    return h.span
      .class(
        "inline-flex items-center gap-1.5 rounded-md border border-[#23262D] bg-[#171A1F] px-2.5 py-1 text-xs text-[#8B909A]"
      )
      .children(
        h.span.class("h-1.5 w-1.5 rounded-full bg-[#8B909A]"),
        "Demo"
      );
  }
  if (connection === "locked") {
    return h.span
      .class(
        "inline-flex items-center gap-1.5 rounded-md border border-[#23262D] bg-[#171A1F] px-2.5 py-1 text-xs text-[#8B909A]"
      )
      .children(
        h.span.class("h-1.5 w-1.5 rounded-full bg-[#8B909A]"),
        "Locked · open the dashboard link printed by hyp up"
      );
  }
  if (connection === "connected") {
    return h.span
      .class(
        "inline-flex items-center gap-1.5 rounded-md border border-[#23262D] bg-[#171A1F] px-2.5 py-1 text-xs text-[#ECEAE4]"
      )
      .children(
        h.span.class("h-1.5 w-1.5 rounded-full bg-[#22C55E]"),
        "Live"
      );
  }
  return h.span
    .class(
      "inline-flex items-center gap-1.5 rounded-md border border-[#F59E0B]/30 bg-[#F59E0B]/[0.08] px-2.5 py-1 text-xs text-[#F59E0B]"
    )
    .children(
      h.span.class("h-1.5 w-1.5 rounded-full bg-[#F59E0B] hyp-dot-pulse"),
      "Reconnecting"
    );
}

function GhostPill<M>(h: Html.H<M>, token: string) {
  return h.span
    .class(
      "inline-flex items-center rounded border border-[#23262D] bg-[#171A1F] px-1.5 py-0.5 font-mono text-[11px] text-[#ECEAE4]/90"
    )
    .children(token);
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

  return h.div.class("min-h-screen bg-[#0B0C0E] text-[#ECEAE4]").children(
    // Quiet Top Bar
    h.header.class("sticky top-0 z-20 border-b border-[#23262D] bg-[#0B0C0E]/90 backdrop-blur").children(
      h.div.class("mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6").children(
        h.div.class("flex items-center gap-3").children(
          HyperionLogo(h, { size: 20, paused: activePending.length > 0 }),
          h.div.class("flex items-center gap-2").children(
            h.h1.class("text-sm font-medium tracking-tight text-[#ECEAE4]").children("hyperion"),
            props.health
              ? h.span
                  .class("rounded border border-[#23262D] bg-[#121417] px-1.5 py-0.5 font-mono text-[10px] text-[#8B909A]")
                  .children(`v${props.health.version}`)
              : null
          )
        ),
        h.div.class("flex flex-wrap items-center gap-2").children(
          ConnectionIndicator(h, props.connection),
          h.button
            .attr("type", "button")
            .class(
              "rounded-md border border-[#23262D] bg-[#121417] px-2.5 py-1 text-xs text-[#8B909A] hover:border-[#363A45] hover:text-[#ECEAE4] transition cursor-pointer"
            )
            .on("click", props.onRefresh)
            .children(props.loading ? "Syncing…" : "Refresh"),
          h.button
            .attr("type", "button")
            .class(
              props.mock
                ? "rounded-md border border-[#363A45] bg-[#171A1F] px-2.5 py-1 text-xs text-[#ECEAE4] hover:border-[#4A4D55] transition cursor-pointer"
                : "rounded-md border border-[#23262D] bg-[#121417] px-2.5 py-1 text-xs text-[#8B909A] hover:border-[#363A45] hover:text-[#ECEAE4] transition cursor-pointer"
            )
            .on("click", props.onToggleMock(!props.mock))
            .children(props.mock ? "Exit demo" : "Demo mode")
        )
      )
    ),

    // Main Content
    h.main.class("mx-auto max-w-6xl space-y-8 px-4 py-6 sm:px-6").children(
      // Lagged WS warning
      props.laggedSkipped > 0
        ? h.div
            .class(
              "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#F59E0B]/30 bg-[#F59E0B]/[0.07] px-4 py-3 text-xs text-[#ECEAE4]"
            )
            .children(
              h.div.class("flex items-center gap-2").children(
                h.span.class("h-1.5 w-1.5 rounded-full bg-[#F59E0B]"),
                h.span.children(
                  `${props.laggedSkipped} real-time event${props.laggedSkipped === 1 ? "" : "s"} skipped by broadcast buffer.`
                )
              ),
              h.div.class("flex items-center gap-2").children(
                h.button
                  .attr("type", "button")
                  .class(
                    "rounded-md border border-[#F59E0B]/35 bg-[#121417] px-2.5 py-1 text-xs text-[#ECEAE4] hover:border-[#F59E0B]/60 cursor-pointer"
                  )
                  .on("click", props.onRefresh)
                  .children("Resync"),
                h.button
                  .attr("type", "button")
                  .class("px-1.5 py-1 text-xs text-[#8B909A] hover:text-[#ECEAE4] cursor-pointer")
                  .on("click", props.onDismissLag)
                  .children("Dismiss")
              )
            )
        : null,

      // Network / fetch error banner
      props.error
        ? h.div
            .class(
              "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#EF4444]/30 bg-[#EF4444]/[0.07] px-4 py-3"
            )
            .children(
              h.div.class("space-y-0.5").children(
                h.div.class("text-xs font-medium text-[#EF4444]").children("Control plane unreachable"),
                h.div.class("font-mono text-[11px] text-[#ECEAE4]/80").children(props.error.message)
              ),
              h.div.class("flex items-center gap-2").children(
                h.button
                  .attr("type", "button")
                  .class(
                    "rounded-md border border-[#23262D] bg-[#121417] px-2.5 py-1 text-xs text-[#ECEAE4] hover:border-[#363A45] cursor-pointer"
                  )
                  .on("click", props.onRefresh)
                  .children("Retry"),
                !props.mock
                  ? h.button
                      .attr("type", "button")
                      .class(
                        "rounded-md border border-[#23262D] bg-[#171A1F] px-2.5 py-1 text-xs text-[#8B909A] hover:text-[#ECEAE4] cursor-pointer"
                      )
                      .on("click", props.onToggleMock(true))
                      .children("Try demo")
                  : null
              )
            )
        : null,

      // Pending Escalations Panel
      h.section.class("space-y-3").children(
        h.div.class("flex flex-wrap items-center justify-between gap-2").children(
          h.div.class("flex items-center gap-2.5").children(
            h.h2.class("text-sm font-medium text-[#ECEAE4]").children("Awaiting decision"),
            h.span
              .class(
                activePending.length > 0
                  ? "rounded-full border border-[#F59E0B]/30 bg-[#F59E0B]/[0.08] px-2 py-0.5 font-mono text-[11px] text-[#F59E0B] tabular-nums"
                  : "rounded-full border border-[#23262D] bg-[#121417] px-2 py-0.5 font-mono text-[11px] text-[#8B909A] tabular-nums"
              )
              .children(`${activePending.length}`)
          ),
          h.span
            .class("text-xs text-[#8B909A]")
            .children("Fail-closed: expired requests are denied automatically")
        ),

        activePending.length === 0
          ? h.div
              .class(
                "rounded-xl border border-[#23262D] bg-[#121417] px-5 py-7 text-center text-xs text-[#8B909A]"
              )
              .children("No requests are currently paused for human review.")
          : h.div.class("grid gap-3 md:grid-cols-2 lg:grid-cols-3").children(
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
                    "flex flex-col justify-between overflow-hidden rounded-xl border border-[#23262D] bg-[#121417] hover:border-[#363A45] transition"
                  )
                  .children(
                    h.div.children(
                      h.div.class("h-[2px] w-full bg-[#1C1F26]").children(
                        h.div
                          .class(
                            expired
                              ? "h-full bg-[#EF4444]"
                              : "h-full bg-[#F59E0B] transition-all duration-500"
                          )
                          .style({ width: `${ttlPct}%` })
                      ),
                      h.div.class("p-4 space-y-2.5").children(
                        h.div.class("flex items-center justify-between gap-2").children(
                          h.span
                            .class("font-mono text-[11px] font-medium text-[#8B909A]")
                            .children(esc.method),
                          h.span
                            .class(
                              expired
                                ? "font-mono text-[11px] tabular-nums text-[#EF4444]"
                                : "font-mono text-[11px] tabular-nums text-[#F59E0B]"
                            )
                            .children(expired ? "Expired" : `${formatRemainingMs(remainingMs)} left`)
                        ),
                        h.div.class("space-y-1").children(
                          h.h3
                            .class("text-sm font-medium text-[#ECEAE4] leading-snug")
                            .children(sanitizeUntrustedLine(intent.headline, MAX_HEADLINE_CHARS)),
                          h.div
                            .class("font-mono text-[11px] text-[#8B909A] break-all line-clamp-2")
                            .children(`${esc.host}${esc.path}`)
                        ),
                        esc.rule_id || esc.ghost_placeholders.length > 0
                          ? h.div.class("flex flex-wrap gap-1.5 pt-0.5").children(
                              esc.rule_id
                                ? h.span
                                    .class(
                                      "inline-flex items-center rounded border border-[#23262D] bg-[#171A1F] px-1.5 py-0.5 font-mono text-[10px] text-[#8B909A]"
                                    )
                                    .children(esc.rule_id)
                                : null,
                              ...esc.ghost_placeholders.map((tok) => GhostPill(h, tok))
                            )
                          : null
                      )
                    ),

                    h.div
                      .class("flex items-center justify-between gap-2 border-t border-[#23262D] px-4 py-2.5 bg-[#101215]")
                      .children(
                        h.span.class("font-mono text-[10px] text-[#4A4D55] truncate").children(esc.id),
                        h.a
                          .attr("href", href)
                          .class(
                            "inline-flex items-center gap-1 rounded-md bg-[#ECEAE4] px-2.5 py-1 text-xs font-medium text-[#0B0C0E] hover:bg-white transition shrink-0"
                          )
                          .on("click", () => props.onNavigate(href), { preventDefault: true })
                          .children("Review →")
                      )
                  );
              })
            )
      ),

      // Audit Stream Table Section
      h.section.class("space-y-3").children(
        h.div.class("flex flex-wrap items-center justify-between gap-3").children(
          h.div.class("flex items-center gap-2.5").children(
            h.h2.class("text-sm font-medium text-[#ECEAE4]").children("Audit stream"),
            h.span
              .class("font-mono text-xs text-[#8B909A] tabular-nums")
              .children(`${filteredEvents.length} / ${props.events.length}`)
          ),
          h.div.class("flex flex-wrap items-center gap-2").children(
            // Filter pills
            h.div.class("inline-flex rounded-md border border-[#23262D] bg-[#121417] p-0.5").children(
              (["all", "freeze", "deny", "allow"] as const).map((f) =>
                h.button
                  .attr("type", "button")
                  .class(
                    props.actionFilter === f
                      ? "rounded bg-[#1E2128] px-2.5 py-1 text-xs font-medium text-[#ECEAE4] capitalize cursor-pointer"
                      : "rounded px-2.5 py-1 text-xs text-[#8B909A] hover:text-[#ECEAE4] capitalize cursor-pointer"
                  )
                  .on("click", props.onFilterChange(f))
                  .children(f)
              )
            ),
            // Search input
            h.input
              .attr("type", "search")
              .attr("placeholder", "Filter host, path, rule, HYP_GHOST_*…")
              .attr("aria-label", "Filter audit log")
              .class(
                "w-64 rounded-md border border-[#23262D] bg-[#121417] px-3 py-1.5 font-mono text-xs text-[#ECEAE4] placeholder:text-[#4A4D55] focus:border-[#F59E0B]/50 focus:outline-none"
              )
              .value(props.searchQuery)
              .on("input", ({ value }) => props.onSearchChange(value))
          )
        ),

        h.div.class("overflow-x-auto rounded-xl border border-[#23262D] bg-[#121417]").children(
          h.table.class("w-full border-collapse text-left").children(
            h.thead
              .class("border-b border-[#23262D] bg-[#101215] text-[11px] font-medium text-[#8B909A]")
              .children(
                h.tr.children(
                  h.th.class("px-3.5 py-2.5 font-medium").children("Time"),
                  h.th.class("px-3.5 py-2.5 font-medium").children("Method"),
                  h.th.class("px-3.5 py-2.5 font-medium").children("Target"),
                  h.th.class("px-3.5 py-2.5 font-medium").children("Action"),
                  h.th.class("px-3.5 py-2.5 font-medium").children("Credentials"),
                  h.th.class("px-3.5 py-2.5 font-medium text-right").children("Status"),
                  h.th.class("px-3.5 py-2.5 font-medium text-right").children("Latency"),
                  h.th.class("px-3.5 py-2.5 font-medium").children("Detail")
                )
              ),
            h.tbody.class("divide-y divide-[#23262D]/70 font-mono text-xs").children(
              filteredEvents.length === 0
                ? h.tr.children(
                    h.td
                      .attr("colspan", "8")
                      .class("px-4 py-8 text-center font-sans text-xs text-[#8B909A]")
                      .children(props.loading ? "Loading audit stream…" : "No matching audit events.")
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

                    return h.tr.class("hover:bg-[#171A1F]/60 transition-colors align-top").children(
                      h.td
                        .class("whitespace-nowrap px-3.5 py-2.5 text-[#8B909A] tabular-nums")
                        .children(formatTimestamp(ev.ts_ms)),
                      h.td
                        .class("whitespace-nowrap px-3.5 py-2.5 text-[#ECEAE4]/90 font-medium")
                        .children(ev.method),
                      h.td.class("max-w-xs px-3.5 py-2.5 sm:max-w-md").children(
                        h.div.class("truncate text-[#ECEAE4]").children(ev.host),
                        h.div.class("truncate text-[11px] text-[#8B909A]").children(ev.path),
                        ev.rule_id
                          ? h.div.class("mt-0.5 text-[10px] text-[#4A4D55]").children(ev.rule_id)
                          : null
                      ),
                      h.td.class("whitespace-nowrap px-3.5 py-2.5").children(
                        h.span
                          .class(
                            `inline-block rounded border px-2 py-0.5 font-sans text-[11px] font-medium ${actionBadgeClass(ev.action)}`
                          )
                          .children(actionLabel(ev.action))
                      ),
                      h.td.class("px-3.5 py-2.5").children(
                        ev.ghost_placeholders.length === 0
                          ? h.span.class("text-[#4A4D55]").children("—")
                          : h.div.class("flex flex-wrap gap-1").children(
                              ev.ghost_placeholders.map((tok) => GhostPill(h, tok))
                            )
                      ),
                      h.td
                        .class(
                          `whitespace-nowrap px-3.5 py-2.5 text-right tabular-nums ${
                            ev.status_code === null
                              ? "text-[#4A4D55]"
                              : ev.status_code >= 400
                                ? "text-[#EF4444]"
                                : "text-[#22C55E]"
                          }`
                        )
                        .children(ev.status_code === null ? "—" : String(ev.status_code)),
                      h.td
                        .class("whitespace-nowrap px-3.5 py-2.5 text-right text-[#8B909A] tabular-nums")
                        .children(ev.latency_ms === null ? "—" : `${ev.latency_ms}ms`),
                      h.td.class("px-3.5 py-2.5 space-y-1").children(
                        ev.escalation_status && ev.escalation_id
                          ? h.div.class("flex flex-wrap items-center gap-2").children(
                              h.span
                                .class(
                                  `inline-block rounded border px-1.5 py-0.5 font-sans text-[11px] font-medium ${escalationStatusClass(ev.escalation_status)}`
                                )
                                .children(statusLabel(ev.escalation_status)),
                              escHref && ev.escalation_status === "pending"
                                ? h.a
                                    .attr("href", escHref)
                                    .class("font-sans text-[11px] text-[#F59E0B] hover:underline")
                                    .on("click", () => props.onNavigate(escHref), { preventDefault: true })
                                    .children("Review")
                                : null
                            )
                          : null,
                        ev.error
                          ? h.div
                              .class("max-w-xs font-sans text-[11px] text-[#EF4444]/90 break-words")
                              .children(ev.error)
                          : ev.escalation_status
                            ? null
                            : h.span.class("text-[#4A4D55]").children("—")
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
