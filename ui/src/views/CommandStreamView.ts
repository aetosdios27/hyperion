import type { Html } from "@effect/ui/html";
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
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "deny":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    case "freeze":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
  }
}

function escalationStatusClass(status: EscalationStatus): string {
  switch (status) {
    case "pending":
      return "bg-amber-500/15 text-amber-300 border-amber-500/30";
    case "approved":
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
    case "edited_and_approved":
      return "bg-cyan-500/15 text-cyan-300 border-cyan-500/30";
    case "denied":
      return "bg-rose-500/15 text-rose-300 border-rose-500/30";
    case "timed_out":
      return "bg-orange-500/15 text-orange-300 border-orange-500/30";
    case "cancelled":
      return "bg-zinc-500/15 text-zinc-400 border-zinc-600/40";
  }
}

function methodBadgeClass(method: string): string {
  switch (method.toUpperCase()) {
    case "GET":
    case "HEAD":
      return "text-sky-300 bg-sky-500/10 border-sky-500/25";
    case "POST":
      return "text-amber-300 bg-amber-500/10 border-amber-500/25";
    case "PUT":
    case "PATCH":
      return "text-violet-300 bg-violet-500/10 border-violet-500/25";
    case "DELETE":
      return "text-rose-300 bg-rose-500/10 border-rose-500/25";
    default:
      return "text-zinc-300 bg-zinc-700/30 border-zinc-600/30";
  }
}

function ConnectionBadge<M>(h: Html.H<M>, connection: ConnectionStatus) {
  if (connection === "mock") {
    return h.span
      .class(
        "inline-flex items-center gap-1.5 rounded border border-violet-500/40 bg-violet-500/15 px-2.5 py-1 font-mono text-[11px] font-semibold tracking-wider text-violet-300"
      )
      .children(
        h.span.class("h-2 w-2 rounded-full bg-violet-400"),
        "MOCK"
      );
  }
  if (connection === "connected") {
    return h.span
      .class(
        "inline-flex items-center gap-1.5 rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] font-semibold tracking-wider text-emerald-300"
      )
      .children(
        h.span.class("h-2 w-2 rounded-full bg-emerald-400 animate-pulse"),
        "CONNECTED"
      );
  }
  return h.span
    .class(
      "inline-flex items-center gap-1.5 rounded border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 font-mono text-[11px] font-semibold tracking-wider text-amber-300"
    )
    .children(
      h.span.class("h-2 w-2 rounded-full bg-amber-400 animate-ping"),
      "RECONNECTING"
    );
}

function GhostPill<M>(h: Html.H<M>, token: string) {
  return h.span
    .class(
      "inline-flex items-center rounded border border-cyan-500/30 bg-cyan-950/60 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300"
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

  return h.div.class("min-h-screen bg-zinc-950 text-zinc-100 bg-grid-pattern").children(
    // Top Command Bar
    h.header.class("sticky top-0 z-20 border-b border-zinc-800/90 bg-zinc-950/90 backdrop-blur").children(
      h.div.class("mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6").children(
        h.div.class("flex items-center gap-3").children(
          h.div
            .class(
              "flex h-8 w-8 items-center justify-center rounded border border-amber-500/40 bg-amber-500/10 font-mono text-sm font-bold text-amber-400"
            )
            .children("H"),
          h.div.children(
            h.div.class("flex items-center gap-2").children(
              h.h1.class("font-mono text-sm font-semibold tracking-wider text-zinc-100 uppercase").children("HYPERION"),
              h.span.class("font-mono text-[11px] text-zinc-500").children("COMMAND FABRIC"),
              props.health
                ? h.span
                    .class("rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-400 border border-zinc-800")
                    .children(`v${props.health.version}`)
                : null
            ),
            h.p
              .class("text-xs text-zinc-500")
              .children("Zero-trust Ghost Credentials Proxy & Freeze-and-Escalate Control Plane")
          )
        ),
        h.div.class("flex flex-wrap items-center gap-2").children(
          ConnectionBadge(h, props.connection),
          h.button
            .attr("type", "button")
            .class(
              "rounded border border-zinc-700/80 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-300 hover:border-zinc-500 hover:text-zinc-100 transition cursor-pointer"
            )
            .on("click", props.onRefresh)
            .children(props.loading ? "SYNCING..." : "REFRESH"),
          h.button
            .attr("type", "button")
            .class(
              props.mock
                ? "rounded border border-violet-500/50 bg-violet-500/15 px-2.5 py-1 font-mono text-xs text-violet-200 hover:bg-violet-500/25 transition cursor-pointer"
                : "rounded border border-zinc-700/80 bg-zinc-900 px-2.5 py-1 font-mono text-xs text-zinc-400 hover:border-violet-500/50 hover:text-violet-300 transition cursor-pointer"
            )
            .on("click", props.onToggleMock(!props.mock))
            .children(props.mock ? "EXIT MOCK" : "DEMO MODE")
        )
      )
    ),

    // Main Content
    h.main.class("mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6").children(
      // Lagged WS warning
      props.laggedSkipped > 0
        ? h.div
            .class(
              "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-sm text-amber-200"
            )
            .children(
              h.div.class("flex items-center gap-2 font-mono text-xs").children(
                h.span.class("rounded bg-amber-500/20 px-1.5 py-0.5 font-semibold text-amber-300").children("STREAM LAGGED"),
                h.span.children(
                  `${props.laggedSkipped} real-time event${props.laggedSkipped === 1 ? "" : "s"} skipped by broadcast buffer.`
                )
              ),
              h.div.class("flex items-center gap-2").children(
                h.button
                  .attr("type", "button")
                  .class(
                    "rounded border border-amber-500/40 bg-amber-500/20 px-2.5 py-1 font-mono text-xs text-amber-100 hover:bg-amber-500/30 cursor-pointer"
                  )
                  .on("click", props.onRefresh)
                  .children("RESYNC AUDIT"),
                h.button
                  .attr("type", "button")
                  .class("font-mono text-xs text-amber-400/80 hover:text-amber-200 cursor-pointer px-1")
                  .on("click", props.onDismissLag)
                  .children("DISMISS")
              )
            )
        : null,

      // Network / fetch error banner
      props.error
        ? h.div
            .class(
              "flex flex-wrap items-center justify-between gap-3 rounded-lg border border-rose-500/40 bg-rose-950/30 px-4 py-3"
            )
            .children(
              h.div.class("space-y-0.5").children(
                h.div.class("font-mono text-xs font-semibold text-rose-300").children("CONTROL PLANE UNREACHABLE"),
                h.div.class("text-xs text-rose-200/80").children(props.error.message)
              ),
              h.div.class("flex items-center gap-2").children(
                h.button
                  .attr("type", "button")
                  .class(
                    "rounded border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 font-mono text-xs text-rose-200 hover:bg-rose-500/25 cursor-pointer"
                  )
                  .on("click", props.onRefresh)
                  .children("RETRY"),
                !props.mock
                  ? h.button
                      .attr("type", "button")
                      .class(
                        "rounded border border-violet-500/40 bg-violet-500/15 px-2.5 py-1 font-mono text-xs text-violet-200 hover:bg-violet-500/25 cursor-pointer"
                      )
                      .on("click", props.onToggleMock(true))
                      .children("TRY MOCK MODE")
                  : null
              )
            )
        : null,

      // Pending Escalations Panel
      h.section.class("space-y-3").children(
        h.div.class("flex items-center justify-between").children(
          h.div.class("flex items-center gap-2").children(
            h.h2
              .class("font-mono text-xs font-semibold tracking-wider text-zinc-300 uppercase")
              .children("FROZEN ESCALATIONS"),
            h.span
              .class(
                activePending.length > 0
                  ? "rounded-full border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-amber-300"
                  : "rounded-full border border-zinc-800 bg-zinc-900 px-2 py-0.5 font-mono text-[11px] text-zinc-500"
              )
              .children(`${activePending.length} PENDING`)
          ),
          h.span
            .class("font-mono text-[11px] text-zinc-500")
            .children("Fail-closed: expired requests are automatically denied")
        ),

        activePending.length === 0
          ? h.div
              .class(
                "rounded-lg border border-zinc-800/80 bg-zinc-900/40 px-4 py-6 text-center font-mono text-xs text-zinc-500"
              )
              .children("No requests currently frozen awaiting human sign-off.")
          : h.div.class("grid gap-3 md:grid-cols-2 lg:grid-cols-3").children(
              activePending.map((esc) => {
                const remainingMs = esc.expires_at_ms - props.nowMs;
                const expired = remainingMs <= 0;
                const urgent = !expired && remainingMs < 30_000;
                const href = buildEscalationHref(esc.id, esc.capability_path, props.mock);

                return h.article
                  .class(
                    urgent
                      ? "flex flex-col justify-between rounded-lg border border-rose-500/50 bg-zinc-900/90 p-4 shadow-lg shadow-rose-950/20"
                      : "flex flex-col justify-between rounded-lg border border-amber-500/40 bg-zinc-900/90 p-4 shadow-lg shadow-amber-950/20"
                  )
                  .children(
                    h.div.class("space-y-3").children(
                      h.div.class("flex items-center justify-between gap-2").children(
                        h.span
                          .class(
                            `inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-bold ${methodBadgeClass(esc.method)}`
                          )
                          .children(esc.method),
                        h.span
                          .class(
                            expired
                              ? "font-mono text-xs font-semibold tabular-nums text-rose-400"
                              : urgent
                                ? "font-mono text-xs font-semibold tabular-nums text-rose-300 animate-pulse"
                                : "font-mono text-xs font-semibold tabular-nums text-amber-300"
                          )
                          .children(expired ? "TTL EXPIRED" : `TTL ${formatRemainingMs(remainingMs)}`)
                      ),
                      h.div.class("space-y-1").children(
                        h.div.class("font-mono text-xs font-semibold text-zinc-100 break-all").children(esc.host),
                        h.div.class("font-mono text-[11px] text-zinc-400 break-all line-clamp-2").children(esc.path)
                      ),
                      esc.rule_id
                        ? h.div.class("rounded border border-zinc-800 bg-zinc-950/70 px-2.5 py-1.5 space-y-0.5").children(
                            h.div.class("font-mono text-[11px] text-amber-300/90").children(`rule: ${esc.rule_id}`),
                            esc.rule_description
                              ? h.div.class("text-[11px] text-zinc-400 leading-snug").children(esc.rule_description)
                              : null
                          )
                        : null,
                      esc.ghost_placeholders.length > 0
                        ? h.div.class("flex flex-wrap gap-1.5").children(
                            esc.ghost_placeholders.map((tok) => GhostPill(h, tok))
                          )
                        : null
                    ),

                    h.div.class("mt-4 flex items-center justify-between gap-2 border-t border-zinc-800/80 pt-3").children(
                      h.span.class("font-mono text-[10px] text-zinc-500 truncate").children(esc.id),
                      h.a
                        .attr("href", href)
                        .class(
                          "inline-flex items-center gap-1 rounded border border-amber-500/50 bg-amber-500/20 px-3 py-1 font-mono text-xs font-semibold text-amber-200 hover:bg-amber-500/30 transition"
                        )
                        .on("click", () => props.onNavigate(href), { preventDefault: true })
                        .children("INSPECT & DECIDE →")
                    )
                  );
              })
            )
      ),

      // Audit Stream Table Section
      h.section.class("space-y-3").children(
        h.div.class("flex flex-wrap items-center justify-between gap-3").children(
          h.div.class("flex items-center gap-2").children(
            h.h2
              .class("font-mono text-xs font-semibold tracking-wider text-zinc-300 uppercase")
              .children("LIVE AUDIT LOG"),
            h.span
              .class("rounded bg-zinc-900 border border-zinc-800 px-2 py-0.5 font-mono text-[11px] text-zinc-400 tabular-nums")
              .children(`${filteredEvents.length} / ${props.events.length}`)
          ),
          h.div.class("flex flex-wrap items-center gap-2").children(
            // Filter pills
            h.div.class("inline-flex rounded border border-zinc-800 bg-zinc-900 p-0.5").children(
              (["all", "freeze", "deny", "allow"] as const).map((f) =>
                h.button
                  .attr("type", "button")
                  .class(
                    props.actionFilter === f
                      ? "rounded bg-zinc-800 px-2.5 py-1 font-mono text-[11px] font-semibold text-zinc-100 uppercase cursor-pointer"
                      : "rounded px-2.5 py-1 font-mono text-[11px] text-zinc-400 hover:text-zinc-200 uppercase cursor-pointer"
                  )
                  .on("click", props.onFilterChange(f))
                  .children(f)
              )
            ),
            // Search input
            h.input
              .attr("type", "search")
              .attr("placeholder", "Filter host, path, rule, HYP_GHOST_*...")
              .attr("aria-label", "Filter audit log")
              .class(
                "w-64 rounded border border-zinc-800 bg-zinc-900 px-3 py-1 font-mono text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-amber-500/50 focus:outline-none"
              )
              .value(props.searchQuery)
              .on("input", ({ value }) => props.onSearchChange(value))
          )
        ),

        h.div.class("overflow-x-auto rounded-lg border border-zinc-800/90 bg-zinc-900/60").children(
          h.table.class("w-full border-collapse text-left").children(
            h.thead.class("border-b border-zinc-800 bg-zinc-950/80 font-mono text-[11px] uppercase tracking-wider text-zinc-500").children(
              h.tr.children(
                h.th.class("px-3 py-2.5").children("Time"),
                h.th.class("px-3 py-2.5").children("Method"),
                h.th.class("px-3 py-2.5").children("Target"),
                h.th.class("px-3 py-2.5").children("Action"),
                h.th.class("px-3 py-2.5").children("Ghost Credentials"),
                h.th.class("px-3 py-2.5 text-right").children("Status"),
                h.th.class("px-3 py-2.5 text-right").children("Latency"),
                h.th.class("px-3 py-2.5").children("Escalation / Detail")
              )
            ),
            h.tbody.class("divide-y divide-zinc-800/70 font-mono text-xs").children(
              filteredEvents.length === 0
                ? h.tr.children(
                    h.td
                      .attr("colspan", "8")
                      .class("px-4 py-8 text-center text-zinc-500")
                      .children(props.loading ? "Loading audit stream..." : "No matching audit events.")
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

                    return h.tr.class("hover:bg-zinc-800/35 transition-colors align-top").children(
                      h.td
                        .class("whitespace-nowrap px-3 py-2.5 text-zinc-400 tabular-nums")
                        .children(formatTimestamp(ev.ts_ms)),
                      h.td.class("whitespace-nowrap px-3 py-2.5").children(
                        h.span
                          .class(
                            `inline-block rounded border px-1.5 py-0.5 text-[10px] font-bold ${methodBadgeClass(ev.method)}`
                          )
                          .children(ev.method)
                      ),
                      h.td.class("max-w-xs px-3 py-2.5 sm:max-w-md").children(
                        h.div.class("truncate font-semibold text-zinc-200").children(ev.host),
                        h.div.class("truncate text-[11px] text-zinc-400").children(ev.path),
                        ev.rule_id
                          ? h.div.class("mt-0.5 text-[10px] text-zinc-500").children(`rule: ${ev.rule_id}`)
                          : null
                      ),
                      h.td.class("whitespace-nowrap px-3 py-2.5").children(
                        h.span
                          .class(
                            `inline-block rounded border px-2 py-0.5 text-[10px] font-bold uppercase ${actionBadgeClass(ev.action)}`
                          )
                          .children(ev.action)
                      ),
                      h.td.class("px-3 py-2.5").children(
                        ev.ghost_placeholders.length === 0
                          ? h.span.class("text-zinc-600").children("—")
                          : h.div.class("flex flex-wrap gap-1").children(
                              ev.ghost_placeholders.map((tok) => GhostPill(h, tok))
                            )
                      ),
                      h.td
                        .class(
                          `whitespace-nowrap px-3 py-2.5 text-right tabular-nums ${
                            ev.status_code === null
                              ? "text-zinc-600"
                              : ev.status_code >= 400
                                ? "text-rose-400"
                                : "text-emerald-400"
                          }`
                        )
                        .children(ev.status_code === null ? "—" : String(ev.status_code)),
                      h.td
                        .class("whitespace-nowrap px-3 py-2.5 text-right text-zinc-400 tabular-nums")
                        .children(ev.latency_ms === null ? "—" : `${ev.latency_ms}ms`),
                      h.td.class("px-3 py-2.5 space-y-1").children(
                        ev.escalation_status && ev.escalation_id
                          ? h.div.class("flex flex-wrap items-center gap-1.5").children(
                              h.span
                                .class(
                                  `inline-block rounded border px-1.5 py-0.5 text-[10px] font-semibold ${escalationStatusClass(ev.escalation_status)}`
                                )
                                .children(statusLabel(ev.escalation_status)),
                              escHref && ev.escalation_status === "pending"
                                ? h.a
                                    .attr("href", escHref)
                                    .class("text-[11px] text-amber-300 underline decoration-amber-500/40 hover:text-amber-200")
                                    .on("click", () => props.onNavigate(escHref), { preventDefault: true })
                                    .children("open")
                                : null
                            )
                          : null,
                        ev.error
                          ? h.div
                              .class("max-w-xs text-[11px] text-rose-300/90 break-words")
                              .children(ev.error)
                          : ev.escalation_status
                            ? null
                            : h.span.class("text-zinc-600").children("—")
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
