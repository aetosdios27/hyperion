import { Command, Component, Subscription, UiSchema } from "@effect/ui";
import { Html } from "@effect/ui/html";
import { Effect, Queue, Schema, Stream } from "effect";
import {
  createEventsStream,
  decideEscalation,
  fetchAudit,
  fetchEscalation,
  fetchHealth,
} from "./api.ts";
import {
  buildStreamHref,
  isTerminalStatus,
  parseLocation,
  validateHeadersJson,
} from "./format.ts";
import {
  ApiErrorSchema,
  AuditActionSchema,
  AuditEventSchema,
  ConnectionStatusSchema,
  DecideActionSchema,
  EscalationDetailSchema,
  EscalationStatusSchema,
  EscalationSummarySchema,
  HeadersRecordSchema,
  HealthResponseSchema,
  RouteSchema,
  type AppRoute,
  type AuditEvent,
  type EscalationDetail,
  type EscalationSummary,
} from "./types.ts";
import { decisionShortcut, editDecisionPayload, editedBodyChange } from "./decisions.ts";
import { CommandStreamView } from "./views/CommandStreamView.ts";
import { EscalationDetailView } from "./views/EscalationDetailView.ts";

const ActionFilterSchema = Schema.Union([Schema.Literal("all"), AuditActionSchema]);

const AppModelSchema = Schema.Struct({
  route: RouteSchema,
  nowMs: Schema.Number,
  connection: ConnectionStatusSchema,
  health: Schema.NullOr(HealthResponseSchema),
  streamLoading: Schema.Boolean,
  streamError: Schema.NullOr(ApiErrorSchema),
  events: Schema.Array(AuditEventSchema),
  pendingEscalations: Schema.Array(EscalationSummarySchema),
  laggedSkipped: Schema.Number,
  actionFilter: ActionFilterSchema,
  searchQuery: Schema.String,
  detailLoading: Schema.Boolean,
  detail: Schema.NullOr(EscalationDetailSchema),
  detailError: Schema.NullOr(ApiErrorSchema),
  submitError: Schema.NullOr(ApiErrorSchema),
  submitting: Schema.Boolean,
  reason: Schema.String,
  editMode: Schema.Boolean,
  editedHeadersText: Schema.String,
  editedBodyText: Schema.String,
  rawBodyView: Schema.Boolean,
  detailsOpen: Schema.Boolean,
});
type AppModel = typeof AppModelSchema.Type;

const AppMessage = UiSchema.TaggedEnum({
  Ticked: { nowMs: Schema.Number },
  ChangedRoute: { route: RouteSchema },
  ClickedNavigate: { href: Schema.String },
  ClickedRefresh: {},
  ClickedDismissLag: {},
  ToggledMock: { mock: Schema.Boolean },
  ChangedActionFilter: { filter: ActionFilterSchema },
  UpdatedSearchQuery: { value: Schema.String },
  SucceededFetchHealth: { health: HealthResponseSchema },
  SucceededFetchAudit: {
    events: Schema.Array(AuditEventSchema),
    pendingEscalations: Schema.Array(EscalationSummarySchema),
  },
  FailedFetchAudit: { error: ApiErrorSchema },
  WsConnected: {},
  WsReconnecting: {},
  WsLocked: {},
  ReceivedAuditEvent: { event: AuditEventSchema },
  ReceivedEscalationCreated: { escalation: EscalationSummarySchema },
  ReceivedEscalationResolved: {
    id: Schema.String,
    status: EscalationStatusSchema,
    decidedAtMs: Schema.Number,
    reason: Schema.NullOr(Schema.String),
  },
  ReceivedLagged: { skipped: Schema.Number },
  SucceededFetchEscalation: { detail: EscalationDetailSchema },
  FailedFetchEscalation: { error: ApiErrorSchema },
  ClickedRetryEscalation: {},
  UpdatedReason: { value: Schema.String },
  ToggledEditMode: {},
  UpdatedEditedHeaders: { value: Schema.String },
  UpdatedEditedBody: { value: Schema.String },
  ToggledRawBody: {},
  ToggledDetails: {},
  ClickedCloseWindow: {},
  PressedShortcut: { key: Schema.Literals(["a", "A", "s", "d", "e", "escape"]) },
  ClickedApprove: {},
  ClickedApproveSession: {},
  ClickedDeny: {},
  ClickedEditApprove: {},
  SucceededDecide: {
    id: Schema.String,
    status: EscalationStatusSchema,
    decidedAtMs: Schema.Number,
  },
  FailedDecide: { error: ApiErrorSchema },
  CancelledDecide: {},
});

const LoadHealth = Command.make(
  "LoadHealth",
  { args: { mock: Schema.Boolean } },
  ({ mock }) =>
    Effect.promise(() => fetchHealth(mock)).pipe(
      Effect.map((res) =>
        res.ok ? AppMessage.SucceededFetchHealth({ health: res.data }) : Component.noop
      )
    )
);

const LoadAudit = Command.make(
  "LoadAudit",
  { args: { mock: Schema.Boolean } },
  ({ mock }) =>
    Effect.promise(() => fetchAudit(100, mock)).pipe(
      Effect.map((res) =>
        res.ok
          ? AppMessage.SucceededFetchAudit({
              events: res.data.events,
              pendingEscalations: res.data.pending_escalations,
            })
          : AppMessage.FailedFetchAudit({ error: res.error })
      )
    )
);

const LoadEscalation = Command.make(
  "LoadEscalation",
  {
    args: {
      id: Schema.String,
      token: Schema.NullOr(Schema.String),
      mock: Schema.Boolean,
    },
  },
  ({ id, token, mock }) =>
    Effect.promise(() => fetchEscalation(id, token, mock)).pipe(
      Effect.map((res) =>
        res.ok
          ? AppMessage.SucceededFetchEscalation({ detail: res.data })
          : AppMessage.FailedFetchEscalation({ error: res.error })
      )
    )
);

const SubmitDecision = Command.make(
  "SubmitDecision",
  {
    args: {
      id: Schema.String,
      token: Schema.NullOr(Schema.String),
      mock: Schema.Boolean,
      action: DecideActionSchema,
      reason: Schema.NullOr(Schema.String),
      editedHeaders: Schema.NullOr(HeadersRecordSchema),
      editedBody: Schema.NullOr(Schema.String),
      rememberSession: Schema.Boolean,
      confirmDestructive: Schema.optional(Schema.Boolean),
    },
  },
  ({ id, token, mock, action, reason, editedHeaders, editedBody, rememberSession, confirmDestructive }) =>
    Effect.promise(async () => {
      if (confirmDestructive && !window.confirm("Approve this destructive request?")) {
        return null;
      }
      return decideEscalation(
        id,
        token,
        action === "edit"
          ? editDecisionPayload(editedHeaders, editedBody, reason)
          : {
              action,
              reason,
              ...(rememberSession ? { remember_session: true } : {}),
            },
        mock
      );
    }).pipe(
      Effect.map((res) => {
        if (res === null) return AppMessage.CancelledDecide();
        return res.ok
          ? AppMessage.SucceededDecide({
              id: res.data.id,
              status: res.data.status,
              decidedAtMs: res.data.decided_at_ms,
            })
          : AppMessage.FailedDecide({ error: res.error });
      })
    )
);

const PushHistory = Command.make(
  "PushHistory",
  { args: { href: Schema.String } },
  ({ href }) =>
    Effect.sync(() => {
      window.history.pushState(null, "", href);
      const next = parseLocation(window.location.pathname, window.location.search);
      return AppMessage.ChangedRoute({ route: next });
    })
);

const CloseWindow = Command.make("CloseWindow", { args: {} }, () =>
  Effect.sync(() => {
    window.close();
    return Component.noop;
  })
);

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return target.isContentEditable;
}

function keydownStream(): Stream.Stream<typeof AppMessage.Type, never, never> {
  return Stream.callback<typeof AppMessage.Type>((queue) =>
    Effect.sync(() => {
      const handler = (event: KeyboardEvent) => {
        if (event.metaKey || event.ctrlKey || event.altKey || event.repeat) return;
        if (isEditableElement(event.target) || isEditableElement(document.activeElement)) return;
        const lower = event.key.toLowerCase();
        if (lower === "a" || lower === "s" || lower === "d" || lower === "e" || lower === "escape") {
          const key = event.shiftKey && event.key === "A" ? "A" : lower;
          Effect.runSync(Queue.offer(queue, AppMessage.PressedShortcut({ key })));
        }
      };
      window.addEventListener("keydown", handler);
      return Effect.sync(() => {
        window.removeEventListener("keydown", handler);
      });
    })
  );
}

function popstateStream(): Stream.Stream<typeof AppMessage.Type, never, never> {
  return Stream.callback<typeof AppMessage.Type>((queue) =>
    Effect.sync(() => {
      const handler = () => {
        const route = parseLocation(window.location.pathname, window.location.search);
        Effect.runSync(Queue.offer(queue, AppMessage.ChangedRoute({ route })));
      };
      window.addEventListener("popstate", handler);
      return Effect.sync(() => {
        window.removeEventListener("popstate", handler);
      });
    })
  );
}

function upsertEvent(events: ReadonlyArray<AuditEvent>, incoming: AuditEvent): ReadonlyArray<AuditEvent> {
  const idx = events.findIndex((e) => e.id === incoming.id);
  if (idx === -1) {
    return [incoming, ...events].slice(0, 200);
  }
  const copy = [...events];
  copy[idx] = incoming;
  return copy;
}

function upsertEscalation(
  list: ReadonlyArray<EscalationSummary>,
  incoming: EscalationSummary
): ReadonlyArray<EscalationSummary> {
  const without = list.filter((e) => e.id !== incoming.id);
  return incoming.status === "pending" ? [incoming, ...without] : without;
}

function initialModelForRoute(route: AppRoute): AppModel {
  return {
    route,
    nowMs: Date.now(),
    connection: route.mock ? "mock" : "reconnecting",
    health: null,
    streamLoading: route._tag === "Stream",
    streamError: null,
    events: [],
    pendingEscalations: [],
    laggedSkipped: 0,
    actionFilter: "all",
    searchQuery: "",
    detailLoading: route._tag === "Escalate",
    detail: null,
    detailError: null,
    submitError: null,
    submitting: false,
    reason: "",
    editMode: false,
    editedHeadersText: "{}",
    editedBodyText: "",
    rawBodyView: false,
    detailsOpen: false,
  };
}

function commandsForRoute(route: AppRoute) {
  if (route._tag === "Stream") {
    return [LoadHealth.make({ mock: route.mock }), LoadAudit.make({ mock: route.mock })] as const;
  }
  return [
    LoadEscalation.make({
      id: route.id,
      token: route.token,
      mock: route.mock,
    }),
  ] as const;
}

export const App = Html.component({
  name: "HyperionApp",
  model: AppModelSchema,
  message: AppMessage,
}).make({
  init: ($) => {
    const route = parseLocation(window.location.pathname, window.location.search);
    const model = initialModelForRoute(route);
    const cmds = commandsForRoute(route);
    let step = $.set(model);
    for (const cmd of cmds) {
      step = step.run(cmd);
    }
    return step;
  },

  subscriptions: ({ model }) => [
    Subscription.make(
      "clock",
      Stream.tick("1 second").pipe(Stream.map(() => AppMessage.Ticked({ nowMs: Date.now() })))
    ),
    Subscription.make("popstate", popstateStream()),
    model.route._tag === "Escalate" &&
      Subscription.make("keydown", keydownStream()),
    !model.route.mock &&
      model.route._tag === "Stream" &&
      Subscription.make(
        "ws-events",
        createEventsStream().pipe(
          Stream.map((ev) => {
            switch (ev._tag) {
              case "Connected":
                return AppMessage.WsConnected();
              case "Reconnecting":
                return AppMessage.WsReconnecting();
              case "Locked":
                return AppMessage.WsLocked();
              case "Message":
                switch (ev.payload.type) {
                  case "audit_event":
                    return AppMessage.ReceivedAuditEvent({ event: ev.payload.event });
                  case "escalation_created":
                    return AppMessage.ReceivedEscalationCreated({
                      escalation: ev.payload.escalation,
                    });
                  case "escalation_resolved":
                    return AppMessage.ReceivedEscalationResolved({
                      id: ev.payload.id,
                      status: ev.payload.status,
                      decidedAtMs: ev.payload.decided_at_ms,
                      reason: ev.payload.reason,
                    });
                  case "lagged":
                    return AppMessage.ReceivedLagged({ skipped: ev.payload.skipped });
                }
            }
          })
        )
      ),
  ],

  update: ($, message) => {
    switch (message._tag) {
      case "Ticked":
        return $.evolve({ nowMs: message.nowMs });

      case "ClickedNavigate":
        return $.run(PushHistory.make({ href: message.href }));

      case "ChangedRoute": {
        const route = message.route;
        const base = $.evolve({
          route,
          connection: route.mock ? "mock" : $.model.connection === "mock" ? "reconnecting" : $.model.connection,
          streamLoading: route._tag === "Stream",
          streamError: null,
          detailLoading: route._tag === "Escalate",
          detail: route._tag === "Escalate" ? null : $.model.detail,
          detailError: null,
          submitError: null,
          submitting: false,
          reason: "",
          editMode: false,
          editedHeadersText: "{}",
          editedBodyText: "",
          rawBodyView: false,
          detailsOpen: false,
        });
        let step = base;
        for (const cmd of commandsForRoute(route)) {
          step = step.run(cmd);
        }
        return step;
      }

      case "ToggledMock": {
        const href = buildStreamHref(message.mock);
        return $.run(PushHistory.make({ href }));
      }

      case "ClickedRefresh":
        return $.evolve({
          streamLoading: true,
          streamError: null,
          laggedSkipped: 0,
        })
          .run(LoadHealth.make({ mock: $.model.route.mock }))
          .run(LoadAudit.make({ mock: $.model.route.mock }));

      case "ClickedDismissLag":
        return $.evolve({ laggedSkipped: 0 });

      case "ChangedActionFilter":
        return $.evolve({ actionFilter: message.filter });

      case "UpdatedSearchQuery":
        return $.evolve({ searchQuery: message.value });

      case "SucceededFetchHealth":
        return $.evolve({ health: message.health });

      case "SucceededFetchAudit":
        return $.evolve({
          streamLoading: false,
          streamError: null,
          events: message.events,
          pendingEscalations: message.pendingEscalations,
        });

      case "FailedFetchAudit":
        return $.evolve({
          streamLoading: false,
          streamError: message.error,
        });

      case "WsConnected":
        return $.evolve({ connection: "connected" });

      case "WsReconnecting":
        return $.evolve({
          connection: $.model.route.mock ? "mock" : "reconnecting",
        });

      case "WsLocked":
        return $.evolve({ connection: "locked" });

      case "ReceivedAuditEvent":
        return $.evolve({
          events: (prev) => upsertEvent(prev, message.event),
        });

      case "ReceivedEscalationCreated":
        return $.evolve({
          pendingEscalations: (prev) => upsertEscalation(prev, message.escalation),
        });

      case "ReceivedEscalationResolved":
        return $.evolve({
          pendingEscalations: (prev) => prev.filter((e) => e.id !== message.id),
          events: (prev) =>
            prev.map((ev) =>
              ev.escalation_id === message.id
                ? {
                    ...ev,
                    escalation_status: message.status,
                  }
                : ev
            ),
        });

      case "ReceivedLagged":
        return $.evolve({
          laggedSkipped: (n) => n + message.skipped,
        });

      case "SucceededFetchEscalation":
        return $.evolve({
          detailLoading: false,
          detail: message.detail,
          detailError: null,
          submitError: null,
          editedHeadersText: JSON.stringify(message.detail.headers, null, 2),
          editedBodyText: message.detail.body_preview ?? "",
        });

      case "FailedFetchEscalation":
        return $.evolve({
          detailLoading: false,
          detailError: message.error,
        });

      case "ClickedRetryEscalation":
        if ($.model.route._tag !== "Escalate") return $.model;
        return $.evolve({ detailLoading: true, detailError: null }).run(
          LoadEscalation.make({
            id: $.model.route.id,
            token: $.model.route.token,
            mock: $.model.route.mock,
          })
        );

      case "UpdatedReason":
        return $.evolve({ reason: message.value });

      case "ToggledEditMode":
        return $.evolve({ editMode: (v) => !v, submitError: null });

      case "UpdatedEditedHeaders":
        return $.evolve({ editedHeadersText: message.value });

      case "UpdatedEditedBody":
        return $.evolve({ editedBodyText: message.value });

      case "ToggledRawBody":
        return $.evolve({ rawBodyView: (v) => !v });

      case "ToggledDetails":
        return $.evolve({ detailsOpen: (v) => !v });

      case "ClickedCloseWindow":
        return $.run(CloseWindow.make({}));

      case "PressedShortcut": {
        if ($.model.route._tag !== "Escalate" || !$.model.detail) {
          return $.model;
        }
        const detail = $.model.detail;
        if (message.key === "escape") {
          if (isTerminalStatus(detail.status)) {
            return $.run(CloseWindow.make({}));
          }
          if ($.model.editMode) {
            return $.evolve({ editMode: false, submitError: null });
          }
          return $.model;
        }

        const isPendingAndActive =
          detail.status === "pending" &&
          detail.expires_at_ms > $.model.nowMs &&
          !$.model.submitting;

        if (!isPendingAndActive) {
          return $.model;
        }

        if (message.key === "e") {
          return $.evolve({ editMode: (v) => !v, submitError: null });
        }

        // No capability token means the operator arrived from the dashboard; the in-memory
        // operator credential authorizes the decision.
        const token = $.model.route.token;

        const trimmedReason = $.model.reason.trim();
        const decision = decisionShortcut(message.key, detail.destructive === true);
        if (!decision) return $.model;
        return $.evolve({ submitting: true, submitError: null }).run(
          SubmitDecision.make({
            id: $.model.route.id,
            token,
            mock: $.model.route.mock,
            ...decision,
            reason: trimmedReason.length > 0 ? trimmedReason : null,
            editedHeaders: null,
            editedBody: null,
          })
        );
      }

      case "ClickedApprove": {
        if ($.model.route._tag !== "Escalate" || $.model.submitting) {
          return $.model;
        }
        const trimmedReason = $.model.reason.trim();
        return $.evolve({ submitting: true, submitError: null }).run(
          SubmitDecision.make({
            id: $.model.route.id,
            token: $.model.route.token,
            mock: $.model.route.mock,
            action: "approve",
            reason: trimmedReason.length > 0 ? trimmedReason : null,
            editedHeaders: null,
            editedBody: null,
            rememberSession: false,
            confirmDestructive: $.model.detail?.destructive === true,
          })
        );
      }

      case "ClickedApproveSession": {
        if ($.model.route._tag !== "Escalate" || $.model.submitting || $.model.detail?.destructive) {
          return $.model;
        }
        const trimmedReason = $.model.reason.trim();
        return $.evolve({ submitting: true, submitError: null }).run(
          SubmitDecision.make({
            id: $.model.route.id,
            token: $.model.route.token,
            mock: $.model.route.mock,
            action: "approve",
            reason: trimmedReason.length > 0 ? trimmedReason : null,
            editedHeaders: null,
            editedBody: null,
            rememberSession: true,
          })
        );
      }

      case "ClickedDeny": {
        if ($.model.route._tag !== "Escalate" || $.model.submitting) {
          return $.model;
        }
        const trimmedReason = $.model.reason.trim();
        return $.evolve({ submitting: true, submitError: null }).run(
          SubmitDecision.make({
            id: $.model.route.id,
            token: $.model.route.token,
            mock: $.model.route.mock,
            action: "deny",
            reason: trimmedReason.length > 0 ? trimmedReason : null,
            editedHeaders: null,
            editedBody: null,
            rememberSession: false,
          })
        );
      }

      case "ClickedEditApprove": {
        if ($.model.route._tag !== "Escalate" || $.model.submitting) {
          return $.model;
        }
        const parsedHeaders = validateHeadersJson($.model.editedHeadersText);
        if (!parsedHeaders.ok) {
          return $.evolve({
            submitError: {
              kind: "bad_request",
              status: 400,
              message: parsedHeaders.error,
            },
          });
        }
        const trimmedReason = $.model.reason.trim();
        return $.evolve({ submitting: true, submitError: null }).run(
          SubmitDecision.make({
            id: $.model.route.id,
            token: $.model.route.token,
            mock: $.model.route.mock,
            action: "edit",
            reason: trimmedReason.length > 0 ? trimmedReason : null,
            editedHeaders: parsedHeaders.headers,
            editedBody: editedBodyChange($.model.detail?.body_preview ?? null, $.model.editedBodyText),
            rememberSession: false,
            confirmDestructive: $.model.detail?.destructive === true,
          })
        );
      }

      case "SucceededDecide": {
        const trimmedReason = $.model.reason.trim();
        const nextDetail: EscalationDetail | null = $.model.detail
          ? {
              ...$.model.detail,
              status: message.status,
              decided_at_ms: message.decidedAtMs,
              decision_reason: trimmedReason.length > 0 ? trimmedReason : $.model.detail.decision_reason,
            }
          : null;
        return $.evolve({
          submitting: false,
          submitError: null,
          editMode: false,
          detail: nextDetail,
        });
      }

      case "CancelledDecide":
        return $.evolve({ submitting: false });

      case "FailedDecide":
        return $.evolve({
          submitting: false,
          submitError: message.error,
        });
    }
  },

  view: (h, model) => {
    if (model.route._tag === "Escalate") {
      return EscalationDetailView(h, {
        id: model.route.id,
        token: model.route.token,
        mock: model.route.mock,
        loading: model.detailLoading,
        detail: model.detail,
        error: model.detailError,
        submitError: model.submitError,
        submitting: model.submitting,
        nowMs: model.nowMs,
        reason: model.reason,
        editMode: model.editMode,
        editedHeadersText: model.editedHeadersText,
        editedBodyText: model.editedBodyText,
        rawBodyView: model.rawBodyView,
        detailsOpen: model.detailsOpen,
        onNavigate: (href) => AppMessage.ClickedNavigate({ href }),
        onRetry: AppMessage.ClickedRetryEscalation(),
        onReasonChange: (value) => AppMessage.UpdatedReason({ value }),
        onToggleEditMode: AppMessage.ToggledEditMode(),
        onEditedHeadersChange: (value) => AppMessage.UpdatedEditedHeaders({ value }),
        onEditedBodyChange: (value) => AppMessage.UpdatedEditedBody({ value }),
        onToggleRawBody: AppMessage.ToggledRawBody(),
        onToggleDetails: AppMessage.ToggledDetails(),
        onCloseWindow: AppMessage.ClickedCloseWindow(),
        onApprove: AppMessage.ClickedApprove(),
        onApproveSession: AppMessage.ClickedApproveSession(),
        onDeny: AppMessage.ClickedDeny(),
        onEditApprove: AppMessage.ClickedEditApprove(),
      });
    }

    return CommandStreamView(h, {
      mock: model.route.mock,
      connection: model.connection,
      health: model.health,
      loading: model.streamLoading,
      error: model.streamError,
      events: model.events,
      pendingEscalations: model.pendingEscalations,
      laggedSkipped: model.laggedSkipped,
      actionFilter: model.actionFilter,
      searchQuery: model.searchQuery,
      nowMs: model.nowMs,
      onRefresh: AppMessage.ClickedRefresh(),
      onDismissLag: AppMessage.ClickedDismissLag(),
      onToggleMock: (nextMock) => AppMessage.ToggledMock({ mock: nextMock }),
      onFilterChange: (filter) => AppMessage.ChangedActionFilter({ filter }),
      onSearchChange: (value) => AppMessage.UpdatedSearchQuery({ value }),
      onNavigate: (href) => AppMessage.ClickedNavigate({ href }),
    });
  },
});
