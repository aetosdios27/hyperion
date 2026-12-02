import "./index.css";
import { BrowserHost } from "@effect/ui/html";
import { Effect, Layer } from "effect";
import { App } from "./App.ts";
import { bootstrapOperatorSession } from "./api.ts";

async function boot(): Promise<void> {
  await bootstrapOperatorSession();
  const container = document.getElementById("app");
  if (container) {
    Effect.runFork(Layer.launch(BrowserHost.mount(App, {}, container)));
  }
}

void boot();

// Opening a fresh dashboard link (e.g. after a daemon restart) in an existing tab only changes
// the fragment. Store the new operator token, strip it, and reload so the audit feed and the
// WebSocket use it.
window.addEventListener("hashchange", () => {
  if (!new URLSearchParams(window.location.hash.slice(1)).has("token")) return;
  void bootstrapOperatorSession().then((stored) => {
    if (stored) window.location.reload();
  });
});
