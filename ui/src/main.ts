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
