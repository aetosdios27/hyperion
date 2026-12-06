import "./index.css";
import { BrowserHost } from "@effect/ui/html";
import { Effect, Fiber, Layer } from "effect";
import { App } from "./App.ts";
import { bootstrapOperatorSession } from "./api.ts";

const mount = (container: HTMLElement) =>
  Effect.runFork(Layer.launch(BrowserHost.mount(App, {}, container)));

async function boot(): Promise<void> {
  await bootstrapOperatorSession();
  const container = document.getElementById("app");
  if (!container) return;

  let app = mount(container);
  // A browser can reuse an existing tab when opening a dashboard link.
  window.addEventListener("hashchange", () => {
    void bootstrapOperatorSession().then(async (signedIn) => {
      if (!signedIn) return;
      await Effect.runPromise(Fiber.interrupt(app));
      app = mount(container);
    });
  });
}

void boot();
