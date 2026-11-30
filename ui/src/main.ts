import "./index.css";
import { BrowserHost } from "@effect/ui/html";
import { Effect, Layer } from "effect";
import { App } from "./App.ts";

const container = document.getElementById("app");
if (container) {
  Effect.runFork(Layer.launch(BrowserHost.mount(App, {}, container)));
}
