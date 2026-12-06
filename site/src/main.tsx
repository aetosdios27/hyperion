import { StrictMode, type CSSProperties } from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { BringProject } from "./BringProject";
import { Catches } from "./Catches";
import { Demo } from "./Demo";
import { Footer } from "./Footer";
import { Header } from "./Header";
import { Hero } from "./Hero";
import { Install } from "./Install";
import { Section } from "./Section";
import { Solved } from "./Solved";
import { Teams } from "./Teams";
import { Trust } from "./Trust";
import { WorksWith } from "./WorksWith";
import "./index.css";

const toasterStyle = {
  "--normal-bg": "var(--surface)",
  "--normal-border": "var(--border-strong)",
  "--normal-text": "var(--fg)",
  "--border-radius": "8px",
  fontFamily: "var(--font-mono)",
  fontSize: "13px",
} as CSSProperties;

const root = document.getElementById("root");
if (!root) throw new Error("#root is missing from index.html");

createRoot(root).render(
  <StrictMode>
    <TooltipProvider>
      <Header />
      <main>
        <Hero />
        <Section
          id="how"
          n="01"
          label="how it works"
          layout="stack"
          rule={false}
          title="The agent holds a ghost. The wire holds the key."
          lede={
            <p>
              Run your agent through <code className="ic">hyp</code>. It sees <code className="ic">HYP_GHOST_*</code>{" "}
              placeholders; Hyperion swaps the real key in on the way out, pinned to the host it belongs to, and scrubs
              it from that request's reply. Anything your policy names waits for you.
            </p>
          }
        >
          <div className="mt-14">
            <Demo />
          </div>
        </Section>
        <BringProject />
        <Catches />
        <WorksWith />
        <Solved />
        <Trust />
        <Teams />
        <Install />
      </main>
      <Footer />
      <Toaster
        position="bottom-center"
        theme="dark"
        duration={2000}
        style={toasterStyle}
        toastOptions={{ style: { boxShadow: "none" } }}
      />
    </TooltipProvider>
  </StrictMode>,
);
