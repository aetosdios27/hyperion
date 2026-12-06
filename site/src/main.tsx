import { StrictMode, type CSSProperties } from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Closing } from "./Closing";
import { Comparison } from "./Comparison";
import { Demo } from "./Demo";
import { Features } from "./Features";
import { Footer } from "./Footer";
import { Header } from "./Header";
import { Hero } from "./Hero";
import { Limits } from "./Limits";
import { Section } from "./Section";
import "./index.css";

const toasterStyle = {
  "--normal-bg": "var(--surface)",
  "--normal-border": "var(--border-strong)",
  "--normal-text": "var(--fg)",
  "--border-radius": "8px",
  fontFamily: "var(--font-mono)",
  fontSize: "12px",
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
          title={
            <>
              The agent holds a <span className="pix">ghost</span>. The wire holds the key.
            </>
          }
          lede={
            <p>
              Run your agent through <code className="ic">hyp</code>. It sees <code className="ic">HYP_GHOST_*</code>{" "}
              placeholders; Hyperion swaps the real key in on the way out, pinned to the host it belongs to, and scrubs
              it from every reply. Anything your policy names waits for you. Try it:
            </p>
          }
        >
          <div className="mt-14">
            <Demo />
          </div>
        </Section>
        <div className="border-t border-border">
          <Comparison />
        </div>
        <div className="border-t border-border">
          <Features />
        </div>
        <div className="border-t border-border">
          <Limits />
        </div>
        <Closing />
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
