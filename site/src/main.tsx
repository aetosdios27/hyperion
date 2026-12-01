import { StrictMode, type CSSProperties } from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Closing } from "./Closing";
import { Demo } from "./Demo";
import { Features } from "./Features";
import { Footer } from "./Footer";
import { Header } from "./Header";
import { Hero } from "./Hero";
import { Limits } from "./Limits";
import { Numbers } from "./Numbers";
import "./index.css";

// The inline script in index.html sets data-theme from ?theme=; otherwise follow the system.
const forced = document.documentElement.dataset.theme;
const toastTheme = forced === "light" || forced === "dark" ? forced : "system";

const toasterStyle = {
  "--normal-bg": "color-mix(in srgb, var(--fg) 4%, var(--bg))",
  "--normal-border": "var(--border)",
  "--normal-text": "var(--fg)",
  "--border-radius": "8px",
  fontFamily: "var(--font-sans)",
} as CSSProperties;

const root = document.getElementById("root");
if (!root) throw new Error("#root is missing from index.html");

createRoot(root).render(
  <StrictMode>
    <TooltipProvider>
      <Header />
      <main className="flex flex-col gap-24 sm:gap-32">
        <div className="flex flex-col gap-12 sm:gap-14">
          <Hero />
          <Demo />
        </div>
        <Features />
        <Numbers />
        <Limits />
        <Closing />
      </main>
      <Footer />
      <Toaster
        position="bottom-center"
        theme={toastTheme}
        duration={2000}
        style={toasterStyle}
        toastOptions={{ style: { boxShadow: "none" } }}
      />
    </TooltipProvider>
  </StrictMode>,
);
