import { StrictMode, type CSSProperties } from "react";
import { createRoot } from "react-dom/client";
import { Toaster } from "sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Demo } from "./Demo";
import { Dither } from "./Dither";
import { Footer } from "./Footer";
import { Guarantees } from "./Guarantees";
import { Header } from "./Header";
import { Hero } from "./Hero";
import { HowItWorks } from "./HowItWorks";
import { Policy } from "./Policy";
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
      <Dither />
      <div className="mx-auto w-full max-w-[672px] px-4">
        <Header />
        <main className="flex flex-col gap-[72px] pt-14">
          <Hero />
          <Demo />
          <HowItWorks />
          <Guarantees />
          <Policy />
        </main>
        <Footer />
      </div>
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
