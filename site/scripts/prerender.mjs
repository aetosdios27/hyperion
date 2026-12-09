import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const rootDir = path.resolve(import.meta.dirname, "..");
const distDir = path.join(rootDir, "dist");
const ssrDir = path.join(rootDir, "dist-ssr");

// Minimal browser globals for components that read matchMedia during render.
if (typeof globalThis.matchMedia === "undefined") {
  globalThis.matchMedia = () => ({
    matches: false,
    media: "",
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => false,
  });
}

const ssrBundle = path.join(ssrDir, "entry-ssr.js");
const { renderHome, renderSecurity } = await import(pathToFileURL(ssrBundle).href);

const pages = [
  { file: path.join(distDir, "index.html"), render: renderHome, name: "/" },
  { file: path.join(distDir, "security", "index.html"), render: renderSecurity, name: "/security" },
];

for (const { file, render, name } of pages) {
  const html = fs.readFileSync(file, "utf8");
  if (!html.includes("<!--app-html-->")) {
    throw new Error(`Missing <!--app-html--> marker in ${file}`);
  }
  const rendered = render();
  const out = html.replace("<!--app-html-->", rendered);
  fs.writeFileSync(file, out, "utf8");
  console.log(`prerendered ${name} (${rendered.length.toLocaleString()} bytes of static HTML)`);
}

fs.rmSync(ssrDir, { recursive: true, force: true });
