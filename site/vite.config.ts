import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

const page = (path: string) => new URL(path, import.meta.url).pathname;

export default defineConfig({
  // Relative URLs so the build works under the GitHub Pages path /hyperion/.
  base: "./",
  // Multi-page: no SPA fallback, so a missing page 404s in dev/preview like it does on Vercel.
  appType: "mpa",
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": page("./src") },
  },
  ssr: {
    noExternal: ["@scritto/core", "@scritto/react"],
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // Multi-page build. security/index.html is emitted as dist/security/index.html,
    // so /security resolves as a directory index on Vercel without cleanUrls or a rewrite.
    rolldownOptions: {
      input: {
        main: page("./index.html"),
        security: page("./security/index.html"),
      },
    },
  },
});
