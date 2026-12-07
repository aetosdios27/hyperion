# Hyperion docs

Source for [docs.runhyperion.dev](https://docs.runhyperion.dev): a [Fumadocs](https://fumadocs.dev) site on Next.js (App Router) and Tailwind v4.

```bash
cd docs
bun install
bun run dev        # http://localhost:3000
bun run build      # production build
bun run typecheck
```

Pages live in `content/docs/`. Sidebar order and groups come from the `meta.json` files there. MDX can use `Callout`, `Cards`/`Card`, `Tabs`/`Tab`, `Steps`/`Step` and `Accordions`/`Accordion` without imports.

Agents can read any page as Markdown at `<page>.md` (for example `/quickstart.md`), or everything at `/llms.txt` and `/llms-full.txt`.

## Deploy

Import the repo in Vercel and set **Root Directory** to `docs`. `vercel.json` pins the Next.js preset and Bun. Then add `docs.runhyperion.dev` as the project domain.

`demo-15s.sh` is the launch demo script, not part of the site.
