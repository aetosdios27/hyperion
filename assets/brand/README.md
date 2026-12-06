# Hyperion brand assets

The mark is a 3×3 dot grid forming an **H**: left column, right column and the centre dot
are ink; the top and bottom centre dots are muted. The wordmark is set in
[Geist Pixel Square](https://vercel.com/font) (SIL Open Font License, © Vercel in
collaboration with basement.studio). All text in these files is converted to outlines,
so nothing depends on the font being installed.

Every asset ships in a **light** version (dark ink, for light backgrounds) and a **dark**
version (light ink, for dark backgrounds). Files without a theme suffix are the light
version; `-dark` files are for dark backgrounds. Banners, OG images and social previews
spell out `-light` / `-dark`.

## Which file to use

| Need | File |
| --- | --- |
| Logo (mark + wordmark) | `svg/logo.svg`, `svg/logo-dark.svg`; PNGs at `png/logo@{1,2,4}x.png` |
| Mark alone | `svg/mark.svg`, `svg/mark-dark.svg`; PNGs at 64 / 256 / 1024 |
| App icon (tile) | `svg/app-icon.svg`, `svg/app-icon-dark.svg`; PNGs at 16–1024 |
| Favicon | `favicon.ico` (16/32/48), `svg/favicon-adaptive.svg` (follows the browser theme) |
| README banner | `png/readme-cover.png` (3200×880, dark, transparent rounded corners; source `src/readme-cover.html`) |
| Compact header | `svg/banner-light.svg` + `svg/banner-dark.svg` in a `<picture>` |
| Link previews (Open Graph) | `png/og-light.png`, `png/og-dark.png` (1200×630) |
| GitHub social preview | `png/social-preview-dark.png` or `-light` (1280×640; upload in repo Settings) |
| "Waiting for approval" state | `svg/mark-paused*.svg`, `svg/app-icon-paused*.svg` |

## Colors

| Token | Dark | Light |
| --- | --- | --- |
| Ground | `#0B0C0E` | `#F4F2ED` |
| Ink | `#ECEAE4` | `#0B0C0E` |
| Off-dot | `#4A4D55` | `#C9C6BF` |
| Muted text | `#8B909A` | `#5C6169` |
| Phosphor (accent) | `#C8FF3D` | `#C8FF3D` fill · `#4A6600` as text |
| Signal (amber) | `#F59E0B` | `#F59E0B` |

**Phosphor** is the brand accent: calls to action, links, focus rings, highlights. On light
backgrounds use `#C8FF3D` only as a fill (with ink text on it) and `#4A6600` for accent
text, which keeps text contrast above 4.5:1.

**Amber** means *a human is needed*. It appears only in the paused state (the centre dot of
the mark) and the frozen-request chip, never as decoration. Phosphor and amber never
stand in for each other.

## Rules

- Keep the dot grid exact: centres on a 5 / 12 / 19 grid of 24, radius 2.35. Don't
  recolour individual dots except the paused centre.
- In the lockup the dot grid spans exactly from the wordmark's baseline to its
  ascender. Don't rescale the two parts independently.
- Geist Pixel sits on a 38/1000 em grid. Scale the logo and banners only by whole
  multiples (the `@2x` / `@4x` PNGs) to keep the pixels crisp.
- In the terminal, the mark is text: `●·● ●●● ●·●`.

## Regenerating

The SVGs in `svg/` are the source of truth. After editing them, run:

```bash
scripts/render-brand-assets.sh   # needs rsvg-convert + ImageMagick 7
```

This re-renders every PNG and `favicon.ico`, and refreshes the favicon copies the
embedded web UI serves from `ui/public/`.

### README cover

`png/readme-cover.png` is a 1600×440 banner rendered at 2x from `src/readme-cover.html` with
headless Chromium. It uses the site's Geist, Geist Mono and Geist Pixel fonts from
`site/public/fonts/`, an obsidian ground (`#09090B`) inside a 16px rounded frame with a hairline
border, and a single violet accent (`#7C5CFF`) for the paused request. The corners are transparent
so it sits cleanly in both GitHub themes. Keep it to the lockup, one mono line and one callout:
the README body carries the explanation. The mosaic is seeded, so re-renders are identical:

```bash
chromium --headless=new --hide-scrollbars --force-device-scale-factor=2 \
  --default-background-color=00000000 \
  --window-size=1600,440 --virtual-time-budget=4000 \
  --screenshot=assets/brand/png/readme-cover.png \
  "file://$PWD/assets/brand/src/readme-cover.html"
```
