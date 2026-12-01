#!/usr/bin/env bash
# Renders every raster brand asset (PNGs, favicon.ico) from the canonical SVGs in
# assets/brand/svg, and refreshes the copies the embedded web UI serves.
#
# Requires: rsvg-convert (librsvg) and ImageMagick 7 (`magick`).
# Usage:    scripts/render-brand-assets.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
svg="$root/assets/brand/svg"
png="$root/assets/brand/png"
ui_public="$root/ui/public"

for tool in rsvg-convert magick; do
  command -v "$tool" >/dev/null 2>&1 || { echo "error: $tool is required" >&2; exit 1; }
done

mkdir -p "$png" "$ui_public"

render() { # render <svg-name> <out-name> <width> [height]
  local w="$3" h="${4:-$3}"
  rsvg-convert -w "$w" -h "$h" "$svg/$1.svg" -o "$png/$2.png"
}

for theme in "" "-dark"; do
  # App icon: pixel-snapped favicon masters below 48 px, the full tile above.
  render "favicon-16$theme" "app-icon$theme-16" 16
  render "favicon$theme" "app-icon$theme-32" 32
  for size in 48 64 128 180 192 256 512 1024; do
    render "app-icon$theme" "app-icon$theme-$size" "$size"
  done
  render "app-icon-paused$theme" "app-icon-paused$theme-512" 512

  for size in 64 256 1024; do
    render "mark$theme" "mark$theme-$size" "$size"
  done
  render "mark-paused$theme" "mark-paused$theme-256" 256

  # Lockup at 1x / 2x / 4x of its native size (pixel font stays crisp at integer scales).
  base_w="$(rsvg-convert "$svg/logo$theme.svg" | magick identify -format '%w' -)"
  base_h="$(rsvg-convert "$svg/logo$theme.svg" | magick identify -format '%h' -)"
  for scale in 1 2 4; do
    render "logo$theme" "logo$theme@${scale}x" "$((base_w * scale))" "$((base_h * scale))"
  done
done

for theme in dark light; do
  render "banner-$theme" "banner-$theme" 1280 320
  render "banner-$theme" "banner-$theme@2x" 2560 640
  render "og-$theme" "og-$theme" 1200 630
  render "social-preview-$theme" "social-preview-$theme" 1280 640
done

# Multi-resolution favicon.ico (dark tile reads well on light and dark tab bars).
magick "$png/app-icon-dark-16.png" "$png/app-icon-dark-32.png" "$png/app-icon-dark-48.png" \
  "$root/assets/brand/favicon.ico"

# Copies served by the embedded web UI (ui/public -> ui/dist).
cp "$svg/favicon-adaptive.svg" "$ui_public/favicon.svg"
cp "$root/assets/brand/favicon.ico" "$ui_public/favicon.ico"
cp "$png/app-icon-dark-180.png" "$ui_public/apple-touch-icon.png"

echo "rendered $(find "$png" -name '*.png' | wc -l) PNGs + favicon.ico into assets/brand"
