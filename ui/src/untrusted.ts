/**
 * Dashboard port of `hyperion_core::untrusted::sanitize_untrusted_line`. Keep the two in sync:
 * the Rust test `shared_vectors_match_dashboard_sanitizer` lists the vectors both must satisfy.
 */

export const UNTRUSTED_AGENT_CONTEXT_LABEL = "untrusted agent context";
export const MAX_AGENT_CONTEXT_CHARS = 280;
export const MAX_HEADLINE_CHARS = 160;

const ESC = 0x1b;
const BEL = 0x07;
const C1_CSI = 0x9b;
const C1_ST = 0x9c;

const isC1StringStart = (cp: number): boolean =>
  cp === 0x90 || cp === 0x98 || cp === 0x9d || cp === 0x9e || cp === 0x9f;

const isControl = (cp: number): boolean => cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f);

const isInvisibleFormatting = (cp: number): boolean =>
  cp === 0x061c ||
  cp === 0x180e ||
  (cp >= 0x200b && cp <= 0x200f) ||
  (cp >= 0x202a && cp <= 0x202e) ||
  (cp >= 0x2060 && cp <= 0x2064) ||
  (cp >= 0x2066 && cp <= 0x2069) ||
  cp === 0xfeff;

function stripEscapes(input: string): string {
  const cps = Array.from(input, (c) => c.codePointAt(0) ?? 0);
  let out = "";
  let i = 0;
  // Params 0x30..=0x3F, intermediates 0x20..=0x2F, one final 0x40..=0x7E; anything else is
  // left for the outer loop (an incomplete CSI must not swallow the next sequence's ESC).
  const skipCsi = () => {
    while (i < cps.length && cps[i]! >= 0x30 && cps[i]! <= 0x3f) i++;
    while (i < cps.length && cps[i]! >= 0x20 && cps[i]! <= 0x2f) i++;
    if (i < cps.length && cps[i]! >= 0x40 && cps[i]! <= 0x7e) i++;
  };
  // String payload up to BEL, C1 ST, or `ESC \`. Any other ESC ends the (unterminated) string
  // WITHOUT being consumed, so the outer loop handles the sequence it introduces.
  const skipString = () => {
    while (i < cps.length) {
      const c = cps[i]!;
      if (c === BEL || c === C1_ST) {
        i++;
        return;
      }
      if (c === ESC) {
        if (cps[i + 1] === 0x5c /* \ */) i += 2;
        return;
      }
      i++;
    }
  };
  while (i < cps.length) {
    const c = cps[i++]!;
    if (c === ESC) {
      const next = i < cps.length ? cps[i]! : -1;
      if (next === 0x5b /* [ */) {
        i++;
        skipCsi();
      } else if ([0x5d, 0x50, 0x58, 0x5e, 0x5f].includes(next)) {
        i++;
        skipString();
      } else if (next >= 0x20 && next <= 0x2f) {
        // nF escapes (e.g. ISO-2022 `ESC ( B`): intermediates 0x20..=0x2F, then one final byte
        // 0x30..=0x7E. Any other character is left for the outer loop.
        while (i < cps.length && cps[i]! >= 0x20 && cps[i]! <= 0x2f) i++;
        if (i < cps.length && cps[i]! >= 0x30 && cps[i]! <= 0x7e) i++;
      } else if (next >= 0x30 && next <= 0x7e) {
        i++; // Two-character Fp/Fe/Fs escape (ESC 7, ESC c, ...).
      }
      // Otherwise a bare ESC: drop only the ESC and leave the next character for the outer loop.
    } else if (c === C1_CSI) {
      skipCsi();
    } else if (isC1StringStart(c)) {
      skipString();
    } else if (isControl(c)) {
      out += " ";
    } else if (!isInvisibleFormatting(c)) {
      out += String.fromCodePoint(c);
    }
  }
  return out;
}

/** Strips escapes, control and invisible characters, collapses whitespace, and caps length. */
export function sanitizeUntrustedLine(input: string, maxChars: number): string {
  const clean = stripEscapes(input).replace(/\s+/gu, " ").trim();
  const chars = Array.from(clean);
  if (chars.length <= maxChars) return clean;
  if (maxChars <= 0) return "";
  return `${chars.slice(0, maxChars - 1).join("").trimEnd()}…`;
}

/** Sanitized agent free text (reason, description, ...), or null when nothing remains. */
export function sanitizeAgentText(input: string): string | null {
  const clean = sanitizeUntrustedLine(input, MAX_AGENT_CONTEXT_CHARS);
  return clean.length > 0 ? clean : null;
}
