//! Sanitization for agent-controlled text shown on out-of-band approval surfaces.
//!
//! Everything derived from the agent (request method/host/path, free-text body fields such as a
//! Stripe refund `reason`, MCP tool arguments) is attacker-controlled under Hyperion's threat
//! model. Before such text reaches an operator's terminal (`hyp prompt`), Slack, or the MCP
//! tool result, it is stripped of ANSI/terminal escape sequences, control characters and Unicode
//! bidi/zero-width tricks, collapsed to one line, and length-capped.

/// Label that must accompany agent-supplied free text on approval surfaces.
pub const UNTRUSTED_AGENT_CONTEXT_LABEL: &str = "untrusted agent context";

/// Default cap (in characters) for agent-supplied free text such as a reason or summary.
pub const MAX_AGENT_CONTEXT_CHARS: usize = 280;

const ESC: char = '\u{1b}';
const BEL: char = '\u{07}';
const C1_CSI: char = '\u{9b}';
const C1_ST: char = '\u{9c}';

/// C1 string introducers: DCS, SOS, OSC, PM, APC. Their payload runs until BEL or ST.
fn is_c1_string_start(c: char) -> bool {
    matches!(c, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}')
}

/// Returns `true` for invisible characters that can reorder or hide text (bidi overrides and
/// isolates, zero-width characters, BOM).
fn is_invisible_formatting(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Removes terminal escape sequences (CSI, OSC/DCS/APC strings, two-byte escapes, C1 forms) and
/// invisible formatting characters, and replaces every other control character with a space.
/// Newlines are kept; use this for multi-line payload previews.
pub fn strip_terminal_escapes(input: &str) -> String {
    strip_escapes(input, true)
}

fn in_range(c: char, lo: u32, hi: u32) -> bool {
    (lo..=hi).contains(&(c as u32))
}

/// Single-pass escape scanner. Every sub-scanner consumes only bytes that are valid for its
/// sequence and returns the index of the first byte it did not consume, so a malformed or
/// truncated sequence can never swallow the introducer of the next sequence (whose payload
/// would then leak into the output).
fn strip_escapes(input: &str, keep_newlines: bool) -> String {
    let cps: Vec<char> = input.chars().collect();
    let mut cleaned = String::with_capacity(input.len());
    let mut i = 0;
    while let Some(&c) = cps.get(i) {
        i += 1;
        match c {
            ESC => match cps.get(i).copied() {
                // CSI: ESC [ params intermediates final.
                Some('[') => i = skip_csi(&cps, i + 1),
                // OSC / DCS / SOS / PM / APC: string terminated by BEL or ST.
                Some(']' | 'P' | 'X' | '^' | '_') => i = skip_string(&cps, i + 1),
                // nF escapes (e.g. ISO-2022 `ESC ( B`).
                Some(n) if in_range(n, 0x20, 0x2f) => i = skip_nf(&cps, i),
                // Two-character Fp/Fe/Fs escapes (ESC 7, ESC c, ...).
                Some(n) if in_range(n, 0x30, 0x7e) => i += 1,
                // Bare ESC (end of input, or followed by anything else): drop only the ESC.
                _ => {}
            },
            C1_CSI => i = skip_csi(&cps, i),
            c if is_c1_string_start(c) => i = skip_string(&cps, i),
            '\n' if keep_newlines => cleaned.push('\n'),
            c if c.is_control() => cleaned.push(' '),
            c if is_invisible_formatting(c) => {}
            c => cleaned.push(c),
        }
    }
    cleaned
}

/// CSI body: parameters 0x30..=0x3F, intermediates 0x20..=0x2F, then one final 0x40..=0x7E.
fn skip_csi(cps: &[char], mut i: usize) -> usize {
    while cps.get(i).is_some_and(|&c| in_range(c, 0x30, 0x3f)) {
        i += 1;
    }
    while cps.get(i).is_some_and(|&c| in_range(c, 0x20, 0x2f)) {
        i += 1;
    }
    if cps.get(i).is_some_and(|&c| in_range(c, 0x40, 0x7e)) {
        i += 1;
    }
    i
}

/// nF body: intermediates 0x20..=0x2F, then one final 0x30..=0x7E.
fn skip_nf(cps: &[char], mut i: usize) -> usize {
    while cps.get(i).is_some_and(|&c| in_range(c, 0x20, 0x2f)) {
        i += 1;
    }
    if cps.get(i).is_some_and(|&c| in_range(c, 0x30, 0x7e)) {
        i += 1;
    }
    i
}

/// String payload up to BEL, C1 ST, or `ESC \`. Any other ESC ends the (unterminated) string
/// WITHOUT being consumed, so the outer scanner handles the sequence it introduces.
fn skip_string(cps: &[char], mut i: usize) -> usize {
    while let Some(&c) = cps.get(i) {
        match c {
            BEL | C1_ST => return i + 1,
            ESC if cps.get(i + 1) == Some(&'\\') => return i + 2,
            ESC => return i,
            _ => i += 1,
        }
    }
    i
}

/// Renders `input` for a raw payload view: nothing is dropped. Control characters (including
/// ESC and C1), and invisible/bidi formatting characters become visible escapes such as `\x1b`
/// or `\u{202e}`, so the operator sees the exact wire bytes without the terminal interpreting
/// them. Newlines are kept when `keep_newlines` is set (otherwise shown as `\n`).
pub fn escape_for_display(input: &str, keep_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' if keep_newlines => out.push('\n'),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x80 && c.is_control() => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if c.is_control() || is_invisible_formatting(c) => {
                out.push_str(&format!("\\u{{{:04x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Strips terminal escape sequences and control/invisible characters from `input`, collapses
/// all whitespace runs (including newlines) to a single space, trims, and caps the result at
/// `max_chars` characters (appending `…` when truncated).
pub fn sanitize_untrusted_line(input: &str, max_chars: usize) -> String {
    let cleaned: String = strip_escapes(input, false)
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();

    let mut out = String::with_capacity(cleaned.len());
    let mut count = 0usize;
    let mut truncated = false;
    for word in cleaned.split(' ').filter(|w| !w.is_empty()) {
        let sep = usize::from(count > 0);
        let len = word.chars().count();
        if count + sep + len > max_chars {
            if sep == 1 && count + 1 < max_chars {
                out.push(' ');
                count += 1;
            }
            out.extend(word.chars().take(max_chars.saturating_sub(count)));
            truncated = true;
            break;
        }
        if sep == 1 {
            out.push(' ');
        }
        out.push_str(word);
        count += sep + len;
    }
    if truncated {
        // Keep the visible length within `max_chars` including the ellipsis.
        if max_chars > 0 && out.chars().count() >= max_chars {
            out.pop();
        }
        let trimmed_len = out.trim_end().len();
        out.truncate(trimmed_len);
        if max_chars > 0 {
            out.push('…');
        }
    }
    out
}

/// Formats agent-supplied free text with the mandatory untrusted label, or `None` when the
/// sanitized text is empty.
pub fn label_untrusted_agent_text(input: &str) -> Option<String> {
    let clean = sanitize_untrusted_line(input, MAX_AGENT_CONTEXT_CHARS);
    (!clean.is_empty()).then(|| format!("[{UNTRUSTED_AGENT_CONTEXT_LABEL}] {clean}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_ansi_csi_osc_and_control_characters() {
        let input = "ok\u{1b}[31mRED\u{1b}[0m \u{1b}]0;pwned title\u{07}x\u{1b}]8;;http://e\u{1b}\\link\u{1b}c\r\n\tend\u{0}\u{7f}";
        assert_eq!(sanitize_untrusted_line(input, 200), "okRED xlink end");
    }

    #[test]
    fn strips_c1_sequences_and_invisible_formatting() {
        let input = "a\u{9b}2Jb \u{9d}evil\u{9c}c \u{202E}gnp.exe\u{200B}\u{FEFF}";
        assert_eq!(sanitize_untrusted_line(input, 200), "ab c gnp.exe");
    }

    /// Shared vectors: ui/src/untrusted.ts must produce identical output for these.
    #[test]
    fn shared_vectors_match_dashboard_sanitizer() {
        for (input, expected) in SHARED_VECTORS {
            assert_eq!(sanitize_untrusted_line(input, 280), *expected, "{input:?}");
        }
    }

    const SHARED_VECTORS: &[(&str, &str)] = &[
        ("a\u{1b}[31mb", "ab"),
        ("a\u{1b}[", "a"),
        ("a\u{1b}[12;3", "a"),
        ("a\u{1b}]0;title\u{07}b", "ab"),
        ("a\u{1b}]0;title\u{1b}\\b", "ab"),
        ("a\u{1b}]0;never", "a"),
        ("a\u{9b}2Jb", "ab"),
        ("a\u{9d}osc\u{9c}b", "ab"),
        ("a\u{90}dcs\u{9c}b", "ab"),
        ("a\u{98}sos\u{07}b", "ab"),
        ("a\u{9e}pm\u{9c}b \u{9f}apc", "ab"),
        ("x\u{1b}Py", "x"),
        ("x\u{1b}cy", "xy"),
        ("a\u{1b}(Bb", "ab"),
        ("a\u{1b}#8b", "ab"),
        ("a\u{1b}$)Cb", "ab"),
        ("a\u{1b}(", "a"),
        ("a\u{1b}(éb", "aéb"),
        ("a\u{1b}(\u{1b}[31mb", "ab"),
        ("a\u{1b}( \u{9d}x\u{9c}b", "ab"),
        ("a\u{1b}[\u{1b}]0;hidden\u{07}b", "ab"),
        ("a\u{9b}\u{9d}hidden\u{9c}b", "ab"),
        ("a\u{1b}[1;2\u{e9}b", "a\u{e9}b"),
        ("a\u{1b}\u{1b}]0;hidden\u{07}b", "ab"),
        ("a\u{1b}]0;x\u{1b}]0;y\u{07}b", "ab"),
        ("a\u{1b}\u{1}b", "a b"),
        ("a\u{1b}\u{e9}b", "a\u{e9}b"),
        ("a\u{9d}x\u{1b}[31mb", "ab"),
        ("r\u{061C}t\u{202E}l\u{2066}i\u{200B}z\u{FEFF}", "rtliz"),
        ("one\r\ntwo\tthree\u{85}four", "one two three four"),
    ];

    #[test]
    fn collapses_whitespace_and_newlines_to_one_line() {
        assert_eq!(
            sanitize_untrusted_line("  APPROVED\n\n  by   admin  ", 200),
            "APPROVED by admin"
        );
    }

    #[test]
    fn caps_length_with_ellipsis_and_never_exceeds_max() {
        let long = "word ".repeat(200);
        let out = sanitize_untrusted_line(&long, 20);
        assert!(out.chars().count() <= 20, "{out:?}");
        assert!(out.ends_with('…'));
        let one = "x".repeat(50);
        let out = sanitize_untrusted_line(&one, 10);
        assert_eq!(out.chars().count(), 10);
        assert!(out.ends_with('…'));
        assert_eq!(sanitize_untrusted_line("short", 10), "short");
        assert_eq!(sanitize_untrusted_line("exactly10!", 10), "exactly10!");
    }

    #[test]
    fn unterminated_escape_sequences_swallow_rest_safely() {
        assert_eq!(
            sanitize_untrusted_line("safe\u{1b}]0;never ends", 50),
            "safe"
        );
        assert_eq!(sanitize_untrusted_line("safe\u{1b}[", 50), "safe");
        assert_eq!(sanitize_untrusted_line("\u{1b}", 50), "");
    }

    #[test]
    fn strip_terminal_escapes_keeps_newlines_and_indentation() {
        assert_eq!(
            strip_terminal_escapes("{\n  \"a\": \"\u{1b}[31mx\u{1b}[0m\"\r\n}"),
            "{\n  \"a\": \"x\" \n}"
        );
    }

    #[test]
    fn escape_for_display_hides_nothing_and_neutralizes_controls() {
        let raw = "{\"r\":\"a\u{1b}]0;never ends\"}\n\u{9b}x\u{202E}y\tz";
        assert_eq!(
            escape_for_display(raw, true),
            "{\"r\":\"a\\x1b]0;never ends\"}\n\\u{009b}x\\u{202e}y\\tz"
        );
        assert_eq!(escape_for_display("a\nb", false), "a\\nb");
        // A real ESC and the four literal characters `\x1b` must render differently.
        assert_ne!(
            escape_for_display("\u{1b}", false),
            escape_for_display("\\x1b", false)
        );
        assert_eq!(escape_for_display("\\x1b", false), "\\\\x1b");
    }

    #[test]
    fn label_marks_text_as_untrusted_and_drops_empty() {
        assert_eq!(
            label_untrusted_agent_text("please approve\u{1b}[8m").as_deref(),
            Some("[untrusted agent context] please approve")
        );
        assert_eq!(label_untrusted_agent_text(" \u{1b}[0m\n "), None);
        let long = label_untrusted_agent_text(&"a".repeat(10_000)).unwrap_or_default();
        assert!(long.chars().count() <= MAX_AGENT_CONTEXT_CHARS + 30);
    }
}
