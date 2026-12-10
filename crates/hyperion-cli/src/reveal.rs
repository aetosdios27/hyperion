//! The confirmation in front of every command that hands a real vault value to its caller:
//! `secret export`, `env unghost --allow-secret` and `env share`. [`ask_yes_no`] asks the
//! `.env` plaintext questions (see [`crate::plain`]) over the same terminal.
//!
//! The answer is read from the controlling terminal, never from stdin, and no flag or
//! environment variable skips it. Without a controlling terminal the command refuses.
//!
//! This raises the bar. It is not a security boundary: a same-user process can allocate its own
//! pseudo-terminal (`script`, `expect`) and type the word, or read the vault directly. Only
//! `--strict` confines an agent.

use std::fs;
use std::io::{self, BufRead as _, Read, Write};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use hyperion_core::escape_for_display;

const CONFIRM_WORD: &str = "reveal";

/// Asks the operator to type [`CONFIRM_WORD`] before real values are revealed.
///
/// `operation` names the command in errors, `effect` says where the values go, and `names` are
/// key names. This function is never given a secret value. `open_terminal` is
/// [`controlling_terminal`] outside tests.
pub(crate) fn confirm_reveal<R: Read, W: Write>(
    open_terminal: impl FnOnce() -> Result<(R, W)>,
    operation: &str,
    effect: &str,
    names: &[&str],
) -> Result<()> {
    let (input, mut output) = open_terminal().with_context(|| {
        format!(
            "`{operation}` requires an interactive controlling terminal to confirm; nothing was revealed"
        )
    })?;
    write!(
        output,
        "This reveals the real value of: {}\nIt will be {}.\nType {CONFIRM_WORD} to confirm: ",
        escape_for_display(&names.join(", "), false),
        escape_for_display(effect, false),
    )
    .and_then(|()| output.flush())
    .context("could not prompt on the controlling terminal")?;

    let mut answer = Vec::new();
    io::BufReader::new(input.take(CONFIRM_WORD.len() as u64 + 2))
        .read_until(b'\n', &mut answer)
        .context("could not read confirmation from the controlling terminal")?;
    let confirmed = answer
        .strip_suffix(b"\n")
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        == Some(CONFIRM_WORD.as_bytes());
    if !confirmed {
        bail!("`{operation}` was not confirmed; nothing was revealed");
    }
    Ok(())
}

/// Longest answer [`ask_yes_no`] reads.
const MAX_ANSWER_BYTES: u64 = 64;

/// Asks a `[y/N]` question on the controlling terminal, never on stdin. `Err` means there is no
/// terminal to ask on, `Ok(None)` that no line was typed (end of input); only `y` or `yes`
/// answers `Some(true)`.
pub(crate) fn ask_yes_no<R: Read, W: Write>(
    open_terminal: impl FnOnce() -> Result<(R, W)>,
    question: &str,
) -> Result<Option<bool>> {
    let (input, mut output) = open_terminal()?;
    write!(output, "{} [y/N] ", escape_for_display(question, false))
        .and_then(|()| output.flush())
        .context("could not prompt on the controlling terminal")?;

    let mut answer = Vec::new();
    io::BufReader::new(input.take(MAX_ANSWER_BYTES))
        .read_until(b'\n', &mut answer)
        .context("could not read an answer from the controlling terminal")?;
    Ok(parse_yes_no(&answer))
}

/// How long a launch waits for a `[y/N]` answer before treating it as No.
pub(crate) const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// [`ask_yes_no`] that gives up after `timeout` with `Ok(None)`, so a terminal nobody is
/// watching (an agent runner that allocates one) never hangs a launch. The reader thread is
/// left blocked on the terminal and ends with the process.
pub(crate) fn ask_yes_no_within<R: Read + Send + 'static, W: Write>(
    open_terminal: impl FnOnce() -> Result<(R, W)>,
    question: &str,
    timeout: Duration,
) -> Result<Option<bool>> {
    let (input, mut output) = open_terminal()?;
    write!(output, "{} [y/N] ", escape_for_display(question, false))
        .and_then(|()| output.flush())
        .context("could not prompt on the controlling terminal")?;

    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut answer = Vec::new();
        let read = io::BufReader::new(input.take(MAX_ANSWER_BYTES))
            .read_until(b'\n', &mut answer)
            .map(|_| answer);
        let _ = sender.send(read);
    });
    match receiver.recv_timeout(timeout) {
        Ok(read) => Ok(parse_yes_no(
            &read.context("could not read an answer from the controlling terminal")?,
        )),
        Err(_) => {
            let _ = writeln!(output, "\nno answer in {}s", timeout.as_secs());
            Ok(None)
        }
    }
}

fn parse_yes_no(answer: &[u8]) -> Option<bool> {
    answer.strip_suffix(b"\n").map(|line| {
        let line = line.trim_ascii();
        line.eq_ignore_ascii_case(b"y") || line.eq_ignore_ascii_case(b"yes")
    })
}

/// Opens the process's controlling terminal (`/dev/tty`, or the Windows console), independent
/// of how stdin, stdout and stderr are redirected.
pub(crate) fn controlling_terminal() -> Result<(fs::File, fs::File)> {
    #[cfg(unix)]
    {
        use rustix::process::getpgrp;
        use rustix::termios::{QueueSelector, tcflush, tcgetpgrp};

        let tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .context("could not open /dev/tty")?;
        if tcgetpgrp(&tty).context("could not query /dev/tty")? != getpgrp() {
            bail!("this process is not in the terminal's foreground");
        }
        // Discard type-ahead so only what is typed after the prompt counts.
        tcflush(&tty, QueueSelector::IFlush).context("could not flush /dev/tty")?;
        let output = tty.try_clone().context("could not reopen /dev/tty")?;
        Ok((tty, output))
    }
    #[cfg(windows)]
    {
        use std::io::IsTerminal as _;

        // Console mode queries need read access on both handles.
        let open = |name| fs::OpenOptions::new().read(true).write(true).open(name);
        let input = open("CONIN$").context("could not open the console")?;
        let output = open("CONOUT$").context("could not open the console")?;
        if !input.is_terminal() || !output.is_terminal() {
            bail!("no interactive console");
        }
        // Discard type-ahead so only what is typed after the prompt counts.
        discard_type_ahead(
            || crossterm::event::poll(std::time::Duration::ZERO),
            || crossterm::event::read().map(drop),
        )
        .context("could not flush the console")?;
        Ok((input, output))
    }
    #[cfg(not(any(unix, windows)))]
    bail!("this platform has no supported controlling terminal");
}

/// Reads and drops queued console events. Fails if the queue cannot be inspected or never
/// empties.
#[cfg(any(windows, test))]
fn discard_type_ahead(
    mut pending: impl FnMut() -> io::Result<bool>,
    mut discard: impl FnMut() -> io::Result<()>,
) -> io::Result<()> {
    for _ in 0..4_096 {
        if !pending()? {
            return Ok(());
        }
        discard()?;
    }
    Err(io::Error::other("console input did not drain"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn confirm_with(typed: &[u8]) -> (Result<()>, String) {
        let mut shown = Vec::new();
        let result = confirm_reveal(
            || Ok((typed, &mut shown)),
            "secret export",
            "printed to stdout",
            &["STRIPE_KEY", "OPENAI_API_KEY"],
        );
        (result, String::from_utf8(shown).expect("utf8 prompt"))
    }

    #[test]
    fn only_the_exact_word_on_the_terminal_confirms() {
        for typed in [&b"reveal\n"[..], b"reveal\r\n"] {
            let (result, shown) = confirm_with(typed);
            result.expect("confirmed");
            assert!(shown.contains("STRIPE_KEY, OPENAI_API_KEY"), "{shown}");
            assert!(shown.contains("printed to stdout"), "{shown}");
        }
        for typed in [
            &b""[..],
            b"\n",
            b"yes\n",
            b"y\n",
            b"reveal",
            b"REVEAL\n",
            b" reveal\n",
            b"revealed\n",
        ] {
            let err = confirm_with(typed).0.expect_err("must refuse");
            assert!(err.to_string().contains("was not confirmed"), "{err:#}");
        }
    }

    #[test]
    fn an_unanswered_launch_prompt_times_out_as_no() {
        struct Silent;
        impl Read for Silent {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_secs(5));
                Ok(0)
            }
        }
        let mut shown = Vec::new();
        let got = ask_yes_no_within(
            || Ok((Silent, &mut shown)),
            "keep plain? A",
            Duration::from_millis(50),
        )
        .expect("asked");
        assert_eq!(got, None);
        let answered = ask_yes_no_within(
            || Ok((&b"y\n"[..], Vec::new())),
            "q",
            Duration::from_secs(5),
        )
        .expect("asked");
        assert_eq!(answered, Some(true));
    }

    #[test]
    fn yes_no_defaults_to_no_and_needs_a_typed_line() {
        for (typed, expected) in [
            (&b"y\n"[..], Some(true)),
            (b"YES\r\n", Some(true)),
            (b"\n", Some(false)),
            (b"n\n", Some(false)),
            (b"yep\n", Some(false)),
            (b"y", None),
            (b"", None),
        ] {
            let mut shown = Vec::new();
            let got = ask_yes_no(|| Ok((typed, &mut shown)), "keep plain? A B").expect("asked");
            assert_eq!(got, expected, "{typed:?}");
            assert_eq!(shown, b"keep plain? A B [y/N] ");
        }
        ask_yes_no(|| -> Result<(&[u8], Vec<u8>)> { bail!("no tty") }, "q").expect_err("no tty");
    }

    #[test]
    fn no_terminal_refuses() {
        let err = confirm_reveal(
            || -> Result<(&[u8], Vec<u8>)> { bail!("no tty") },
            "env share",
            "encrypted for a recipient",
            &["STRIPE_KEY"],
        )
        .expect_err("must refuse without a terminal");
        assert!(
            err.to_string().contains("interactive controlling terminal"),
            "{err:#}"
        );
    }

    #[test]
    fn type_ahead_must_drain_completely_or_refuse() {
        let queued = std::cell::Cell::new(3);
        discard_type_ahead(
            || Ok(queued.get() > 0),
            || {
                queued.set(queued.get() - 1);
                Ok(())
            },
        )
        .expect("drained");
        assert_eq!(queued.get(), 0);

        let unreadable = || Err(io::ErrorKind::Unsupported.into());
        assert!(discard_type_ahead(unreadable, || Ok(())).is_err());
        assert!(discard_type_ahead(|| Ok(true), || Err(io::ErrorKind::Other.into())).is_err());
        assert!(discard_type_ahead(|| Ok(true), || Ok(())).is_err());
    }

    #[test]
    fn prompt_cannot_be_rewritten_by_terminal_escapes() {
        let mut shown = Vec::new();
        let _ = confirm_reveal(
            || Ok((&b""[..], &mut shown)),
            "env share",
            "encrypted for \x1b[2K\rgithub:friend",
            &["STRIPE_KEY"],
        );
        assert!(!shown.contains(&0x1b) && !shown.contains(&b'\r'));
    }
}
