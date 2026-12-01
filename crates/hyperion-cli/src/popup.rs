//! Fail-safe desktop permission card popup launcher for frozen escalations.
//!
//! Spawns a compact frameless browser window (`--app=<url>`) when a request is frozen on a
//! desktop session, falling back to the OS default opener (`xdg-open` / `open`), and is a
//! strict no-op on headless servers, CI environments, or when `HYPERION_NO_POPUP=1` /
//! `--no-popup` is set.

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Stdio};

/// Environment variable that disables automatic desktop permission card popups.
pub const NO_POPUP_ENV: &str = "HYPERION_NO_POPUP";

/// Environment variable specifying an explicit popup browser/command binary (used for
/// custom browsers or deterministic tests).
pub const POPUP_BIN_ENV: &str = "HYPERION_POPUP_BIN";

/// Chromium-based browsers checked on Linux `PATH` for frameless `--app=` card mode.
const LINUX_CHROMIUM_BINS: &[&str] = &[
    "chromium",
    "google-chrome",
    "google-chrome-stable",
    "brave",
    "brave-browser",
];

const POPUP_WINDOW_SIZE_ARG: &str = "--window-size=480,680";
const POPUP_NEW_WINDOW_ARG: &str = "--new-window";

/// Resolves the command and arguments to launch the desktop permission card for `url`, or
/// returns `None` when popups are disabled or no graphical desktop session is available.
pub fn resolve_popup_command(url: &str) -> Option<(String, Vec<String>)> {
    let path_var = std::env::var_os("PATH");
    resolve_popup_command_with(
        url,
        |key| std::env::var(key).ok(),
        |bin| find_executable_in_path(bin, path_var.as_deref()),
        std::env::consts::OS,
    )
}

/// Best-effort, fail-safe launcher for the desktop permission card popup.
///
/// Always detaches stdio (`Stdio::null()`) and reaps the child process off the async runtime
/// so zero zombie processes are left behind. Errors are silently ignored so a missing or
/// misconfigured browser can never disrupt the proxy or CLI.
pub fn open_permission_card(url: &str) {
    if let Some((program, args)) = resolve_popup_command(url) {
        spawn_popup_command(&program, &args);
    }
}

fn resolve_popup_command_with<E, P>(
    url: &str,
    env_var: E,
    mut find_in_path: P,
    target_os: &str,
) -> Option<(String, Vec<String>)>
where
    E: Fn(&str) -> Option<String>,
    P: FnMut(&str) -> bool,
{
    if url.is_empty() {
        return None;
    }

    if let Some(disabled) = env_var(NO_POPUP_ENV)
        && is_truthy(&disabled)
    {
        return None;
    }

    if target_os == "linux" {
        let has_display = env_var("DISPLAY").is_some_and(|v| !v.is_empty());
        let has_wayland = env_var("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        if !has_display && !has_wayland {
            return None;
        }
    }

    if let Some(custom_bin) = env_var(POPUP_BIN_ENV) {
        let bin = custom_bin.trim();
        if !bin.is_empty() {
            let args = if is_chromium_like(bin) {
                chromium_app_args(url)
            } else {
                vec![url.to_owned()]
            };
            return Some((bin.to_owned(), args));
        }
    }

    match target_os {
        "linux" => {
            for candidate in LINUX_CHROMIUM_BINS {
                if find_in_path(candidate) {
                    return Some(((*candidate).to_owned(), chromium_app_args(url)));
                }
            }
            Some(("xdg-open".to_owned(), vec![url.to_owned()]))
        }
        "macos" => Some(("open".to_owned(), vec![url.to_owned()])),
        _ => None,
    }
}

fn is_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn is_chromium_like(bin: &str) -> bool {
    let basename = Path::new(bin)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(bin)
        .to_ascii_lowercase();
    basename.contains("chrom") || basename.contains("brave")
}

fn chromium_app_args(url: &str) -> Vec<String> {
    vec![
        format!("--app={url}"),
        POPUP_WINDOW_SIZE_ARG.to_owned(),
        POPUP_NEW_WINDOW_ARG.to_owned(),
    ]
}

fn find_executable_in_path(name: &str, path_var: Option<&OsStr>) -> bool {
    let Some(path_var) = path_var else {
        return false;
    };
    for dir in std::env::split_paths(path_var) {
        if is_executable_file(&dir.join(name)) {
            return true;
        }
    }
    false
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn spawn_popup_command(program: &str, args: &[String]) {
    if let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        // Reap the child off the async runtime so zero zombie processes are left behind.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            drop(handle.spawn_blocking(move || {
                let _ = child.wait();
            }));
        } else {
            drop(std::thread::spawn(move || {
                let _ = child.wait();
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::time::{Duration, Instant};

    use super::*;

    const SAMPLE_URL: &str = "http://127.0.0.1:43120/escalate/esc_42?token=abc123";

    fn env_from<'a>(pairs: &[(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |k: &str| map.get(k).map(|v| (*v).to_owned())
    }

    #[test]
    fn disabled_when_no_popup_env_is_set() {
        let cmd = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[(NO_POPUP_ENV, "1"), ("DISPLAY", ":0")]),
            |_| true,
            "linux",
        );
        assert!(cmd.is_none());

        let cmd_macos = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[(NO_POPUP_ENV, "true")]),
            |_| true,
            "macos",
        );
        assert!(cmd_macos.is_none());
    }

    #[test]
    fn disabled_on_headless_linux_without_display_or_wayland() {
        let cmd = resolve_popup_command_with(SAMPLE_URL, env_from(&[]), |_| true, "linux");
        assert!(cmd.is_none());

        // Also disabled when DISPLAY/WAYLAND_DISPLAY are empty strings.
        let empty = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ""), ("WAYLAND_DISPLAY", "")]),
            |_| true,
            "linux",
        );
        assert!(empty.is_none());
    }

    #[test]
    fn linux_picks_chromium_family_in_app_mode_or_falls_back_to_xdg_open() {
        let chromium = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":0")]),
            |bin| bin == "chromium",
            "linux",
        );
        assert_eq!(
            chromium,
            Some((
                "chromium".to_owned(),
                vec![
                    format!("--app={SAMPLE_URL}"),
                    "--window-size=480,680".to_owned(),
                    "--new-window".to_owned(),
                ]
            ))
        );

        let brave = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("WAYLAND_DISPLAY", "wayland-0")]),
            |bin| bin == "brave-browser",
            "linux",
        );
        assert_eq!(
            brave,
            Some((
                "brave-browser".to_owned(),
                vec![
                    format!("--app={SAMPLE_URL}"),
                    "--window-size=480,680".to_owned(),
                    "--new-window".to_owned(),
                ]
            ))
        );

        let fallback = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":1")]),
            |_| false,
            "linux",
        );
        assert_eq!(
            fallback,
            Some(("xdg-open".to_owned(), vec![SAMPLE_URL.to_owned()]))
        );
    }

    #[test]
    fn macos_uses_open() {
        let cmd = resolve_popup_command_with(SAMPLE_URL, env_from(&[]), |_| false, "macos");
        assert_eq!(cmd, Some(("open".to_owned(), vec![SAMPLE_URL.to_owned()])));
    }

    #[test]
    fn custom_popup_bin_passes_url_or_chromium_app_flags() {
        let plain = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":0"), (POPUP_BIN_ENV, "/usr/local/bin/firefox")]),
            |_| false,
            "linux",
        );
        assert_eq!(
            plain,
            Some((
                "/usr/local/bin/firefox".to_owned(),
                vec![SAMPLE_URL.to_owned()]
            ))
        );

        let custom_chrome = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[
                ("DISPLAY", ":0"),
                (POPUP_BIN_ENV, "/opt/custom/google-chrome-canary"),
            ]),
            |_| false,
            "linux",
        );
        assert_eq!(
            custom_chrome,
            Some((
                "/opt/custom/google-chrome-canary".to_owned(),
                vec![
                    format!("--app={SAMPLE_URL}"),
                    "--window-size=480,680".to_owned(),
                    "--new-window".to_owned(),
                ]
            ))
        );

        let custom_brave = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[(POPUP_BIN_ENV, "/Applications/Brave Browser.app/brave")]),
            |_| false,
            "macos",
        );
        assert_eq!(
            custom_brave,
            Some((
                "/Applications/Brave Browser.app/brave".to_owned(),
                vec![
                    format!("--app={SAMPLE_URL}"),
                    "--window-size=480,680".to_owned(),
                    "--new-window".to_owned(),
                ]
            ))
        );
    }

    #[cfg(unix)]
    fn write_executable_script(path: &Path, body: &str) {
        let mut staging = path.as_os_str().to_owned();
        staging.push(".body");
        let staging = std::path::PathBuf::from(staging);
        std::fs::write(&staging, body).expect("write script body");
        let status = Command::new("install")
            .args(["-m", "755"])
            .arg(&staging)
            .arg(path)
            .status()
            .expect("run install");
        assert!(status.success(), "install script to {}", path.display());
        std::fs::remove_file(&staging).expect("remove staging script");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_popup_invokes_fake_bin_with_url_and_reaps_process() {
        let temp = tempfile::tempdir().expect("tempdir");
        let args_file = temp.path().join("args.txt");
        let pid_file = temp.path().join("pid.txt");
        let fake_bin = temp.path().join("fake-popup.sh");

        write_executable_script(
            &fake_bin,
            &format!(
                "#!/bin/sh\n\
                 echo $$ > '{}'\n\
                 printf '%s\\n' \"$@\" > '{}'\n",
                pid_file.display(),
                args_file.display()
            ),
        );

        let bin_str = fake_bin.to_string_lossy().into_owned();
        let (program, args) = resolve_popup_command_with(
            SAMPLE_URL,
            env_from(&[("DISPLAY", ":0"), (POPUP_BIN_ENV, &bin_str)]),
            |_| false,
            "linux",
        )
        .expect("resolved custom popup bin");

        spawn_popup_command(&program, &args);

        let deadline = Instant::now() + Duration::from_secs(5);
        while !args_file.exists() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(args_file.exists(), "fake popup script did not write args");

        let recorded_args = std::fs::read_to_string(&args_file).expect("read args");
        assert_eq!(recorded_args.trim(), SAMPLE_URL);

        // Wait briefly for the background reaper task to wait() on the exited child so it is
        // not left as a zombie process.
        let pid = std::fs::read_to_string(&pid_file)
            .expect("read pid")
            .trim()
            .to_owned();
        let reap_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let alive = Command::new("kill")
                .args(["-0", &pid])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("kill -0");
            if !alive.success() {
                break;
            }
            assert!(
                Instant::now() < reap_deadline,
                "popup child pid {pid} was not reaped in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}
