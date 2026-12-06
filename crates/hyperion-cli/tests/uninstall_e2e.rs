#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::SystemTime;

use tempfile::{TempDir, tempdir};

const CA: &[&str] = &["ca.pem", "ca-key.pem", "ca-bundle.pem"];
const VAULT: &[&str] = &[
    "hyperion.toml",
    "secret-expiries.json",
    "secret-expiries.0123456789ab.tmp",
    "secret-scopes.json",
    "secret-scopes.0123456789ab.tmp",
    "vault.enc",
    "vault.enc.0123456789ab.tmp",
    "vault.key",
];
const OTHER_DATA: &[&str] = &[
    "audit.db",
    "audit.db-journal",
    "audit.db-shm",
    "audit.db-wal",
    "ca-bundle.pem.tmp.1234",
    "ca.lock",
    "control-8080.lock",
    "control-8080.token",
    "daemon.lock",
    "trusted-policies.json",
    "trusted-policies.json.1234.tmp",
    "vault.lock",
];
const RC_FILES: &[(&str, &[u8], &[u8])] = &[
    (
        ".zshrc",
        b"export EDITOR=vim\r\n\teval \"$(hyp hook zsh)\"\r\n# eval \"$(hyp hook zsh)\"\r\n# \xff",
        b"export EDITOR=vim\r\n\ttrue # removed by hyp uninstall\r\n# eval \"$(hyp hook zsh)\"\r\n# \xff",
    ),
    (
        ".bashrc",
        b"eval \"$(hyperion hook bash)\"\nexport FOO=bar\neval \"$(hyp hook bash)\"; echo keep\neval \"$(hyp hook bash)\"",
        b"export FOO=bar\neval \"$(hyp hook bash)\"; echo keep\n",
    ),
    (
        ".config/fish/config.fish",
        b"hyp hook fish | source\nset -gx EDITOR vim\nhyperion hook fish | source\nhyp hook fish | source # manually kept\n",
        b"set -gx EDITOR vim\nhyp hook fish | source # manually kept\n",
    ),
];

struct Installation {
    _temp: TempDir,
    home: PathBuf,
    data: PathBuf,
    bin: PathBuf,
}

impl Installation {
    fn empty() -> Self {
        let temp = tempdir().expect("temporary home");
        let home = temp.path().canonicalize().expect("absolute home");
        let data = home.join(".hyperion");
        let bin = if cfg!(windows) {
            home.join("AppData/Local/hyperion/bin")
        } else {
            home.join(".local/bin")
        };
        Self {
            _temp: temp,
            home,
            data,
            bin,
        }
    }

    fn populated() -> Self {
        let install = Self::empty();
        fs::create_dir(&install.data).expect("create data directory");
        for name in CA.iter().chain(VAULT).chain(OTHER_DATA) {
            fs::write(install.data.join(name), name).expect("write data file");
        }
        fs::create_dir_all(install.home.join(".config/fish"))
            .expect("create fish config directory");
        for (name, content, _) in RC_FILES {
            let path = install.home.join(name);
            fs::write(&path, content).expect("write shell config");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
                    .expect("set RC file permissions");
            }
        }
        fs::create_dir_all(&install.bin).expect("create bin directory");
        for stem in ["hyp", "hyperion"] {
            fs::write(install.binary(stem), stem).expect("write installed binary");
        }
        install
    }

    fn binary(&self, stem: &str) -> PathBuf {
        self.bin
            .join(format!("{stem}{}", std::env::consts::EXE_SUFFIX))
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_from(Path::new(env!("CARGO_BIN_EXE_hyp")), args)
    }

    fn run_from(&self, executable: &Path, args: &[&str]) -> Output {
        let mut command = Command::new(executable);
        command
            .arg("uninstall")
            .args(args)
            .current_dir(&self.home)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("LOCALAPPDATA", self.home.join("AppData/Local"))
            .env("HYPERION_NO_KEYRING", "1")
            .env_remove("CARGO_HOME")
            .env_remove("HYPERION_HOME")
            .stdin(Stdio::null());
        // dirs::home_dir uses the Windows known-folder API independently of USERPROFILE.
        #[cfg(windows)]
        command.arg("--dir").arg(&self.data);
        command.output().expect("run hyp uninstall")
    }
}

type Snapshot = BTreeMap<PathBuf, (Option<Vec<u8>>, fs::Permissions, SystemTime)>;

fn snapshot(root: &Path) -> Snapshot {
    fn walk(root: &Path, snapshot: &mut Snapshot) {
        let metadata = fs::metadata(root).expect("read fixture metadata");
        let contents = metadata
            .is_file()
            .then(|| fs::read(root).expect("read fixture file"));
        snapshot.insert(
            root.to_path_buf(),
            (
                contents,
                metadata.permissions(),
                metadata.modified().expect("get modified time"),
            ),
        );
        if metadata.is_dir() {
            for entry in fs::read_dir(root).expect("list fixture directory") {
                walk(&entry.expect("fixture entry").path(), snapshot);
            }
        }
    }
    let mut result = BTreeMap::new();
    walk(root, &mut result);
    result
}

fn stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "uninstall failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn dry_run_previews_all_removals_without_changes() {
    let install = Installation::populated();
    let before = snapshot(&install.home);
    let output = stdout(&install.run(&["--dry-run"]));
    for name in CA.iter().chain(VAULT).chain(OTHER_DATA) {
        assert!(output.contains(&format!(
            "Would remove {}",
            install.data.join(name).display()
        )));
    }
    for stem in ["hyp", "hyperion"] {
        assert!(output.contains(&format!(
            "skipped {} (not owned by Hyperion)",
            install.binary(stem).display()
        )));
    }
    assert!(output.contains(&format!(
        "Would remove directory {}",
        install.data.display()
    )));
    assert!(output.contains(&format!(
        "{}:2  \teval \"$(hyp hook zsh)\"",
        install.home.join(".zshrc").display()
    )));
    assert!(output.contains(&format!(
        "{}:1  eval \"$(hyperion hook bash)\"",
        install.home.join(".bashrc").display()
    )));
    assert!(output.contains(&format!(
        "{}:3  hyperion hook fish | source",
        install.home.join(".config/fish/config.fish").display()
    )));
    assert_eq!(snapshot(&install.home), before);

    let fresh = Installation::empty();
    let before = snapshot(&fresh.home);
    stdout(&fresh.run(&["--dry-run"]));
    assert_eq!(snapshot(&fresh.home), before);
}

#[test]
fn non_interactive_uninstall_requires_yes() {
    let install = Installation::populated();
    let before = snapshot(&install.home);
    let output = install.run(&[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("requires --yes"));
    assert_eq!(snapshot(&install.home), before);
}

#[test]
fn confirmed_uninstall_removes_data_and_exact_hooks_and_keeps_unowned_binaries() {
    let install = Installation::populated();
    let unrelated_binary = install.bin.join("keep-me");
    fs::write(&unrelated_binary, b"keep").expect("write unrelated binary");
    let before = snapshot(&install.home);
    let output = stdout(&install.run(&["--yes"]));
    assert!(!install.data.exists());
    for name in CA.iter().chain(VAULT).chain(OTHER_DATA) {
        assert!(output.contains(&format!("Removed {}", install.data.join(name).display())));
    }
    assert!(output.contains("Verified local CA certificate, private key, and bundle are absent"));
    for stem in ["hyp", "hyperion"] {
        assert_eq!(
            fs::read(install.binary(stem)).expect("unowned binary"),
            stem.as_bytes()
        );
    }
    assert_eq!(
        fs::read(unrelated_binary).expect("unrelated binary"),
        b"keep"
    );
    for (name, _, retained) in RC_FILES {
        let path = install.home.join(name);
        assert_eq!(&fs::read(&path).expect("retained shell config"), retained);
        assert_eq!(
            fs::metadata(&path)
                .expect("shell config metadata")
                .permissions(),
            before[&path].1
        );
    }
    let after = snapshot(&install.home);
    stdout(&install.run(&["--yes"]));
    assert_eq!(snapshot(&install.home), after);
}

#[test]
fn can_keep_vault_and_binaries() {
    let install = Installation::populated();
    let unrelated_file = install.data.join("audit.db.backup");
    fs::write(&unrelated_file, b"keep").expect("write unrelated data");
    let before = snapshot(&install.home);
    stdout(&install.run(&["-y", "--keep-vault", "--keep-binary"]));
    let after = snapshot(&install.home);
    for name in CA.iter().chain(OTHER_DATA) {
        assert!(
            !install.data.join(name).exists(),
            "{name} should be removed"
        );
    }
    for path in VAULT.iter().map(|name| install.data.join(name)).chain([
        install.binary("hyp"),
        install.binary("hyperion"),
        unrelated_file,
    ]) {
        assert_eq!(after[&path], before[&path]);
    }
}

#[test]
fn refuses_to_uninstall_with_a_live_daemon() {
    let install = Installation::populated();
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(install.data.join("daemon.lock"))
        .expect("open daemon lock");
    lock.try_lock_shared().expect("hold daemon lock");
    let before = snapshot(&install.home);
    let output = install.run(&["--yes"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("a Hyperion session is running"));
    assert_eq!(snapshot(&install.home), before);
}

#[cfg(unix)]
#[test]
fn refuses_symlinked_data_directory() {
    use std::os::unix::fs::symlink;

    let install = Installation::populated();
    let outside = tempdir().expect("outside directory");
    let outside_ca = outside.path().join("ca.pem");
    fs::write(&outside_ca, b"do not delete").expect("write outside CA");
    fs::rename(&install.data, install.home.join("original")).expect("move data");
    symlink(outside.path(), &install.data).expect("symlink data directory");
    let output = install.run(&["--yes"]);
    assert!(!output.status.success());
    assert_eq!(fs::read(&outside_ca).expect("outside CA"), b"do not delete");
    assert!(install.binary("hyp").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_home_and_shell_configs_allow_uninstall_with_manual_hook_removal() {
    use std::os::unix::fs::symlink;

    let mut install = Installation::populated();
    let outside = tempdir().expect("outside directory");
    let home_alias = outside.path().join("home");
    symlink(&install.home, &home_alias).expect("symlink home");
    let outside_rc = outside.path().join("outside-bashrc");
    let contents = b"eval \"$(hyp hook bash)\"\n";
    fs::write(&outside_rc, contents).expect("write outside rc file");
    let bashrc = install.home.join(".bashrc");
    fs::remove_file(&bashrc).expect("replace bashrc");
    symlink(&outside_rc, &bashrc).expect("symlink bashrc");
    let config_dir = install.home.join(".config");
    let outside_config = outside.path().join("outside-config");
    fs::rename(&config_dir, &outside_config).expect("move config directory");
    symlink(&outside_config, &config_dir).expect("symlink config directory");
    let canonical_home = std::mem::replace(&mut install.home, home_alias);
    for args in [&["--dry-run"][..], &["--yes"]] {
        let output = stdout(&install.run(args));
        for (rc, line) in [(".bashrc", 1), (".config/fish/config.fish", 3)] {
            assert!(output.contains(&format!(
                "manual removal required: {}:{line}",
                canonical_home.join(rc).display()
            )));
        }
        assert_eq!(install.data.exists(), args == ["--dry-run"]);
    }
    assert!(bashrc.symlink_metadata().unwrap().is_symlink());
    assert!(config_dir.symlink_metadata().unwrap().is_symlink());
    assert_eq!(fs::read(outside_rc).expect("outside bashrc"), contents);
    assert_eq!(
        fs::read(outside_config.join("fish/config.fish")).expect("outside fish config"),
        RC_FILES[2].1
    );
}

#[cfg(unix)]
#[test]
fn skips_unreadable_shell_paths_and_leaves_oversized_shell_configs_intact() {
    use std::os::unix::fs::symlink;

    let install = Installation::populated();
    fs::remove_dir_all(install.home.join(".config")).expect("remove original fish config");
    fs::write(install.home.join(".config"), b"regular file").expect("write non-directory .config");

    let zshrc = install.home.join(".zshrc");
    fs::remove_file(&zshrc).expect("remove original zshrc");
    symlink(".zshrc", &zshrc).expect("create symlink loop");

    let bashrc = install.home.join(".bashrc");
    let mut large = b"eval \"$(hyp hook bash)\"\n#".to_vec();
    large.resize(1024 * 1024 + 1, b'x');
    fs::write(&bashrc, &large).expect("write oversized config");

    for args in [&["--dry-run"][..], &["--yes"]] {
        let output = install.run(args);
        assert!(!stdout(&output).contains("manual removal required"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("shell config exceeds 1 MiB"));
    }
    assert!(!install.data.exists());
    assert!(zshrc.symlink_metadata().unwrap().is_symlink());
    assert_eq!(fs::read(bashrc).unwrap(), large);
}

#[cfg(unix)]
#[test]
fn unlinks_installed_aliases_without_touching_their_targets() {
    use std::os::unix::fs::symlink;

    let install = Installation::populated();
    let external = install.home.join("hyperion");
    fs::write(&external, b"keep").expect("write symlink target");
    for path in [install.binary("hyp"), install.data.join("ca-key.pem")] {
        fs::remove_file(&path).expect("replace original file");
        symlink(&external, path).expect("write symlink");
    }
    stdout(&install.run(&["--yes"]));
    assert!(install.binary("hyp").symlink_metadata().is_err());
    assert!(!install.data.exists());
    assert_eq!(fs::read(external).expect("symlink target"), b"keep");
}

#[test]
fn installed_executable_can_uninstall_itself() {
    let install = Installation::populated();
    let executable = install.binary("hyperion");
    fs::copy(env!("CARGO_BIN_EXE_hyp"), &executable)
        .expect("install a copy of the running executable");

    #[cfg(unix)]
    {
        fs::remove_file(install.binary("hyp")).expect("remove unowned hyp fixture");
        fs::hard_link(&executable, install.binary("hyp")).expect("hardlink to installed binary");
    }

    let output = stdout(&install.run_from(&executable, &["--dry-run"]));
    assert!(output.contains(&format!("Would remove {}", executable.display())));
    assert!(executable.exists());

    let output = stdout(&install.run_from(&executable, &["--yes"]));
    assert!(!executable.exists());
    #[cfg(unix)]
    {
        assert!(!install.binary("hyp").exists());
        assert!(output.contains(&format!("Removed {}", executable.display())));
    }
    #[cfg(windows)]
    {
        let renamed = fs::read_dir(&install.bin)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .find(|name| {
                name.to_string_lossy().starts_with(".hyperion.exe.")
                    && name.to_string_lossy().ends_with(".old")
            })
            .expect("find renamed executable");
        assert!(output.contains(renamed.to_str().unwrap()));
        assert!(output.contains("Delete this file after Hyperion exits"));
        fs::remove_file(install.bin.join(renamed))
            .expect("delete renamed executable after process exit");
    }
}
