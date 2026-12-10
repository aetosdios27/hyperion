use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use hyperion_core::{KeyringVault, LEASE_SCOPES_FILENAME, SecretVault, TRUSTED_POLICIES_FILENAME};
use hyperion_proxy::{CA_BUNDLE_FILENAME, CA_CERT_FILENAME, CA_KEY_FILENAME, CA_LOCK_FILENAME};

use crate::cli::UninstallArgs;
use crate::hydrate_cmd::SECRET_EXPIRIES_FILENAME;
use crate::plain::{PLAIN_DECISIONS_FILENAME, PLAIN_DECISIONS_LOCK_FILENAME};
use crate::storage::{
    AUDIT_DB_FILENAME, CONFIG_FILENAME, CONTROL_TOKEN_PREFIX, CONTROL_TOKEN_SUFFIX,
    DAEMON_LIVENESS_LOCK_FILENAME, DISABLE_KEYRING_ENV, KEYRING_SERVICE_NAME, VAULT_FILE_FILENAME,
    VAULT_KEY_FILENAME,
};

const CA_FILES: &[&str] = &[CA_CERT_FILENAME, CA_KEY_FILENAME, CA_BUNDLE_FILENAME];
const VAULT_FILES: &[&str] = &[
    VAULT_FILE_FILENAME,
    VAULT_KEY_FILENAME,
    SECRET_EXPIRIES_FILENAME,
    LEASE_SCOPES_FILENAME,
    CONFIG_FILENAME,
];
const DATA_FILES: &[&str] = &[
    CA_LOCK_FILENAME,
    TRUSTED_POLICIES_FILENAME,
    DAEMON_LIVENESS_LOCK_FILENAME,
    PLAIN_DECISIONS_FILENAME,
    PLAIN_DECISIONS_LOCK_FILENAME,
    "vault.lock",
    "keyring.lock",
];
const RC_FILES: &[&str] = &[".zshrc", ".bashrc", ".config/fish/config.fish"];
const RC_READ_LIMIT: u64 = 1024 * 1024;

pub(crate) fn cmd_uninstall(data_dir: &Path, args: UninstallArgs) -> Result<()> {
    let stdin = io::stdin();
    let confirm = !args.dry_run && !args.yes;
    ensure!(
        !confirm || stdin.is_terminal(),
        "uninstall requires --yes when stdin is not a terminal (or use --dry-run)"
    );

    let home_path =
        std::path::absolute(user_home().context("could not determine the home directory")?)?;
    let home = fs::canonicalize(&home_path)
        .with_context(|| format!("could not resolve home directory {}", home_path.display()))?;
    let data_dir = resolve_path(data_dir, &home_path, &home)?;
    let data = DataRemoval::inspect(&data_dir, &home, args.keep_vault)?;
    let hooks = RC_FILES
        .iter()
        .map(|rc| HookRemoval::inspect(&home.join(rc), &home))
        .collect::<Result<Vec<_>>>()?;
    let hooks: Vec<_> = hooks.into_iter().flatten().collect();
    let (binaries, managed) = if args.keep_binary {
        (None, None)
    } else {
        let bin_path = resolve_path(&local_bin(&home)?, &home_path, &home)?;
        inspect_binaries(&home, &bin_path)?
    };
    let keyring = (!args.keep_vault && std::env::var_os(DISABLE_KEYRING_ENV).is_none())
        .then(|| KeyringVault::new(KEYRING_SERVICE_NAME));

    if args.dry_run || confirm {
        if let Some(data) = &data {
            data.preview();
        }
        for hook in &hooks {
            hook.report("Would remove");
        }
        if let Some(binaries) = &binaries {
            binaries.preview();
        }
    }
    if args.dry_run {
        if let Some(keyring) = &keyring {
            clear_keyring(keyring, true);
        }
        if let Some(command) = managed {
            println!("Remove the managed binary with `{command}`.");
        }
        return Ok(());
    }
    if confirm {
        eprint!("Remove Hyperion? [y/N] ");
        io::stderr().flush()?;
        let mut answer = String::new();
        stdin.read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Uninstall cancelled.");
            return Ok(());
        }
    }

    // Check the existing liveness lock without creating it. Hold it while removing data.
    let daemon_lock = data.as_ref().map(DataRemoval::lock).transpose()?.flatten();
    for hook in hooks {
        hook.apply()?;
    }
    if let Some(keyring) = &keyring {
        clear_keyring(keyring, false);
    }
    if let Some(data) = data {
        data.apply(daemon_lock)?;
    }
    if let Some(binaries) = binaries {
        binaries.apply()?;
    }
    if let Some(command) = managed {
        println!("Remove the managed binary with `{command}`.");
    }
    if let Some(dir) = Directory::open(&data_dir, &home)? {
        for name in CA_FILES {
            ensure!(
                dir.entry_kind(OsStr::new(name))?.is_none(),
                "CA file is still present at {}",
                data_dir.join(name).display()
            );
        }
    }
    println!(
        "Verified local CA certificate, private key, and bundle are absent from {}.",
        data_dir.display()
    );
    Ok(())
}

fn resolve_path(path: &Path, home_path: &Path, home: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    Ok(match path.strip_prefix(home_path) {
        Ok(relative) => home.join(relative),
        Err(_) => path,
    })
}

fn clear_keyring(keyring: &impl SecretVault, dry_run: bool) {
    let placeholders = match keyring.list() {
        Ok(placeholders) => placeholders,
        Err(error) => {
            eprintln!("warning: could not clear OS keyring entries ({error})");
            return;
        }
    };
    for placeholder in placeholders {
        if dry_run {
            println!("Would remove OS keyring entry {placeholder:?}");
        } else {
            match keyring.remove(&placeholder) {
                Ok(true) => println!("Removed OS keyring entry {placeholder:?}"),
                Ok(false) => {}
                Err(error) => eprintln!(
                    "warning: could not clear OS keyring entries ({placeholder:?}: {error})"
                ),
            }
        }
    }
}

#[cfg(unix)]
fn user_home() -> Option<PathBuf> {
    dirs::home_dir()
}

#[cfg(not(unix))]
fn user_home() -> Option<PathBuf> {
    std::env::var_os("USERPROFILE")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::home_dir)
}

fn is_data_file(name: &str, keep_vault: bool) -> bool {
    CA_FILES.contains(&name)
        || DATA_FILES.contains(&name)
        || (!keep_vault && (VAULT_FILES.contains(&name) || is_vault_temp_file(name)))
        || name.strip_prefix(AUDIT_DB_FILENAME).is_some_and(|suffix| {
            matches!(suffix, "" | "-wal" | "-shm" | "-journal")
                || (suffix.starts_with(".holder-") && suffix.ends_with(".lock"))
        })
        || name
            .strip_prefix(CONTROL_TOKEN_PREFIX)
            .is_some_and(|suffix| {
                suffix.ends_with(CONTROL_TOKEN_SUFFIX) || suffix.ends_with(".lock")
            })
        || is_data_temp_file(name)
}

fn is_data_temp_file(name: &str) -> bool {
    if let Some(pid) = name.strip_prefix("ca-bundle.pem.tmp.") {
        return pid.parse::<u32>().is_ok();
    }
    temp_file_parts(name).is_some_and(|(stem, suffix)| {
        (stem == TRUSTED_POLICIES_FILENAME && suffix.parse::<u32>().is_ok())
            || (stem == PLAIN_DECISIONS_FILENAME
                && suffix.len() == 12
                && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()))
    })
}

fn is_vault_temp_file(name: &str) -> bool {
    temp_file_parts(name).is_some_and(|(stem, suffix)| {
        matches!(
            stem,
            VAULT_FILE_FILENAME | "secret-expiries" | "secret-scopes"
        ) && suffix.len() == 12
            && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn temp_file_parts(name: &str) -> Option<(&str, &str)> {
    name.strip_suffix(".tmp")
        .and_then(|name| name.rsplit_once('.'))
}

struct FileRemovals {
    directory: Directory,
    names: Vec<OsString>,
}

impl FileRemovals {
    fn preview(&self) {
        for name in &self.names {
            println!("Would remove {}", self.directory.path.join(name).display());
        }
    }

    fn apply(&self) -> Result<()> {
        for name in &self.names {
            if self.directory.remove_file(name)? {
                println!("Removed {}", self.directory.path.join(name).display());
            }
        }
        Ok(())
    }
}

struct DataRemoval {
    files: FileRemovals,
    parent: Directory,
    name: OsString,
    remove_dir: bool,
}

impl DataRemoval {
    fn inspect(path: &Path, home: &Path, keep_vault: bool) -> Result<Option<Self>> {
        let Some((parent, name)) = Directory::open_parent(path, home)? else {
            return Ok(None);
        };
        let Some(directory) = parent.child(&name)? else {
            return Ok(None);
        };
        let entries = directory.names()?;
        let mut names = Vec::new();
        for name in &entries {
            if name.to_str().is_some_and(|s| is_data_file(s, keep_vault))
                && directory.removable_file(name)?
            {
                names.push(name.clone());
            }
        }
        // Remove the liveness lock last so it guards the other data removals.
        let lock = OsStr::new(DAEMON_LIVENESS_LOCK_FILENAME);
        names.sort_unstable_by(|left, right| (left == lock, left).cmp(&(right == lock, right)));
        let remove_dir = names.len() == entries.len() && !home.starts_with(path);
        Ok(Some(Self {
            files: FileRemovals { directory, names },
            parent,
            name,
            remove_dir,
        }))
    }

    fn lock(&self) -> Result<Option<File>> {
        let dir = &self.files.directory;
        let name = OsStr::new(DAEMON_LIVENESS_LOCK_FILENAME);
        if dir.entry_kind(name)? != Some(EntryKind::File) {
            return Ok(None);
        }
        let file = dir.open_regular(name)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => bail!(
                "a Hyperion session is running from {}; stop it before uninstalling",
                dir.path.display()
            ),
            Err(fs::TryLockError::Error(error)) => Err(error)
                .with_context(|| format!("failed to lock {}", dir.path.join(name).display())),
        }
    }

    fn preview(&self) {
        self.files.preview();
        if self.remove_dir {
            println!(
                "Would remove directory {}",
                self.files.directory.path.display()
            );
        }
    }

    fn apply(self, daemon_lock: Option<File>) -> Result<()> {
        self.files.apply()?;
        drop(daemon_lock);
        drop(self.files);
        let path = self.parent.path.join(&self.name);
        if !self.remove_dir {
            println!("Retained directory {}", path.display());
            return Ok(());
        }
        match self.parent.rmdir(&self.name) {
            Ok(()) => println!("Removed directory {}", path.display()),
            Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
                println!("Retained directory {}", path.display());
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to remove directory {}", path.display()));
            }
        }
        Ok(())
    }
}

struct HookRemoval {
    directory: Directory,
    name: OsString,
    original: Vec<u8>,
    retained: Vec<u8>,
    // One-based line number and byte range of the original line.
    removed: HookLines,
}

impl HookRemoval {
    fn inspect(path: &Path, home: &Path) -> Result<Option<Self>> {
        let (directory, name) = match Directory::open_parent(path, home) {
            Ok(Some(entry)) => entry,
            Ok(None) => return Ok(None),
            Err(error) if error.downcast_ref::<io::Error>().is_some_and(blocked_path) => {
                report_manual_hooks(path);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        match directory.entry_kind(&name)? {
            Some(EntryKind::File) => {}
            Some(EntryKind::Link) => {
                report_manual_hooks(path);
                return Ok(None);
            }
            _ => return Ok(None),
        }
        let file = match directory.open_regular(&name) {
            Ok(file) => file,
            Err(error) if error.downcast_ref::<io::Error>().is_some_and(blocked_path) => {
                report_manual_hooks(path);
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let Some(original) =
            read_rc(&file).with_context(|| format!("failed to read {}", path.display()))?
        else {
            eprintln!(
                "warning: skipped {} (shell config exceeds 1 MiB)",
                path.display()
            );
            return Ok(None);
        };
        let (retained, removed) = rewrite_hooks(&original);
        Ok((!removed.is_empty()).then_some(Self {
            directory,
            name,
            original,
            retained,
            removed,
        }))
    }

    fn report(&self, action: &str) {
        let path = self.directory.path.join(&self.name);
        for (line, range) in &self.removed {
            let text = self.original[range.clone()].trim_ascii_end();
            println!(
                "{action} {}:{line}  {}",
                path.display(),
                String::from_utf8_lossy(text)
            );
        }
    }

    fn apply(self) -> Result<()> {
        let path = self.directory.path.join(&self.name);
        let file = match self.directory.open_regular(&self.name) {
            Ok(file) => file,
            Err(error) if error.downcast_ref::<io::Error>().is_some_and(blocked_path) => {
                report_manual_hooks(&path);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let permissions = file.metadata()?.permissions();
        let current =
            read_rc(&file).with_context(|| format!("failed to read {}", path.display()))?;
        drop(file);
        ensure!(
            current.as_deref() == Some(&self.original),
            "{} changed during uninstall; retry to review its current contents",
            path.display()
        );
        self.directory
            .replace(&self.name, &self.retained, permissions)?;
        self.report("Removed");
        Ok(())
    }
}

type HookLines = Vec<(usize, std::ops::Range<usize>)>;

fn rewrite_hooks(original: &[u8]) -> (Vec<u8>, HookLines) {
    let mut retained = Vec::new();
    let mut removed = Vec::new();
    let mut offset = 0;
    let mut continued = false;
    for (index, line) in original.split_inclusive(|&byte| byte == b'\n').enumerate() {
        let content = line
            .strip_suffix(b"\r\n")
            .or_else(|| line.strip_suffix(b"\n"))
            .unwrap_or(line);
        let end = offset + line.len();
        if is_hook_line(line) {
            removed.push((index + 1, offset..end));
            let indent = &content[..content.len() - content.trim_ascii_start().len()];
            if !indent.is_empty() || continued {
                retained.extend_from_slice(indent);
                retained.extend_from_slice(b"true # removed by hyp uninstall");
                retained.extend_from_slice(&line[content.len()..]);
            }
        } else {
            retained.extend_from_slice(line);
        }
        continued = content.ends_with(b"\\");
        offset = end;
    }
    (retained, removed)
}

fn read_rc(file: &File) -> io::Result<Option<Vec<u8>>> {
    if file.metadata()?.len() > RC_READ_LIMIT {
        return Ok(None);
    }
    let mut content = Vec::new();
    file.take(RC_READ_LIMIT).read_to_end(&mut content)?;
    if content.len() as u64 == RC_READ_LIMIT && file.metadata()?.len() > RC_READ_LIMIT {
        return Ok(None);
    }
    Ok(Some(content))
}

fn report_manual_hooks(path: &Path) {
    if let Err(error) = scan_manual_hooks(path)
        && error.kind() != io::ErrorKind::NotFound
        && !blocked_path(&error)
    {
        eprintln!(
            "warning: could not check {} for Hyperion hooks ({error})",
            path.display()
        );
    }
}

fn scan_manual_hooks(path: &Path) -> io::Result<()> {
    if !fs::metadata(path)?.is_file() {
        return Ok(());
    }
    #[cfg(unix)]
    let file = File::from(rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?);
    #[cfg(windows)]
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(());
    }
    let mut content = Vec::new();
    file.take(RC_READ_LIMIT).read_to_end(&mut content)?;
    for (index, line) in content.split_inclusive(|&byte| byte == b'\n').enumerate() {
        if (line.ends_with(b"\n")
            || (content.len() as u64) < RC_READ_LIMIT
            || metadata.len() == RC_READ_LIMIT)
            && is_hook_line(line)
        {
            println!("manual removal required: {}:{}", path.display(), index + 1);
        }
    }
    Ok(())
}

fn blocked_path(error: &io::Error) -> bool {
    #[cfg(unix)]
    let symlink_loop = error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error());
    #[cfg(windows)]
    let symlink_loop = error.raw_os_error() == Some(1921); // ERROR_CANT_RESOLVE_FILENAME
    error.kind() == io::ErrorKind::NotADirectory || symlink_loop
}

fn is_hook_line(line: &[u8]) -> bool {
    matches!(
        line.trim_ascii(),
        br#"eval "$(hyp hook bash)""#
            | br#"eval "$(hyp hook zsh)""#
            | br#"eval "$(hyp hook fish)""#
            | br#"eval "$(hyperion hook bash)""#
            | br#"eval "$(hyperion hook zsh)""#
            | br#"eval "$(hyperion hook fish)""#
            | b"hyp hook fish | source"
            | b"hyperion hook fish | source"
    )
}

#[cfg(unix)]
type ExecutableIdentity = rustix::fs::Stat;
#[cfg(windows)]
type ExecutableIdentity = PathBuf;

struct BinaryRemovals {
    files: FileRemovals,
    executable: ExecutableIdentity,
}

impl BinaryRemovals {
    fn owned_kind(&self, name: &OsStr) -> Result<Option<EntryKind>> {
        let dir = &self.files.directory;
        let Some(kind) = dir.entry_kind(name)? else {
            return Ok(None);
        };
        let alias = kind == EntryKind::Link
            && name == format!("hyp{}", std::env::consts::EXE_SUFFIX).as_str()
            && dir.read_link(name).is_ok_and(|target| {
                target.ends_with(format!("hyperion{}", std::env::consts::EXE_SUFFIX))
            });
        if alias || (kind != EntryKind::Other && dir.matches_executable(name, &self.executable)) {
            return Ok(Some(kind));
        }
        println!(
            "skipped {} (not owned by Hyperion)",
            dir.path.join(name).display()
        );
        Ok(None)
    }

    fn preview(&self) {
        self.files.preview();
    }

    fn apply(self) -> Result<()> {
        let dir = &self.files.directory;
        for name in &self.files.names {
            let Some(_kind) = self.owned_kind(name)? else {
                continue;
            };
            let path = dir.path.join(name);
            #[cfg(windows)]
            if _kind == EntryKind::File {
                use rand::{RngCore, rngs::OsRng};

                let old = dir.path.join(format!(
                    ".{}.{:016x}.old",
                    name.to_string_lossy(),
                    OsRng.next_u64()
                ));
                fs::rename(&path, &old).with_context(|| {
                    format!("failed to rename running binary {}", path.display())
                })?;
                println!(
                    "Renamed running binary to {}. Delete this file after Hyperion exits.",
                    old.display()
                );
                continue;
            }
            if dir.remove_file(name)? {
                println!("Removed {}", path.display());
            }
        }
        Ok(())
    }
}

fn inspect_binaries(
    home: &Path,
    bin_path: &Path,
) -> Result<(Option<BinaryRemovals>, Option<&'static str>)> {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".cargo"));
    let cargo_bin = std::path::absolute(cargo_home.join("bin"))?;
    let exe = std::env::current_exe().context("could not locate the running Hyperion binary")?;
    let managed = package_command(&exe, &cargo_bin).or_else(|| {
        let canonical_exe = fs::canonicalize(&exe).ok()?;
        let canonical_cargo = fs::canonicalize(&cargo_bin).unwrap_or(cargo_bin.clone());
        package_command(&canonical_exe, &canonical_cargo)
    });

    if managed.is_some() || bin_path == cargo_bin {
        return Ok((None, managed));
    }
    let Some(directory) = Directory::open(bin_path, home)? else {
        return Ok((None, managed));
    };
    #[cfg(unix)]
    let executable = rustix::fs::stat(&exe)?;
    #[cfg(windows)]
    let executable = fs::canonicalize(&exe)?;
    let mut binaries = BinaryRemovals {
        files: FileRemovals {
            directory,
            names: Vec::new(),
        },
        executable,
    };
    let mut owned = Vec::new();
    for stem in ["hyp", "hyperion"] {
        let name = OsString::from(format!("{stem}{}", std::env::consts::EXE_SUFFIX));
        if let Some(kind) = binaries.owned_kind(&name)? {
            owned.push((kind != EntryKind::Link, name));
        }
    }
    // Remove links before their targets so later ownership rechecks can still resolve them.
    owned.sort_by_key(|(is_file, _)| *is_file);
    binaries.files.names = owned.into_iter().map(|(_, name)| name).collect();
    Ok((Some(binaries), managed))
}

#[cfg(unix)]
fn local_bin(home: &Path) -> Result<PathBuf> {
    Ok(home.join(".local/bin"))
}

#[cfg(not(unix))]
fn local_bin(_home: &Path) -> Result<PathBuf> {
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::data_local_dir)
        .context("could not determine LOCALAPPDATA")?;
    Ok(local_app_data.join("hyperion/bin"))
}

fn package_command(exe: &Path, cargo_bin: &Path) -> Option<&'static str> {
    if exe.starts_with("/opt/homebrew")
        || exe.starts_with("/usr/local/Cellar")
        || crate::update_cmd::is_homebrew_managed(exe)
    {
        Some("brew uninstall hyperion")
    } else if exe.starts_with(cargo_bin) {
        Some("cargo uninstall hyperion-cli")
    } else {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
enum EntryKind {
    File,
    Link,
    Other,
}

struct Directory {
    path: PathBuf,
    #[cfg(unix)]
    fd: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    handles: Vec<std::sync::Arc<File>>,
}

impl Directory {
    fn open(path: &Path, home: &Path) -> Result<Option<Self>> {
        ensure!(
            path.is_absolute() && !path.components().any(|part| part == Component::ParentDir),
            "expected an absolute path without parent traversal at {}",
            path.display()
        );
        let mut ancestors: Vec<_> = path
            .ancestors()
            .take_while(|ancestor| *ancestor != home)
            .collect();
        let root = if path.starts_with(home) {
            home
        } else {
            ancestors.pop().context("expected a filesystem root")?
        };
        let mut dir = Self::open_root(root)?;
        for path in ancestors.into_iter().rev() {
            let name = path.file_name().context("expected a directory name")?;
            let Some(child) = dir.child(name)? else {
                return Ok(None);
            };
            dir = child;
        }
        Ok(Some(dir))
    }

    fn open_parent(path: &Path, home: &Path) -> Result<Option<(Self, OsString)>> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            bail!(
                "expected a path below the filesystem root at {}",
                path.display()
            );
        };
        Ok(Self::open(parent, home)?.map(|dir| (dir, name.to_owned())))
    }

    fn child(&self, name: &OsStr) -> Result<Option<Self>> {
        let path = self.path.join(name);
        optional(self.open_child(name)).with_context(|| {
            format!(
                "expected a directory without symlinks at {}",
                path.display()
            )
        })
    }

    fn removable_file(&self, name: &OsStr) -> Result<bool> {
        match self.entry_kind(name)? {
            Some(EntryKind::File | EntryKind::Link) => Ok(true),
            None => Ok(false),
            Some(EntryKind::Other) => bail!(
                "expected a file or symbolic link at {}",
                self.path.join(name).display()
            ),
        }
    }

    fn remove_file(&self, name: &OsStr) -> Result<bool> {
        optional(self.unlink(name))
            .map(|result| result.is_some())
            .with_context(|| format!("failed to remove {}", self.path.join(name).display()))
    }
}

fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
impl Directory {
    // Resolve every component relative to an open directory. A renamed or swapped
    // ancestor cannot redirect later reads, unlinks, or the shell file replacement.
    const DIR_FLAGS: rustix::fs::OFlags = rustix::fs::OFlags::RDONLY
        .union(rustix::fs::OFlags::DIRECTORY)
        .union(rustix::fs::OFlags::NOFOLLOW)
        .union(rustix::fs::OFlags::CLOEXEC);

    fn open_root(path: &Path) -> Result<Self> {
        let fd = rustix::fs::open(path, Self::DIR_FLAGS, rustix::fs::Mode::empty())?;
        Ok(Self {
            path: path.to_owned(),
            fd,
        })
    }

    fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        let fd = rustix::fs::openat(&self.fd, name, Self::DIR_FLAGS, rustix::fs::Mode::empty())?;
        Ok(Self {
            path: self.path.join(name),
            fd,
        })
    }

    fn names(&self) -> Result<Vec<OsString>> {
        use std::os::unix::ffi::OsStrExt;

        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.fd)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if !matches!(name, b"." | b"..") {
                names.push(OsStr::from_bytes(name).to_owned());
            }
        }
        Ok(names)
    }

    fn entry_kind(&self, name: &OsStr) -> Result<Option<EntryKind>> {
        use rustix::fs::{AtFlags, FileType, statat};

        Ok(
            optional(statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from))?
                .map(|stat| match FileType::from_raw_mode(stat.st_mode) {
                    FileType::RegularFile => EntryKind::File,
                    FileType::Symlink => EntryKind::Link,
                    _ => EntryKind::Other,
                }),
        )
    }

    fn open_regular(&self, name: &OsStr) -> Result<File> {
        use rustix::fs::{Mode, OFlags, openat};

        let fd = openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| {
            format!(
                "failed to open {} without following symlinks",
                self.path.join(name).display()
            )
        })?;
        let file = File::from(fd);
        ensure!(
            file.metadata()?.is_file(),
            "expected a regular file at {}",
            self.path.join(name).display()
        );
        Ok(file)
    }

    fn read_link(&self, name: &OsStr) -> io::Result<PathBuf> {
        use std::os::unix::ffi::OsStrExt;

        let target = rustix::fs::readlinkat(&self.fd, name, Vec::new())?;
        Ok(PathBuf::from(OsStr::from_bytes(target.to_bytes())))
    }

    fn matches_executable(&self, name: &OsStr, exe: &ExecutableIdentity) -> bool {
        rustix::fs::statat(&self.fd, name, rustix::fs::AtFlags::empty())
            .is_ok_and(|entry| entry.st_dev == exe.st_dev && entry.st_ino == exe.st_ino)
    }

    fn replace(&self, name: &OsStr, bytes: &[u8], permissions: fs::Permissions) -> Result<()> {
        use rand::{RngCore, rngs::OsRng};
        use rustix::fs::{Mode, OFlags, openat, renameat};

        let temp = format!(".hyperion-uninstall-{:016x}.tmp", OsRng.next_u64());
        let mut file = File::from(openat(
            &self.fd,
            temp.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        let result = (|| -> Result<()> {
            file.write_all(bytes)?;
            file.set_permissions(permissions)?;
            file.sync_all()?;
            renameat(&self.fd, temp.as_str(), &self.fd, name)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.unlink(OsStr::new(&temp));
        }
        result.with_context(|| {
            format!(
                "failed to atomically rewrite {}",
                self.path.join(name).display()
            )
        })
    }

    fn unlink(&self, name: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(
            &self.fd,
            name,
            rustix::fs::AtFlags::empty(),
        )?)
    }

    fn rmdir(&self, name: &OsStr) -> io::Result<()> {
        Ok(rustix::fs::unlinkat(
            &self.fd,
            name,
            rustix::fs::AtFlags::REMOVEDIR,
        )?)
    }
}

#[cfg(not(unix))]
impl Directory {
    fn open_root(path: &Path) -> Result<Self> {
        let handle = std::sync::Arc::new(Self::open_directory(path)?);
        Ok(Self {
            path: path.to_owned(),
            handles: vec![handle],
        })
    }

    fn open_child(&self, name: &OsStr) -> io::Result<Self> {
        let path = self.path.join(name);
        let handle = std::sync::Arc::new(Self::open_directory(&path)?);
        let mut handles = self.handles.clone();
        handles.push(handle);
        Ok(Self { path, handles })
    }

    #[cfg(windows)]
    fn open_directory(path: &Path) -> io::Result<File> {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_READ: u32 = 1;
        const FILE_SHARE_WRITE: u32 = 2;

        // Keep directories open without delete sharing to prevent ancestor replacement.
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(path)?;
        let meta = file.metadata()?;
        if meta.is_dir() && !is_link(&meta) {
            Ok(file)
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "expected a plain directory",
            ))
        }
    }

    fn names(&self) -> Result<Vec<OsString>> {
        Ok(fs::read_dir(&self.path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<_>>()?)
    }

    fn entry_kind(&self, name: &OsStr) -> Result<Option<EntryKind>> {
        Ok(
            optional(fs::symlink_metadata(self.path.join(name)))?.map(|meta| {
                if is_link(&meta) {
                    EntryKind::Link
                } else if meta.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                }
            }),
        )
    }

    #[cfg(windows)]
    fn open_regular(&self, name: &OsStr) -> Result<File> {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let path = self.path.join(name);
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        let meta = file.metadata()?;
        if is_link(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "expected a regular file",
            ))
            .with_context(|| format!("failed to open {}", path.display()));
        }
        ensure!(
            meta.is_file(),
            "expected a regular file at {}",
            path.display()
        );
        Ok(file)
    }

    fn read_link(&self, name: &OsStr) -> io::Result<PathBuf> {
        fs::read_link(self.path.join(name))
    }

    fn matches_executable(&self, name: &OsStr, exe: &ExecutableIdentity) -> bool {
        fs::canonicalize(self.path.join(name)).is_ok_and(|entry| entry == *exe)
    }

    fn replace(&self, name: &OsStr, bytes: &[u8], permissions: fs::Permissions) -> Result<()> {
        let path = self.path.join(name);
        let mut temp = tempfile::NamedTempFile::new_in(&self.path)?;
        temp.write_all(bytes)?;
        // Keeping the temp file clears its temporary attributes before we set permissions.
        let (file, temp_path) = temp.keep()?;
        let result = (|| -> io::Result<()> {
            file.set_permissions(permissions)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp_path, &path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result.with_context(|| format!("failed to atomically rewrite {}", path.display()))
    }

    fn unlink(&self, name: &OsStr) -> io::Result<()> {
        fs::remove_file(self.path.join(name))
    }

    fn rmdir(&self, name: &OsStr) -> io::Result<()> {
        fs::remove_dir(self.path.join(name))
    }
}

#[cfg(windows)]
fn is_link(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_only_standalone_hook_commands() {
        for line in [
            &br#"eval "$(hyp hook zsh)""#[..],
            b"\teval \"$(hyperion hook bash)\"\r\n",
            b"hyp hook fish | source",
            b"hyperion hook fish | source\n",
        ] {
            assert!(is_hook_line(line), "{line:?}");
        }
        for line in [
            &br#"# eval "$(hyp hook zsh)""#[..],
            br#"echo 'eval "$(hyp hook zsh)"'"#,
            br#"eval "$(hyp hook zsh)"; echo keep"#,
            br#"eval "$(hyp hook custom)""#,
            b"hyp hook fish | source # keep",
            b"other-hyp hook fish | source",
        ] {
            assert!(!is_hook_line(line), "{line:?}");
        }
    }

    #[test]
    fn keeps_only_the_requested_vault_files() {
        for name in [
            VAULT_FILE_FILENAME,
            VAULT_KEY_FILENAME,
            SECRET_EXPIRIES_FILENAME,
            LEASE_SCOPES_FILENAME,
            CONFIG_FILENAME,
            "vault.enc.0123456789ab.tmp",
            "secret-expiries.0123456789ab.tmp",
            "secret-scopes.0123456789ab.tmp",
        ] {
            assert!(is_data_file(name, false));
            assert!(!is_data_file(name, true));
        }
        for name in [
            CA_KEY_FILENAME,
            "vault.lock",
            AUDIT_DB_FILENAME,
            "audit.db-shm",
            "audit.db-wal",
            "audit.db-journal",
            "audit.db.holder-42-0a1b.lock",
            "control-8080.lock",
            "control-8080.token",
            PLAIN_DECISIONS_FILENAME,
            PLAIN_DECISIONS_LOCK_FILENAME,
            "plain-env.json.Ab12Cd34Ef56.tmp",
        ] {
            assert!(is_data_file(name, true));
        }
        assert!(!is_data_file("saved-policy.toml", false));
        assert!(!is_data_file("audit.db.backup", false));
        assert!(!is_data_file("audit.db-wal.backup", false));
    }

    #[test]
    fn keeps_conditional_shell_hooks_syntactically_valid() {
        let (retained, removed) = rewrite_hooks(
            b"if command -v hyp; then\n\teval \"$(hyp hook bash)\"\nfi\nif command -v hyp; then \\\neval \"$(hyp hook bash)\"\nfi\n",
        );
        assert_eq!(
            removed.iter().map(|(line, _)| *line).collect::<Vec<_>>(),
            [2, 5]
        );
        assert_eq!(
            retained,
            b"if command -v hyp; then\n\ttrue # removed by hyp uninstall\nfi\nif command -v hyp; then \\\ntrue # removed by hyp uninstall\nfi\n"
        );
        #[cfg(unix)]
        {
            let file = tempfile::NamedTempFile::new().unwrap();
            fs::write(file.path(), retained).unwrap();
            assert!(
                std::process::Command::new("bash")
                    .arg("-n")
                    .arg(file.path())
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }

    #[test]
    fn keyring_is_unchanged_in_dry_run_and_cleared_on_uninstall() {
        use hyperion_core::{InMemoryVault, SecretValue};

        let vault = InMemoryVault::new();
        for name in ["HYP_GHOST_FIRST", "HYP_GHOST_SECOND"] {
            vault.set(name, SecretValue::new("test-secret")).unwrap();
        }
        clear_keyring(&vault, true);
        assert_eq!(
            vault.list().unwrap(),
            ["HYP_GHOST_FIRST", "HYP_GHOST_SECOND"]
        );
        clear_keyring(&vault, false);
        assert!(vault.list().unwrap().is_empty());
    }

    #[test]
    fn retains_data_directory_when_another_file_appears() {
        let home = tempfile::tempdir().unwrap();
        let home = home.path().canonicalize().unwrap();
        let path = home.join(".hyperion");
        fs::create_dir(&path).unwrap();
        let data = DataRemoval::inspect(&path, &home, false).unwrap().unwrap();
        assert!(data.remove_dir);
        let added = path.join("audit.db.backup");
        fs::write(&added, b"keep").unwrap();
        data.apply(None).unwrap();
        assert_eq!(fs::read(added).unwrap(), b"keep");
    }

    #[test]
    fn recognizes_package_managed_executables() {
        let cargo_bin = Path::new("/home/alice/.cargo/bin");
        for exe in [
            "/opt/homebrew/bin/hyp",
            "/usr/local/Cellar/hyperion/1.2.3/bin/hyp",
            "/home/linuxbrew/.linuxbrew/Cellar/hyperion/1.2.3/bin/hyp",
        ] {
            assert_eq!(
                package_command(Path::new(exe), cargo_bin),
                Some("brew uninstall hyperion")
            );
        }
        assert_eq!(
            package_command(&cargo_bin.join("hyperion"), cargo_bin),
            Some("cargo uninstall hyperion-cli")
        );
        assert_eq!(
            package_command(Path::new("/home/alice/.local/bin/hyp"), cargo_bin),
            None
        );
    }
}
