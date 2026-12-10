//! Which `.env` values a human has said may stay plaintext.
//!
//! [`crate::env_cmd::classify`] only suggests. A value that merely looks like config is ghosted
//! until someone answers on the controlling terminal. Answers are kept per project (the folder
//! holding the dotenv file) and variable name in `<data-dir>/plain-env.json`. The file holds no
//! values, only the shape of each, so a value that changes shape is asked about again.
//!
//! Like [`crate::reveal`], this raises the bar and is not a security boundary: a same-user
//! process can allocate its own terminal or edit the file. `--strict` hides the data dir.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::env_cmd::{is_boolean_literal, is_plain_literal};
use crate::reveal::{ANSWER_TIMEOUT, ask_yes_no_within};
use crate::storage::ensure_data_dir;
use crate::term::{DIM, WARN, paint};

pub const PLAIN_DECISIONS_FILENAME: &str = "plain-env.json";
pub const PLAIN_DECISIONS_LOCK_FILENAME: &str = "plain-env.lock";
const MAX_DECISIONS_FILE_BYTES: u64 = 1024 * 1024;
/// Values at least this long are [`ValueShape::Long`].
const LONG_VALUE_CHARS: usize = 24;

/// What a value looked like when it was decided on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueShape {
    Boolean,
    Number,
    Word,
    Url,
    Short,
    Long,
}

impl ValueShape {
    pub fn of(value: &str) -> Self {
        if is_boolean_literal(value) {
            Self::Boolean
        } else if is_plain_literal(value) {
            Self::Number
        } else if value.contains("://") {
            Self::Url
        } else if value.chars().count() >= LONG_VALUE_CHARS {
            Self::Long
        } else if value
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || matches!(b, b'-' | b'_'))
        {
            Self::Word
        } else {
            Self::Short
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Decision {
    plain: bool,
    shape: ValueShape,
}

type Project = BTreeMap<String, Decision>;

#[derive(Debug, Default, Serialize, Deserialize)]
struct DecisionFile {
    projects: BTreeMap<String, Project>,
}

/// The recorded answers for one project.
#[derive(Debug, Default)]
pub struct Choices(Project);

impl Choices {
    /// Fails if the decision file exists but cannot be read or parsed.
    pub fn load(data_dir: &Path, dotenv: &Path) -> Result<Self> {
        let mut file = load_file(data_dir)?;
        Ok(Self(
            project_key(dotenv)
                .and_then(|key| file.projects.remove(&key))
                .unwrap_or_default(),
        ))
    }

    /// [`Self::load`], treating an unreadable file as "nothing decided" so everything it
    /// covered stays ghosted.
    pub fn load_or_warn(data_dir: &Path, dotenv: &Path) -> Self {
        Self::load(data_dir, dotenv).unwrap_or_else(|err| {
            warn(&format!("{err:#}; undecided values stay ghosted"));
            Self::default()
        })
    }

    /// `Some(true)` to keep plain, `Some(false)` to ghost, `None` if `key` was never decided
    /// or `value` no longer has the shape that was decided on.
    pub fn answer(&self, key: &str, value: &str) -> Option<bool> {
        self.0
            .get(key)
            .filter(|decision| decision.shape == ValueShape::of(value))
            .map(|decision| decision.plain)
    }

    pub fn knows(&self, key: &str) -> bool {
        self.0.contains_key(key)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

/// One variable whose staying plain depends on a human's answer.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// The dotenv file that assigns it.
    pub file: PathBuf,
    pub key: String,
    pub shape: ValueShape,
}

/// The folder holding `dotenv`, canonicalized. `None` means decisions neither apply nor persist.
fn project_key(dotenv: &Path) -> Option<String> {
    let parent = dotenv
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::canonicalize(parent)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

fn load_file(data_dir: &Path) -> Result<DecisionFile> {
    let path = data_dir.join(PLAIN_DECISIONS_FILENAME);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DecisionFile::default()),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let mut raw = Vec::new();
    file.take(MAX_DECISIONS_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if raw.len() as u64 > MAX_DECISIONS_FILE_BYTES {
        bail!(
            "{} exceeds {MAX_DECISIONS_FILE_BYTES} bytes; delete it to start over",
            path.display()
        );
    }
    serde_json::from_slice(&raw)
        .with_context(|| format!("{} is malformed; delete it to start over", path.display()))
}

/// Locked read, `change`, atomic owner-only write.
fn update(data_dir: &Path, change: impl FnOnce(&mut DecisionFile)) -> Result<()> {
    ensure_data_dir(data_dir)?;
    #[cfg(unix)]
    let _lock = {
        let path = data_dir.join(PLAIN_DECISIONS_LOCK_FILENAME);
        let lock = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("failed to open {}", path.display()))?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)
            .with_context(|| format!("failed to lock {}", path.display()))?;
        lock
    };
    let mut file = load_file(data_dir)?;
    change(&mut file);
    let path = data_dir.join(PLAIN_DECISIONS_FILENAME);
    // Created 0600 on Unix. The name is one `hyp uninstall` recognizes.
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!("{PLAIN_DECISIONS_FILENAME}."))
        .suffix(".tmp")
        .rand_bytes(12)
        .tempfile_in(data_dir)
        .with_context(|| format!("failed to write {}", path.display()))?;
    tmp.write_all(&serde_json::to_vec_pretty(&file)?)
        .and_then(|()| tmp.as_file().sync_all())
        .with_context(|| format!("failed to write {}", path.display()))?;
    tmp.persist(&path)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

/// Stores one answer for every candidate, under the project of its own file.
pub fn record(data_dir: &Path, candidates: &[Candidate], plain: bool) -> Result<()> {
    update(data_dir, |file| {
        for candidate in candidates {
            if let Some(project) = project_key(&candidate.file) {
                file.projects.entry(project).or_default().insert(
                    candidate.key.clone(),
                    Decision {
                        plain,
                        shape: candidate.shape,
                    },
                );
            }
        }
    })
}

/// Drops the answers for `names` in the project of `dotenv`.
pub fn forget(data_dir: &Path, dotenv: &Path, names: &BTreeSet<String>) -> Result<()> {
    let Some(project) = project_key(dotenv) else {
        bail!("cannot resolve the folder of {}", dotenv.display());
    };
    update(data_dir, |file| {
        if let Some(decisions) = file.projects.get_mut(&project) {
            decisions.retain(|key, _| !names.contains(key));
            if decisions.is_empty() {
                file.projects.remove(&project);
            }
        }
    })
}

/// Which candidates a launch may pass through as plaintext. Recorded answers apply as they are;
/// the rest are asked about once when `may_ask`.
///
/// `suggested` marks candidates the classifier thinks are config. The others are asked about
/// only if an earlier answer no longer fits their value.
pub fn resolve(
    data_dir: &Path,
    may_ask: bool,
    candidates: &[(Candidate, bool)],
    open_terminal: impl FnOnce() -> Result<(fs::File, fs::File)>,
) -> BTreeSet<String> {
    let mut plain = BTreeSet::new();
    let mut undecided = Vec::new();
    let mut loaded: BTreeMap<&Path, Choices> = BTreeMap::new();
    for (candidate, suggested) in candidates {
        let choices = loaded
            .entry(&candidate.file)
            .or_insert_with(|| Choices::load_or_warn(data_dir, &candidate.file));
        match choices.0.get(&candidate.key) {
            Some(decision) if decision.shape == candidate.shape => {
                if decision.plain {
                    plain.insert(candidate.key.clone());
                }
            }
            Some(_) => undecided.push(candidate.clone()),
            None if *suggested => undecided.push(candidate.clone()),
            None => {}
        }
    }
    if may_ask && decide(data_dir, &undecided, open_terminal) {
        plain.extend(undecided.into_iter().map(|candidate| candidate.key));
    }
    plain
}

/// Asks once about every undecided variable and records the answer. Returns `true` only if a
/// human said yes. Without a terminal to ask on, says how to decide later.
pub(crate) fn decide<R: Read + Send + 'static, W: Write>(
    data_dir: &Path,
    undecided: &[Candidate],
    open_terminal: impl FnOnce() -> Result<(R, W)>,
) -> bool {
    if undecided.is_empty() {
        return false;
    }
    // Nobody inside a Hyperion session gets to answer for the human who started it.
    let answer = if std::env::var_os("HYPERION_ACTIVE").is_some() {
        None
    } else {
        let names: Vec<&str> = undecided.iter().map(|c| c.key.as_str()).collect();
        ask_yes_no_within(
            open_terminal,
            &format!(
                "these look like config, keep them plain? {}",
                names.join(" ")
            ),
            ANSWER_TIMEOUT,
        )
        .ok()
        .flatten()
    };
    let Some(plain) = answer else {
        print_undecided_hint(undecided);
        return false;
    };
    // A file that cannot be written only means being asked again.
    if let Err(err) = record(data_dir, undecided, plain) {
        warn(&format!("could not remember that answer: {err:#}"));
    }
    plain
}

/// One line per dotenv file naming what stayed ghosted and how to decide it.
fn print_undecided_hint(undecided: &[Candidate]) {
    let mut by_file: BTreeMap<&Path, Vec<&str>> = BTreeMap::new();
    for candidate in undecided {
        by_file
            .entry(&candidate.file)
            .or_default()
            .push(&candidate.key);
    }
    for (file, names) in by_file {
        let is_default = file == Path::new(".env")
            || (file == Path::new(".env.local") && !Path::new(".env").exists());
        let flag = if is_default {
            String::new()
        } else {
            format!(" --file {}", file.display())
        };
        warn(&format!(
            "ghosted until you confirm they are config: {} · decide in your own terminal: hyp env plain {}{flag}",
            names.join(" "),
            names.join(" ")
        ));
    }
}

fn warn(message: &str) {
    anstream::eprintln!("  {} {}", paint(WARN, "!"), paint(DIM, message));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(dir: &Path, key: &str, value: &str) -> Candidate {
        Candidate {
            file: dir.join(".env"),
            key: key.to_owned(),
            shape: ValueShape::of(value),
        }
    }

    fn no_terminal() -> Result<(fs::File, fs::File)> {
        bail!("no tty")
    }

    #[test]
    fn decisions_are_per_project_and_expire_when_the_shape_changes() {
        let data = tempfile::tempdir().expect("data");
        let (a, b) = (
            tempfile::tempdir().expect("a"),
            tempfile::tempdir().expect("b"),
        );
        record(data.path(), &[candidate(a.path(), "DOOR", "4821")], true).expect("record");

        let choices = Choices::load(data.path(), &a.path().join(".env.staging")).expect("a");
        assert_eq!(choices.answer("DOOR", "17"), Some(true));
        assert_eq!(
            choices.answer("DOOR", "q8Zr2LmN5pXw7TbV9cYk3HsD"),
            None,
            "a long random string is not the small number that was confirmed"
        );
        assert!(choices.knows("DOOR"));
        let other = Choices::load(data.path(), &b.path().join(".env")).expect("b");
        assert_eq!(other.answer("DOOR", "4821"), None);
        assert!(!other.knows("DOOR"));

        let stored = fs::read_to_string(data.path().join(PLAIN_DECISIONS_FILENAME)).expect("read");
        assert!(
            !stored.contains("4821"),
            "values are never stored: {stored}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(data.path().join(PLAIN_DECISIONS_FILENAME))
                .expect("meta")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        forget(
            data.path(),
            &a.path().join(".env"),
            &BTreeSet::from(["DOOR".to_owned()]),
        )
        .expect("forget");
        let choices = Choices::load(data.path(), &a.path().join(".env")).expect("a");
        assert!(!choices.knows("DOOR"));
    }

    #[test]
    fn nothing_undecided_is_plain_without_a_terminal_or_with_a_broken_file() {
        let data = tempfile::tempdir().expect("data");
        let project = tempfile::tempdir().expect("project");
        let door = [(candidate(project.path(), "DOOR", "4821"), true)];
        assert!(resolve(data.path(), true, &door, no_terminal).is_empty());
        assert!(!data.path().join(PLAIN_DECISIONS_FILENAME).exists());

        record(data.path(), &[door[0].0.clone()], true).expect("record");
        assert_eq!(resolve(data.path(), false, &door, no_terminal).len(), 1);

        fs::write(data.path().join(PLAIN_DECISIONS_FILENAME), "not json").expect("corrupt");
        assert!(resolve(data.path(), true, &door, no_terminal).is_empty());
        assert!(Choices::load(data.path(), &door[0].0.file).is_err());
    }

    #[test]
    fn shapes_separate_what_a_human_would() {
        for (value, shape) in [
            ("false", ValueShape::Boolean),
            ("ON", ValueShape::Boolean),
            ("4821", ValueShape::Number),
            ("-1", ValueShape::Number),
            ("eu-west", ValueShape::Word),
            ("0042", ValueShape::Short),
            ("123456", ValueShape::Short),
            ("https://example.com", ValueShape::Url),
            ("q8Zr2LmN5pXw7TbV9cYk3HsD", ValueShape::Long),
        ] {
            assert_eq!(ValueShape::of(value), shape, "{value}");
        }
    }
}
