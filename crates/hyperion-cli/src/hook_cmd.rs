use std::io::{self, Write};

use clap::ValueEnum;

/// Supported shells for `hyp hook <SHELL>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum HookShell {
    Zsh,
    Bash,
    Fish,
}

const ZSH_HOOK_SCRIPT: &str = r#"# Hyperion zero-friction shell hook for Zsh
# Add to ~/.zshrc:
#   eval "$(hyp hook zsh)"

_HYPERION_DIR_GHOSTED=0

_hyperion_file_has_ghost() {
  local _env_file="$1"
  [ -f "$_env_file" ] && command grep -Eq '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=.*HYP_GHOST_' "$_env_file" 2>/dev/null
}

# True when plain commands here should run behind Hyperion. A lone ghosted .env.<name> needs
# --env-file (left in _HYPERION_VARIANT). Production files and folders with several are only
# named (_HYPERION_HINT): an environment is never picked for you.
_hyperion_dir_has_ghost_env() {
  setopt local_options null_glob
  _HYPERION_VARIANT=""
  _HYPERION_HINT=""
  if [ -f .env ]; then
    _hyperion_file_has_ghost .env
    return $?
  fi
  if [ -f .env.local ]; then
    _hyperion_file_has_ghost .env.local
    return $?
  fi
  [ -z "${HYPERION_NO_ENV_FILE:-}" ] || return 1
  local _file _found="" _count=0
  for _file in .env.*; do
    case "$_file" in
      *[!A-Za-z0-9._-]*|*.example|*.sample|*.template|*.dist|*.vault) continue ;;
    esac
    _hyperion_file_has_ghost "$_file" || continue
    _found="${_found:+$_found }$_file"
    _count=$((_count + 1))
  done
  [ "$_count" -gt 0 ] || return 1
  case "$_found" in
    *[Pp][Rr][Oo][Dd]*) ;;
    *)
      if [ "$_count" -eq 1 ]; then
        _HYPERION_VARIANT="$_found"
        return 0
      fi
      ;;
  esac
  _HYPERION_HINT="$_found"
  return 1
}

_hyperion_check_dir() {
  if _hyperion_dir_has_ghost_env; then
    _HYPERION_DIR_GHOSTED=1
  else
    _HYPERION_DIR_GHOSTED=0
  fi
}

_hyperion_run_shim() {
  local _cmd="$1"
  shift
  if [[ "${HYPERION_ACTIVE:-0}" != "1" ]] && _hyperion_dir_has_ghost_env; then
    if command -v hyp >/dev/null 2>&1; then
      if [[ -n "$_HYPERION_VARIANT" ]]; then
        printf 'hyperion: using --env-file %s\n' "$_HYPERION_VARIANT" >&2
        hyp run --env-file "$_HYPERION_VARIANT" -- "$_cmd" "$@"
      else
        hyp run -- "$_cmd" "$@"
      fi
      return $?
    elif command -v hyperion >/dev/null 2>&1; then
      if [[ -n "$_HYPERION_VARIANT" ]]; then
        printf 'hyperion: using --env-file %s\n' "$_HYPERION_VARIANT" >&2
        hyperion run --env-file "$_HYPERION_VARIANT" -- "$_cmd" "$@"
      else
        hyperion run -- "$_cmd" "$@"
      fi
      return $?
    fi
  elif [[ "${HYPERION_ACTIVE:-0}" != "1" && -n "$_HYPERION_HINT" ]]; then
    printf 'hyperion: not loading %s; to use one: hyp --env-file <file> %s\n' "$_HYPERION_HINT" "$_cmd" >&2
  fi
  command "$_cmd" "$@"
}

autoload -Uz add-zsh-hook
add-zsh-hook -d chpwd _hyperion_check_dir 2>/dev/null || true
add-zsh-hook chpwd _hyperion_check_dir
_hyperion_check_dir

claude()   { _hyperion_run_shim claude "$@"; }
codex()    { _hyperion_run_shim codex "$@"; }
opencode() { _hyperion_run_shim opencode "$@"; }
aider()    { _hyperion_run_shim aider "$@"; }
gh()       { _hyperion_run_shim gh "$@"; }
curl()     { _hyperion_run_shim curl "$@"; }
"#;

const BASH_HOOK_SCRIPT: &str = r#"# Hyperion zero-friction shell hook for Bash
# Add to ~/.bashrc:
#   eval "$(hyp hook bash)"

_HYPERION_DIR_GHOSTED=0
_HYPERION_LAST_PWD=""

_hyperion_file_has_ghost() {
  local _env_file="$1"
  [ -f "$_env_file" ] && command grep -Eq '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=.*HYP_GHOST_' "$_env_file" 2>/dev/null
}

# True when plain commands here should run behind Hyperion. A lone ghosted .env.<name> needs
# --env-file (left in _HYPERION_VARIANT). Production files and folders with several are only
# named (_HYPERION_HINT): an environment is never picked for you.
_hyperion_dir_has_ghost_env() {
  _HYPERION_VARIANT=""
  _HYPERION_HINT=""
  if [ -f .env ]; then
    _hyperion_file_has_ghost .env
    return $?
  fi
  if [ -f .env.local ]; then
    _hyperion_file_has_ghost .env.local
    return $?
  fi
  [ -z "${HYPERION_NO_ENV_FILE:-}" ] || return 1
  local _file _found="" _count=0
  for _file in .env.*; do
    case "$_file" in
      *[!A-Za-z0-9._-]*|*.example|*.sample|*.template|*.dist|*.vault) continue ;;
    esac
    _hyperion_file_has_ghost "$_file" || continue
    _found="${_found:+$_found }$_file"
    _count=$((_count + 1))
  done
  [ "$_count" -gt 0 ] || return 1
  case "$_found" in
    *[Pp][Rr][Oo][Dd]*) ;;
    *)
      if [ "$_count" -eq 1 ]; then
        _HYPERION_VARIANT="$_found"
        return 0
      fi
      ;;
  esac
  _HYPERION_HINT="$_found"
  return 1
}

_hyperion_check_dir() {
  _HYPERION_LAST_PWD="$PWD"
  if _hyperion_dir_has_ghost_env; then
    _HYPERION_DIR_GHOSTED=1
  else
    _HYPERION_DIR_GHOSTED=0
  fi
}

_hyperion_prompt_hook() {
  if [[ "$PWD" != "$_HYPERION_LAST_PWD" ]]; then
    _hyperion_check_dir
  fi
}

_hyperion_run_shim() {
  local _cmd="$1"
  shift
  if [[ "${HYPERION_ACTIVE:-0}" != "1" ]] && _hyperion_dir_has_ghost_env; then
    if command -v hyp >/dev/null 2>&1; then
      if [[ -n "$_HYPERION_VARIANT" ]]; then
        printf 'hyperion: using --env-file %s\n' "$_HYPERION_VARIANT" >&2
        hyp run --env-file "$_HYPERION_VARIANT" -- "$_cmd" "$@"
      else
        hyp run -- "$_cmd" "$@"
      fi
      return $?
    elif command -v hyperion >/dev/null 2>&1; then
      if [[ -n "$_HYPERION_VARIANT" ]]; then
        printf 'hyperion: using --env-file %s\n' "$_HYPERION_VARIANT" >&2
        hyperion run --env-file "$_HYPERION_VARIANT" -- "$_cmd" "$@"
      else
        hyperion run -- "$_cmd" "$@"
      fi
      return $?
    fi
  elif [[ "${HYPERION_ACTIVE:-0}" != "1" && -n "$_HYPERION_HINT" ]]; then
    printf 'hyperion: not loading %s; to use one: hyp --env-file <file> %s\n' "$_HYPERION_HINT" "$_cmd" >&2
  fi
  command "$_cmd" "$@"
}

case ";${PROMPT_COMMAND:-};" in
  *";_hyperion_prompt_hook;"*) ;;
  *)
    if [[ -n "${PROMPT_COMMAND:-}" ]]; then
      PROMPT_COMMAND="_hyperion_prompt_hook;${PROMPT_COMMAND}"
    else
      PROMPT_COMMAND="_hyperion_prompt_hook"
    fi
    ;;
esac

_hyperion_check_dir

claude()   { _hyperion_run_shim claude "$@"; }
codex()    { _hyperion_run_shim codex "$@"; }
opencode() { _hyperion_run_shim opencode "$@"; }
aider()    { _hyperion_run_shim aider "$@"; }
gh()       { _hyperion_run_shim gh "$@"; }
curl()     { _hyperion_run_shim curl "$@"; }
"#;

const FISH_HOOK_SCRIPT: &str = r#"# Hyperion zero-friction shell hook for Fish
# Add to ~/.config/fish/config.fish:
#   hyp hook fish | source

set -g _HYPERION_DIR_GHOSTED 0

function _hyperion_file_has_ghost
    set -l _env_file $argv[1]
    test -f "$_env_file"; and command grep -Eq '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=.*HYP_GHOST_' "$_env_file" 2>/dev/null
end

# True when plain commands here should run behind Hyperion. A lone ghosted .env.<name> needs
# --env-file (left in _HYPERION_VARIANT). Production files and folders with several are only
# named (_HYPERION_HINT): an environment is never picked for you.
function _hyperion_dir_has_ghost_env
    set -g _HYPERION_VARIANT ""
    set -g _HYPERION_HINT ""
    if test -f .env
        _hyperion_file_has_ghost .env
        return $status
    end
    if test -f .env.local
        _hyperion_file_has_ghost .env.local
        return $status
    end
    test -z "$HYPERION_NO_ENV_FILE"; or return 1
    set -l _found
    for _file in .env.*
        string match -qr '^\.env\.[A-Za-z0-9._-]+$' -- $_file; or continue
        string match -qr '\.(example|sample|template|dist|vault)$' -- $_file; and continue
        _hyperion_file_has_ghost $_file; and set -a _found $_file
    end
    test (count $_found) -gt 0; or return 1
    if test (count $_found) -eq 1; and not string match -qi '*prod*' -- $_found
        set -g _HYPERION_VARIANT $_found
        return 0
    end
    set -g _HYPERION_HINT "$_found"
    return 1
end

function _hyperion_check_dir --on-variable PWD
    if _hyperion_dir_has_ghost_env
        set -g _HYPERION_DIR_GHOSTED 1
    else
        set -g _HYPERION_DIR_GHOSTED 0
    end
end

function _hyperion_run_shim
    set -l _cmd $argv[1]
    set -l _args $argv[2..-1]
    if test "$HYPERION_ACTIVE" != "1"; and _hyperion_dir_has_ghost_env
        set -l _env_args
        if test -n "$_HYPERION_VARIANT"
            echo "hyperion: using --env-file $_HYPERION_VARIANT" >&2
            set _env_args --env-file $_HYPERION_VARIANT
        end
        if type -q hyp
            if test -n "$_HYPERION_VARIANT"
                hyp run $_env_args -- $_cmd $_args
            else
                hyp run -- $_cmd $_args
            end
            return $status
        else if type -q hyperion
            hyperion run $_env_args -- $_cmd $_args
            return $status
        end
    else if test "$HYPERION_ACTIVE" != "1"; and test -n "$_HYPERION_HINT"
        echo "hyperion: not loading $_HYPERION_HINT; to use one: hyp --env-file <file> $_cmd" >&2
    end
    command $_cmd $_args
end

_hyperion_check_dir

function claude --wraps claude
    _hyperion_run_shim claude $argv
end

function codex --wraps codex
    _hyperion_run_shim codex $argv
end

function opencode --wraps opencode
    _hyperion_run_shim opencode $argv
end

function aider --wraps aider
    _hyperion_run_shim aider $argv
end

function gh --wraps gh
    _hyperion_run_shim gh $argv
end

function curl --wraps curl
    _hyperion_run_shim curl $argv
end
"#;

/// Returns the static shell hook script for the requested shell.
pub fn render_hook_script(shell: HookShell) -> &'static str {
    match shell {
        HookShell::Zsh => ZSH_HOOK_SCRIPT,
        HookShell::Bash => BASH_HOOK_SCRIPT,
        HookShell::Fish => FISH_HOOK_SCRIPT,
    }
}

/// Writes the shell hook script for `shell` to stdout.
pub fn run_hook(shell: HookShell) -> anyhow::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(render_hook_script(shell).as_bytes())?;
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_SHIMS: &[&str] = &["claude", "codex", "opencode", "aider", "gh", "curl"];
    const EXPECTED_GHOST_ENV_GREP: &str = r#"grep -Eq '^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=.*HYP_GHOST_' "$_env_file""#;

    #[test]
    fn all_shells_contain_required_guards_and_shims() {
        for shell in [HookShell::Zsh, HookShell::Bash, HookShell::Fish] {
            let script = render_hook_script(shell);
            assert!(
                script.contains("HYPERION_ACTIVE"),
                "{shell:?} script missing HYPERION_ACTIVE guard"
            );
            assert!(
                script.contains("_hyperion_dir_has_ghost_env"),
                "{shell:?} script missing live _hyperion_dir_has_ghost_env helper"
            );
            assert!(
                script.contains(EXPECTED_GHOST_ENV_GREP),
                "{shell:?} script missing strict dotenv assignment regex"
            );
            assert!(
                script.contains(".env.local"),
                "{shell:?} script missing .env.local fallback"
            );
            assert!(
                script.contains("hyp run --"),
                "{shell:?} script missing hyp run invocation"
            );
            for shim in EXPECTED_SHIMS {
                assert!(
                    script.contains(shim),
                    "{shell:?} script missing shim for {shim}"
                );
            }
        }
    }

    #[test]
    fn zsh_hook_uses_chpwd_and_live_shim_check() {
        let script = render_hook_script(HookShell::Zsh);
        assert!(script.contains(r#"eval "$(hyp hook zsh)""#));
        assert!(script.contains("add-zsh-hook chpwd _hyperion_check_dir"));
        assert!(script.contains(
            r#"if [[ "${HYPERION_ACTIVE:-0}" != "1" ]] && _hyperion_dir_has_ghost_env; then"#
        ));
        assert!(script.contains(r#"command "$_cmd" "$@""#));
    }

    #[test]
    fn bash_hook_preserves_prompt_command_and_uses_live_shim_check() {
        let script = render_hook_script(HookShell::Bash);
        assert!(script.contains(r#"eval "$(hyp hook bash)""#));
        assert!(script.contains("PROMPT_COMMAND=\"_hyperion_prompt_hook;${PROMPT_COMMAND}\""));
        assert!(script.contains(
            r#"if [[ "${HYPERION_ACTIVE:-0}" != "1" ]] && _hyperion_dir_has_ghost_env; then"#
        ));
        assert!(script.contains(r#"command "$_cmd" "$@""#));
    }

    #[test]
    fn fish_hook_uses_pwd_watcher_and_live_shim_check() {
        let script = render_hook_script(HookShell::Fish);
        assert!(script.contains("hyp hook fish | source"));
        assert!(script.contains("--on-variable PWD"));
        assert!(
            script
                .contains(r#"if test "$HYPERION_ACTIVE" != "1"; and _hyperion_dir_has_ghost_env"#)
        );
        assert!(script.contains("command $_cmd $_args"));
        for shim in EXPECTED_SHIMS {
            assert!(
                script.contains(&format!("function {shim} --wraps {shim}")),
                "fish script missing --wraps function for {shim}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn bash_hook_live_evaluates_cd_and_env_edits_and_ignores_comments() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bin_dir = tmp.path().join("bin");
        let empty_dir = tmp.path().join("empty");
        let project_dir = tmp.path().join("project");
        std::fs::create_dir_all(&bin_dir).expect("bin_dir");
        std::fs::create_dir_all(&empty_dir).expect("empty_dir");
        std::fs::create_dir_all(&project_dir).expect("project_dir");

        // Fake `hyp` and `gh` binaries to observe whether wrapping occurred.
        let fake_hyp = bin_dir.join("hyp");
        std::fs::write(&fake_hyp, "#!/bin/sh\necho \"WRAPPED:$*\"\n").expect("write hyp");
        std::fs::set_permissions(&fake_hyp, std::fs::Permissions::from_mode(0o755))
            .expect("chmod hyp");

        let fake_gh = bin_dir.join("gh");
        std::fs::write(&fake_gh, "#!/bin/sh\necho \"DIRECT:$*\"\n").expect("write gh");
        std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755))
            .expect("chmod gh");

        let hook_path = tmp.path().join("hook.bash");
        std::fs::write(&hook_path, render_hook_script(HookShell::Bash)).expect("write hook");

        std::fs::write(project_dir.join(".env"), "API_KEY=HYP_GHOST_OPENAI\n")
            .expect("write project .env");

        let script = format!(
            r#"
set -e
export PATH="{bin}:$PATH"
PROMPT_COMMAND="existing_hook"
cd "{empty}"
source "{hook}"
echo "PC=$PROMPT_COMMAND"
# 1. cd && gh in a single command without PROMPT_COMMAND running
cd "{project}" && gh pr list
# 2. HYPERION_ACTIVE=1 bypasses wrapping
HYPERION_ACTIVE=1 gh pr list
# 3. Comment-only .env edit takes effect immediately (no wrap)
printf '# HYP_GHOST_OPENAI\n# export API_KEY=HYP_GHOST_OPENAI\n' > .env
gh pr list
# 4. A ghosted .env.local only takes effect after .env is removed
printf '  export API_KEY=HYP_GHOST_OPENAI\n' > .env.local
gh pr list
rm .env
gh pr list
"#,
            bin = bin_dir.display(),
            empty = empty_dir.display(),
            hook = hook_path.display(),
            project = project_dir.display(),
        );

        let output = Command::new("bash")
            .arg("-c")
            .arg(script)
            .output()
            .expect("run bash");
        assert!(
            output.status.success(),
            "bash failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(
            lines,
            vec![
                "PC=_hyperion_prompt_hook;existing_hook",
                "WRAPPED:run -- gh pr list",
                "DIRECT:pr list",
                "DIRECT:pr list",
                "DIRECT:pr list",
                "WRAPPED:run -- gh pr list",
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn bash_hook_passes_a_lone_variant_and_never_picks_production_or_ambiguous_ones() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        let tmp = tempfile::tempdir().expect("tempdir");
        let bin_dir = tmp.path().join("bin");
        let project = tmp.path().join("project");
        std::fs::create_dir_all(&bin_dir).expect("bin_dir");
        std::fs::create_dir_all(&project).expect("project");
        for (name, label) in [("hyp", "WRAPPED"), ("gh", "DIRECT")] {
            let path = bin_dir.join(name);
            std::fs::write(&path, format!("#!/bin/sh\necho \"{label}:$*\"\n")).expect("fake");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let hook_path = tmp.path().join("hook.bash");
        std::fs::write(&hook_path, render_hook_script(HookShell::Bash)).expect("write hook");

        let script = format!(
            r#"
set -eu
export PATH="{bin}:$PATH"
unset HYPERION_ACTIVE HYPERION_NO_ENV_FILE
cd "{project}"
source "{hook}"
ghost='API_KEY=HYP_GHOST_OPENAI'
gh a
echo "$ghost" > .env.staging
echo "$ghost" > .env.example
gh b
echo "$ghost" > .env.development
gh c
rm .env.development .env.staging
echo "$ghost" > .env.production
gh d
echo 'PORT=1' > .env
gh e
"#,
            bin = bin_dir.display(),
            hook = hook_path.display(),
            project = project.display(),
        );
        let output = Command::new("bash")
            .arg("-c")
            .arg(script)
            .output()
            .expect("run bash");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "bash failed: {stderr}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .collect::<Vec<_>>(),
            vec![
                "DIRECT:a",
                "WRAPPED:run --env-file .env.staging -- gh b",
                "DIRECT:c",
                "DIRECT:d",
                "DIRECT:e",
            ]
        );
        assert!(stderr.contains("not loading .env.development .env.staging"));
        assert!(stderr.contains("not loading .env.production"));
    }
}
