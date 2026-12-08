//! Universal AI harness auto-detection and MCP / hook adapter config generator (`hyperion adapter`).
//!
//! Supports Claude Code, Codex CLI, OpenCode, Cursor, VS Code, and T3 Code so any AI harness or
//! ADE can connect to `hyp mcp` and render approvals using its own native UI.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;
use serde_json::{Map, Value, json};

/// Supported AI harnesses and ADEs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum)]
pub enum HarnessKind {
    /// Anthropic Claude Code CLI / IDE extension.
    #[value(name = "claude")]
    Claude,
    /// OpenAI Codex CLI.
    #[value(name = "codex")]
    Codex,
    /// OpenCode terminal / desktop agent.
    #[value(name = "opencode")]
    OpenCode,
    /// Cursor editor.
    #[value(name = "cursor")]
    Cursor,
    /// Visual Studio Code.
    #[value(name = "vscode")]
    VsCode,
    /// T3 Code orchestrator / desktop ADE.
    #[value(name = "t3")]
    T3,
    /// Google Antigravity CLI (`agy`) / IDE.
    #[value(name = "antigravity", alias = "agy")]
    Antigravity,
}

impl HarnessKind {
    /// All supported harnesses in display order.
    pub const ALL: [Self; 7] = [
        Self::Claude,
        Self::Codex,
        Self::OpenCode,
        Self::Cursor,
        Self::VsCode,
        Self::T3,
        Self::Antigravity,
    ];

    /// Short CLI identifier (`claude`, `codex`, `opencode`, `cursor`, `vscode`, `t3`, `antigravity`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Cursor => "cursor",
            Self::VsCode => "vscode",
            Self::T3 => "t3",
            Self::Antigravity => "antigravity",
        }
    }

    /// Human-readable product name.
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex CLI",
            Self::OpenCode => "OpenCode",
            Self::Cursor => "Cursor",
            Self::VsCode => "VS Code",
            Self::T3 => "T3 Code",
            Self::Antigravity => "Antigravity (agy)",
        }
    }

    /// Native approval surface description for this harness.
    pub const fn approval_mechanism(self) -> &'static str {
        match self {
            Self::Claude => "MCP notify-only tools + PermissionRequest hook",
            Self::Codex => "MCP notify-only tools + PermissionRequest hook",
            Self::OpenCode => "MCP notify-only tools (stdio server)",
            Self::Cursor => "MCP notify-only tools (stdio server)",
            Self::VsCode => "MCP notify-only tools (stdio server)",
            Self::T3 => "MCP notify-only tools (stdio server)",
            Self::Antigravity => "MCP notify-only tools (stdio server)",
        }
    }

    /// Config serialization format for the primary MCP config file.
    pub const fn config_format(self) -> ConfigFormat {
        match self {
            Self::Codex => ConfigFormat::Toml,
            Self::Claude
            | Self::OpenCode
            | Self::Cursor
            | Self::VsCode
            | Self::T3
            | Self::Antigravity => ConfigFormat::Json,
        }
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Config file format used by a harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    Json,
    Toml,
}

impl ConfigFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Toml => "toml",
        }
    }
}

/// Result of probing the local environment for a specific harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HarnessDetection {
    pub kind: HarnessKind,
    pub detected: bool,
    pub approval_mechanism: String,
    pub config_path: PathBuf,
    pub notes: String,
}

/// Rendered configuration snippet and installation guidance for a harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterSnippet {
    pub kind: HarnessKind,
    pub format: ConfigFormat,
    pub config_path: String,
    pub snippet: String,
    pub extra_config: Option<(String, String)>,
    pub notes: String,
}

/// Result of a dry-run or applied adapter config installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub kind: HarnessKind,
    pub target_path: PathBuf,
    pub merged_content: String,
    pub backup_path: Option<PathBuf>,
    pub applied: bool,
}

/// Detects installed and active AI harnesses on this machine using the current process environment
/// and home directory.
pub fn detect_harnesses() -> Vec<HarnessDetection> {
    let home = dirs::home_dir();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let env_map: BTreeMap<String, String> = std::env::vars().collect();
    detect_harnesses_with(home.as_deref(), &cwd, &env_map)
}

/// Pure, deterministic harness detection parameterized by home dir, working dir, and env map.
pub fn detect_harnesses_with(
    home_dir: Option<&Path>,
    cwd: &Path,
    env: &BTreeMap<String, String>,
) -> Vec<HarnessDetection> {
    let in_tmux = env.get("TMUX").is_some_and(|v| !v.is_empty());
    let in_hyprland = env
        .get("HYPRLAND_INSTANCE_SIGNATURE")
        .is_some_and(|v| !v.is_empty());
    let term_program = env
        .get("TERM_PROGRAM")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();

    let mut env_context = Vec::new();
    if in_tmux {
        env_context.push("tmux");
    }
    if in_hyprland {
        env_context.push("Hyprland");
    }
    let context_suffix = if env_context.is_empty() {
        String::new()
    } else {
        format!(" ({})", env_context.join(", "))
    };

    HarnessKind::ALL
        .into_iter()
        .map(|kind| {
            let mut signals: Vec<&'static str> = Vec::new();

            match kind {
                HarnessKind::Claude => {
                    if env_has_nonempty(env, "CLAUDECODE") || env_has_prefix(env, "CLAUDE_CODE_") {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".claude") {
                        signals.push("~/.claude");
                    }
                }
                HarnessKind::Codex => {
                    if env_has_prefix(env, "CODEX_") {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".codex") {
                        signals.push("~/.codex");
                    }
                }
                HarnessKind::OpenCode => {
                    if env_has_nonempty(env, "OPENCODE") || env_has_prefix(env, "OPENCODE_") {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".config/opencode")
                        || cwd.join("opencode.json").exists()
                    {
                        signals.push("~/.config/opencode");
                    }
                }
                HarnessKind::Cursor => {
                    if env_has_prefix(env, "CURSOR_") || term_program.contains("cursor") {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".cursor") {
                        signals.push("~/.cursor");
                    }
                }
                HarnessKind::VsCode => {
                    if term_program == "vscode" || env_has_prefix(env, "VSCODE_") {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".vscode")
                        || path_exists(home_dir, ".config/Code")
                        || cwd.join(".vscode").exists()
                    {
                        signals.push("~/.vscode");
                    }
                }
                HarnessKind::T3 => {
                    if env_has_prefix(env, "T3_") {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".t3") {
                        signals.push("~/.t3");
                    }
                }
                HarnessKind::Antigravity => {
                    if env_has_nonempty(env, "ANTIGRAVITY_AGENT")
                        || env_has_prefix(env, "ANTIGRAVITY_")
                    {
                        signals.push("active env");
                    }
                    if path_exists(home_dir, ".gemini/config") {
                        signals.push("~/.gemini/config");
                    } else if path_exists(home_dir, ".config/antigravity") {
                        signals.push("~/.config/antigravity");
                    }
                }
            }

            let detected = !signals.is_empty();
            let config_path = default_config_path(kind, home_dir, cwd);
            let notes = if detected {
                format!("detected via {}{context_suffix}", signals.join(" + "))
            } else {
                format!("not detected{context_suffix}")
            };

            HarnessDetection {
                kind,
                detected,
                approval_mechanism: kind.approval_mechanism().to_owned(),
                config_path,
                notes,
            }
        })
        .collect()
}

/// Resolves the default target configuration file path for a harness.
pub fn default_config_path(kind: HarnessKind, home_dir: Option<&Path>, cwd: &Path) -> PathBuf {
    match kind {
        HarnessKind::Claude => home_dir
            .map(|h| h.join(".claude").join("settings.json"))
            .unwrap_or_else(|| cwd.join(".mcp.json")),
        HarnessKind::Codex => home_dir
            .map(|h| h.join(".codex").join("config.toml"))
            .unwrap_or_else(|| PathBuf::from(".codex/config.toml")),
        HarnessKind::OpenCode => cwd.join("opencode.json"),
        HarnessKind::Cursor => home_dir
            .map(|h| h.join(".cursor").join("mcp.json"))
            .unwrap_or_else(|| PathBuf::from(".cursor/mcp.json")),
        HarnessKind::VsCode => cwd.join(".vscode").join("mcp.json"),
        HarnessKind::T3 => home_dir
            .map(|h| h.join(".t3").join("mcp.json"))
            .unwrap_or_else(|| PathBuf::from(".t3/mcp.json")),
        HarnessKind::Antigravity => home_dir
            .map(|h| h.join(".gemini").join("config").join("mcp_config.json"))
            .unwrap_or_else(|| PathBuf::from(".gemini/config/mcp_config.json")),
    }
}

/// Renders ready-to-use configuration snippets for the requested harness.
pub fn render_adapter_config(
    kind: HarnessKind,
    hyperion_bin: &str,
    control_url: &str,
) -> AdapterSnippet {
    let args = vec!["mcp", "--control-url", control_url];

    match kind {
        HarnessKind::Claude => {
            let mcp_json = json!({
                "mcpServers": {
                    "hyperion": {
                        "command": hyperion_bin,
                        "args": args,
                        "env": {
                            "HYPERION_CONTROL_URL": control_url
                        }
                    }
                }
            });
            let hooks_json = json!({
                "hooks": {
                    "PermissionRequest": [
                        {
                            "matcher": "mcp__hyperion__.*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": format!("{hyperion_bin} adapter detect")
                                }
                            ]
                        }
                    ]
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Json,
                config_path: "~/.claude/settings.json (or project .mcp.json)".to_owned(),
                snippet: pretty_json(&mcp_json),
                extra_config: Some((
                    "~/.claude/settings.json (PermissionRequest hook)".to_owned(),
                    pretty_json(&hooks_json),
                )),
                notes: "Claude Code connects to `hyp mcp` over stdio. Add the optional hooks block to ~/.claude/settings.json to integrate with PermissionRequest events. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
        HarnessKind::Codex => {
            let toml_snippet = format!(
                "[mcp_servers.hyperion]\ncommand = {}\nargs = [\"mcp\", \"--control-url\", {}]\n\n[mcp_servers.hyperion.env]\nHYPERION_CONTROL_URL = {}\n",
                toml_quote(hyperion_bin),
                toml_quote(control_url),
                toml_quote(control_url),
            );
            let hooks_json = json!({
                "hooks": {
                    "PermissionRequest": [
                        {
                            "matcher": "hyperion",
                            "command": format!("{hyperion_bin} audit --limit 1 --json")
                        }
                    ]
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Toml,
                config_path: "~/.codex/config.toml".to_owned(),
                snippet: toml_snippet,
                extra_config: Some((
                    "~/.codex/hooks.json (PermissionRequest hook)".to_owned(),
                    pretty_json(&hooks_json),
                )),
                notes: "Codex CLI loads stdio MCP servers from ~/.codex/config.toml alongside ~/.codex/hooks.json. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
        HarnessKind::OpenCode => {
            let opencode_json = json!({
                "$schema": "https://opencode.ai/config.json",
                "mcp": {
                    "hyperion": {
                        "type": "local",
                        "command": [hyperion_bin, "mcp", "--control-url", control_url],
                        "enabled": true,
                        "environment": {
                            "HYPERION_CONTROL_URL": control_url
                        }
                    }
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Json,
                config_path: "opencode.json (or ~/.config/opencode/opencode.json)".to_owned(),
                snippet: pretty_json(&opencode_json),
                extra_config: None,
                notes: "OpenCode spawns `hyp mcp` as a local stdio MCP server. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
        HarnessKind::Cursor => {
            let cursor_json = json!({
                "mcpServers": {
                    "hyperion": {
                        "command": hyperion_bin,
                        "args": args,
                        "env": {
                            "HYPERION_CONTROL_URL": control_url
                        }
                    }
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Json,
                config_path: "~/.cursor/mcp.json".to_owned(),
                snippet: pretty_json(&cursor_json),
                extra_config: None,
                notes: "Cursor registers `hyperion` as a stdio MCP server. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
        HarnessKind::VsCode => {
            let vscode_json = json!({
                "servers": {
                    "hyperion": {
                        "type": "stdio",
                        "command": hyperion_bin,
                        "args": args,
                        "env": {
                            "HYPERION_CONTROL_URL": control_url
                        }
                    }
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Json,
                config_path: ".vscode/mcp.json".to_owned(),
                snippet: pretty_json(&vscode_json),
                extra_config: None,
                notes: "VS Code MCP configuration uses the top-level `servers` key with `type: \"stdio\"`. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
        HarnessKind::T3 => {
            let t3_json = json!({
                "mcpServers": {
                    "hyperion": {
                        "command": hyperion_bin,
                        "args": args,
                        "env": {
                            "HYPERION_CONTROL_URL": control_url
                        }
                    }
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Json,
                config_path: "~/.t3/mcp.json".to_owned(),
                snippet: pretty_json(&t3_json),
                extra_config: None,
                notes: "T3 Code registers `hyp mcp` as a stdio MCP server. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
        HarnessKind::Antigravity => {
            let agy_json = json!({
                "mcpServers": {
                    "hyperion": {
                        "command": hyperion_bin,
                        "args": args,
                        "env": {
                            "HYPERION_CONTROL_URL": control_url
                        }
                    }
                }
            });
            AdapterSnippet {
                kind,
                format: ConfigFormat::Json,
                config_path: "~/.gemini/config/mcp_config.json".to_owned(),
                snippet: pretty_json(&agy_json),
                extra_config: None,
                notes: "Antigravity (`agy`) registers `hyp mcp` as a stdio MCP server in `~/.gemini/config/mcp_config.json`. Approvals stay out-of-band (`hyp prompt`, dashboard, Slack/Discord/ntfy/webhook): the MCP tools only list and report pending escalations and can never approve one.".to_owned(),
            }
        }
    }
}

/// Safely merges the `hyperion` MCP server entry into the harness's default config path.
///
/// Dry-run by default (`apply == false`); when `apply == true`, creates parent directories,
/// writes a `.bak` backup if the file already existed, and writes the merged config while
/// preserving all existing keys and sibling server entries.
pub fn install_adapter_config(
    kind: HarnessKind,
    hyperion_bin: &str,
    control_url: &str,
    apply: bool,
) -> Result<InstallOutcome> {
    let home = dirs::home_dir();
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let target_path = default_config_path(kind, home.as_deref(), &cwd);
    install_adapter_to_path(kind, &target_path, hyperion_bin, control_url, apply)
}

/// Like [`install_adapter_config`], targeting an explicit file path (useful for tests).
pub fn install_adapter_to_path(
    kind: HarnessKind,
    target_path: &Path,
    hyperion_bin: &str,
    control_url: &str,
    apply: bool,
) -> Result<InstallOutcome> {
    let existing = if target_path.exists() {
        Some(
            fs::read_to_string(target_path)
                .with_context(|| format!("failed to read {}", target_path.display()))?,
        )
    } else {
        None
    };

    let merged_content = match kind.config_format() {
        ConfigFormat::Json => {
            merge_json_config(kind, existing.as_deref(), hyperion_bin, control_url)?
        }
        ConfigFormat::Toml => merge_codex_toml(existing.as_deref(), hyperion_bin, control_url)?,
    };

    if !apply {
        return Ok(InstallOutcome {
            kind,
            target_path: target_path.to_path_buf(),
            merged_content,
            backup_path: None,
            applied: false,
        });
    }

    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }

    let backup_path = if let Some(prev) = existing {
        let bak = backup_path_for(target_path);
        fs::write(&bak, prev)
            .with_context(|| format!("failed to write backup {}", bak.display()))?;
        Some(bak)
    } else {
        None
    };

    fs::write(target_path, &merged_content)
        .with_context(|| format!("failed to write {}", target_path.display()))?;

    Ok(InstallOutcome {
        kind,
        target_path: target_path.to_path_buf(),
        merged_content,
        backup_path,
        applied: true,
    })
}

fn merge_json_config(
    kind: HarnessKind,
    existing: Option<&str>,
    hyperion_bin: &str,
    control_url: &str,
) -> Result<String> {
    let mut root: Map<String, Value> = match existing {
        Some(text) if !text.trim().is_empty() => {
            let parsed: Value =
                serde_json::from_str(text).context("existing config file is not valid JSON")?;
            match parsed {
                Value::Object(map) => map,
                _ => bail!("existing JSON config root must be an object"),
            }
        }
        _ => Map::new(),
    };

    let (section_key, server_entry) = match kind {
        HarnessKind::Claude | HarnessKind::Cursor | HarnessKind::T3 | HarnessKind::Antigravity => (
            "mcpServers",
            json!({
                "command": hyperion_bin,
                "args": ["mcp", "--control-url", control_url],
                "env": {
                    "HYPERION_CONTROL_URL": control_url
                }
            }),
        ),
        HarnessKind::VsCode => (
            "servers",
            json!({
                "type": "stdio",
                "command": hyperion_bin,
                "args": ["mcp", "--control-url", control_url],
                "env": {
                    "HYPERION_CONTROL_URL": control_url
                }
            }),
        ),
        HarnessKind::OpenCode => (
            "mcp",
            json!({
                "type": "local",
                "command": [hyperion_bin, "mcp", "--control-url", control_url],
                "enabled": true,
                "environment": {
                    "HYPERION_CONTROL_URL": control_url
                }
            }),
        ),
        HarnessKind::Codex => {
            bail!("Codex uses TOML config, not JSON");
        }
    };

    let section = root
        .entry(section_key.to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(section_map) = section.as_object_mut() else {
        bail!("existing '{section_key}' field in config is not a JSON object");
    };
    section_map.insert("hyperion".to_owned(), server_entry);

    let mut out = serde_json::to_string_pretty(&Value::Object(root))
        .context("failed to serialize merged JSON config")?;
    out.push('\n');
    Ok(out)
}

fn merge_codex_toml(
    existing: Option<&str>,
    hyperion_bin: &str,
    control_url: &str,
) -> Result<String> {
    let mut root: toml::Table = match existing {
        Some(text) if !text.trim().is_empty() => {
            toml::from_str(text).context("existing Codex config is not valid TOML")?
        }
        _ => toml::Table::new(),
    };

    let mcp_servers_val = root
        .entry("mcp_servers".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let Some(mcp_servers) = mcp_servers_val.as_table_mut() else {
        bail!("existing 'mcp_servers' field in Codex config is not a TOML table");
    };

    let mut env_table = toml::Table::new();
    env_table.insert(
        "HYPERION_CONTROL_URL".to_owned(),
        toml::Value::String(control_url.to_owned()),
    );

    let mut hyperion_table = toml::Table::new();
    hyperion_table.insert(
        "command".to_owned(),
        toml::Value::String(hyperion_bin.to_owned()),
    );
    hyperion_table.insert(
        "args".to_owned(),
        toml::Value::Array(vec![
            toml::Value::String("mcp".to_owned()),
            toml::Value::String("--control-url".to_owned()),
            toml::Value::String(control_url.to_owned()),
        ]),
    );
    hyperion_table.insert("env".to_owned(), toml::Value::Table(env_table));

    mcp_servers.insert("hyperion".to_owned(), toml::Value::Table(hyperion_table));

    toml::to_string_pretty(&root).context("failed to serialize merged Codex TOML config")
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn pretty_json(value: &Value) -> String {
    let mut s = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    s.push('\n');
    s
}

fn toml_quote(value: &str) -> String {
    toml::Value::String(value.to_owned()).to_string()
}

fn env_has_nonempty(env: &BTreeMap<String, String>, key: &str) -> bool {
    env.get(key).is_some_and(|v| !v.trim().is_empty())
}

fn env_has_prefix(env: &BTreeMap<String, String>, prefix: &str) -> bool {
    env.iter()
        .any(|(k, v)| k.starts_with(prefix) && !v.trim().is_empty())
}

fn path_exists(home_dir: Option<&Path>, rel: &str) -> bool {
    home_dir.is_some_and(|h| h.join(rel).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antigravity_detected_via_env_and_installs_mcp_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut env = BTreeMap::new();
        env.insert("ANTIGRAVITY_AGENT".to_owned(), "1".to_owned());

        let detected = detect_harnesses_with(Some(dir.path()), dir.path(), &env);
        let agy = detected
            .into_iter()
            .find(|d| d.kind == HarnessKind::Antigravity)
            .expect("antigravity harness present");
        assert!(agy.detected);
        assert_eq!(
            agy.config_path,
            dir.path().join(".gemini/config/mcp_config.json")
        );

        let outcome = install_adapter_to_path(
            HarnessKind::Antigravity,
            &agy.config_path,
            "hyperion",
            "http://127.0.0.1:8788",
            true,
        )
        .expect("install antigravity mcp config");
        assert!(outcome.applied);
        let parsed: Value = serde_json::from_str(&outcome.merged_content).expect("valid json");
        assert_eq!(parsed["mcpServers"]["hyperion"]["command"], "hyperion");
    }
}
