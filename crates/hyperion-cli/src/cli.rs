use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{
    ArgMatches, Args, CommandFactory, FromArgMatches, Parser, Subcommand, error::ErrorKind,
};
use hyperion_core::CapabilityScope;
use hyperion_core::protocol::{DEFAULT_CONTROL_ADDR, DEFAULT_PROXY_ADDR};
use hyperion_proxy::CidrNet;

use crate::adapter::HarnessKind;
use crate::lease_cmd::{parse_lease_ttl, parse_scope_arg, parse_spend_usd};
use crate::popup::ApprovalSurface;

/// Keep real secrets off disk and out of untrusted processes.
#[derive(Debug, Parser)]
#[command(name = "hyperion", version, about)]
pub struct Cli {
    /// Hyperion data directory (defaults to ~/.hyperion).
    #[arg(long, global = true, env = "HYPERION_HOME", value_name = "PATH")]
    pub dir: Option<PathBuf>,

    /// Show startup details, and print approval links (they carry a live token) on freeze.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    /// Parse the full CLI, including run options supplied before an external command.
    pub fn try_parse_invocation(mut argv: Vec<OsString>) -> Result<Self, clap::Error> {
        // Skip leading Hyperion globals. Stop before the first other token so
        // arguments following the child command stay untouched.
        let mut first = 1;
        while let Some(arg) = argv.get(first).and_then(|arg| arg.to_str()) {
            if arg == "--dir" {
                first += 2;
            } else if arg.starts_with("--dir=") || matches!(arg, "-v" | "--verbose") {
                first += 1;
            } else {
                break;
            }
        }
        if let Some(arg) = argv.get(first).and_then(|arg| arg.to_str())
            && is_run_option(arg)
        {
            argv.insert(1, "run".into());
            let mut matches = Self::command()
                .mut_subcommand("run", |run| {
                    // The shorthand must reject misspelled flags before the child.
                    // Once its name is seen, trailing_var_arg forwards every token.
                    run.mut_arg("cmd", |child| child.allow_hyphen_values(false))
                })
                .try_get_matches_from(argv)?;
            return Self::from_arg_matches_mut(&mut matches);
        }
        Self::try_parse_from(argv)
    }
}

fn is_run_option(token: &str) -> bool {
    if !token.starts_with('-') {
        return false;
    }
    let run = RunArgs::augment_args(clap::Command::new("run"));
    if let Some(long) = token.strip_prefix("--") {
        let name = long.split('=').next().unwrap_or_default();
        return run.get_arguments().any(|arg| {
            arg.get_long() == Some(name)
                || arg
                    .get_all_aliases()
                    .is_some_and(|aliases| aliases.contains(&name))
        });
    }
    let short = token.chars().nth(1);
    run.get_arguments()
        .any(|arg| short.is_some() && arg.get_short() == short)
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize the data directory, local CA, and starter policy.
    #[command(hide = true)]
    Init(InitArgs),

    /// Save, list, or delete secrets in your vault.
    Secret(SecretArgs),

    /// Hide, restore, share, or inspect secrets in .env files.
    Env(EnvArgs),

    /// Manage the vault-held secret that signs escalation webhooks.
    #[command(hide = true)]
    Notify(NotifyArgs),

    /// Start the background proxy and approval UI.
    Up(UpArgs),

    /// Run any command with real secrets injected.
    Run(RunArgs),

    /// See every request made through Hyperion.
    Audit(AuditArgs),

    /// Create temporary, limited-access tokens.
    Lease(LeaseArgs),

    /// Share your local proxy with remote machines.
    Gateway(GatewayArgs),

    /// Run a Docker container without host secrets.
    Docker(DockerArgs),

    /// Connect Hyperion to AI editors and tools.
    Mcp(McpArgs),

    /// Detect AI harnesses/ADEs and generate or install Hyperion MCP adapter configs.
    #[command(hide = true)]
    Adapter(AdapterArgs),

    /// Open a native terminal permission card for a frozen escalation.
    #[command(hide = true)]
    Prompt(PromptArgs),

    /// Show active Hyperion state: CA, vault, policy, leases, and ledger.
    #[command(hide = true)]
    Status(StatusArgs),

    /// Check that Hyperion is set up and healthy.
    Doctor(DoctorArgs),

    /// Print Hyperion version and build target metadata.
    #[command(hide = true)]
    Version(VersionArgs),

    /// Check for and (on Linux/macOS) install the latest verified Hyperion release.
    #[command(hide = true)]
    Update(UpdateArgs),

    /// Remove Hyperion's local CA, data, shell hooks, and binaries.
    #[command(hide = true)]
    Uninstall(UninstallArgs),

    /// Generate shell tab-completion scripts (bash, zsh, fish, powershell, elvish).
    #[command(hide = true)]
    Completion(CompletionArgs),

    /// Output a lightweight shell hook (zsh, bash, fish) that auto-routes ghosted directories.
    #[command(hide = true)]
    Hook(HookArgs),

    /// Trust, lock, or inspect a repo-local `hyperion.toml` (anti-tamper pinning).
    #[command(hide = true)]
    Policy(PolicyArgs),

    /// Add shell auto-routing and tab completion.
    Shell {
        #[command(subcommand)]
        command: ShellCommand,
    },

    /// Set up, update, or uninstall Hyperion.
    System {
        #[command(subcommand)]
        command: SystemCommand,
    },

    /// Shorthand for `hyp run -- <CMD>...`.
    #[command(external_subcommand)]
    External(Vec<String>),
}

#[derive(Debug, Subcommand)]
pub enum SystemCommand {
    /// Initialize the data directory, local CA, and starter policy.
    Init(InitArgs),
    /// Show local CA, vault, policy, leases, and ledger state.
    Status(StatusArgs),
    /// Trust, lock, or inspect a repo-local policy.
    Policy(PolicyArgs),
    /// Check for and install the latest verified release.
    Update(UpdateArgs),
    /// Remove local Hyperion data, hooks, and binaries.
    Uninstall(UninstallArgs),
}

#[derive(Debug, Subcommand)]
pub enum ShellCommand {
    /// Generate a hook that auto-routes commands in ghosted directories.
    Hook(HookArgs),
    /// Generate tab completions.
    Completion(CompletionArgs),
    /// Generate both the hook and tab completions.
    Init(HookArgs),
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Overwrite an existing starter hyperion.toml if present.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// List what would be removed without changing any files.
    #[arg(long)]
    pub dry_run: bool,

    /// Skip confirmation (required when stdin is not a terminal).
    #[arg(short, long)]
    pub yes: bool,

    /// Preserve the vault, OS keyring entries, and secret scope configuration.
    #[arg(long)]
    pub keep_vault: bool,

    /// Keep the installed hyp and hyperion binaries.
    #[arg(long)]
    pub keep_binary: bool,
}

#[derive(Debug, Args)]
pub struct SecretArgs {
    #[command(subcommand)]
    pub command: SecretCommand,
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// Store a Ghost Credential or the webhook signing secret.
    Set(SecretSetArgs),

    /// List configured secret names and HYP_GHOST_<NAME> placeholders.
    #[command(visible_alias = "ls")]
    List,

    /// Remove a Ghost Credential or the webhook signing secret.
    Rm(SecretRmArgs),

    /// Write a real Ghost Credential to stdout after confirmation on the controlling terminal.
    Export(SecretExportArgs),
}

#[derive(Debug, Args)]
pub struct SecretSetArgs {
    /// Secret name (normalized to uppercase, e.g. STRIPE_API_KEY).
    #[arg(
        default_value = "",
        hide_default_value = true,
        required_unless_present = "webhook",
        conflicts_with = "webhook"
    )]
    pub name: String,

    /// Store the HMAC secret that signs escalation webhooks.
    #[arg(long, conflicts_with = "value")]
    pub webhook: bool,

    /// Read the secret value from stdin (trailing newline trimmed).
    #[arg(long, conflicts_with = "value")]
    pub from_stdin: bool,

    /// Secret value provided directly on the command line (avoid in shared shells).
    #[arg(long, conflicts_with = "from_stdin", value_name = "VAL")]
    pub value: Option<String>,
}

#[derive(Debug, Args)]
pub struct SecretRmArgs {
    /// Secret name (e.g. STRIPE_API_KEY or HYP_GHOST_STRIPE_API_KEY).
    #[arg(
        default_value = "",
        hide_default_value = true,
        required_unless_present = "webhook",
        conflicts_with = "webhook"
    )]
    pub name: String,

    /// Remove the HMAC secret that signs escalation webhooks.
    #[arg(long)]
    pub webhook: bool,
}

#[derive(Debug, Args)]
pub struct SecretExportArgs {
    /// Secret name (e.g. STRIPE_API_KEY or HYP_GHOST_STRIPE_API_KEY).
    pub name: String,
}

#[derive(Debug, Args)]
pub struct NotifyArgs {
    #[command(subcommand)]
    pub command: NotifyCommand,
}

#[derive(Debug, Subcommand)]
pub enum NotifyCommand {
    /// Store the HMAC secret that signs `[notifications].webhook_url` posts.
    SetSecret(NotifySetSecretArgs),

    /// Remove the webhook signing secret from the vault.
    RmSecret,
}

#[derive(Debug, Args)]
pub struct NotifySetSecretArgs {
    /// Read the secret from stdin (trailing newline trimmed) instead of a hidden prompt.
    #[arg(long)]
    pub from_stdin: bool,
}

#[derive(Debug, Args)]
pub struct EnvArgs {
    #[command(subcommand)]
    pub command: EnvCommand,
}

#[derive(Debug, Subcommand)]
pub enum EnvCommand {
    /// Replace plaintext secrets in a .env file with committable HYP_GHOST_* placeholders.
    ///
    /// By default values that look like secrets are ghosted (secret-looking key names, known
    /// token formats, URLs with embedded passwords), and so are values that only look like
    /// config (booleans, small numbers) unless you confirm them on your terminal. Config such
    /// as PORT or NODE_ENV stays plaintext. Use --only, --skip or --all to override.
    Ghost(EnvGhostArgs),

    /// Restore ghosted HYP_GHOST_* values in a .env file to their real values from the vault.
    ///
    /// --config restores every ghosted key whose real value is unambiguous or confirmed config
    /// (for example PORT=HYP_GHOST_PORT back to PORT=3000). Naming keys restores exactly
    /// those; restoring anything else also needs --allow-secret and a confirmation
    /// typed at your terminal.
    Unghost(EnvUnghostArgs),

    /// Show which .env keys are ghosted, missing from the vault, exposed secrets, or plain config.
    Status(EnvStatusArgs),

    /// Confirm that variables are config, so commands see their real values.
    ///
    /// Values that only look like config (`FEATURE_FLAG=false`, `WORKERS=4`) stay ghosted
    /// until you say so. Asks on your terminal; the answer is remembered for this folder and
    /// asked again if a value changes shape.
    Plain(EnvPlainArgs),

    /// Import missing Ghost Credentials from an encrypted bundle, Doppler, or 1Password.
    #[command(name = "import", alias = "hydrate")]
    Hydrate(crate::hydrate_cmd::EnvHydrateArgs),

    /// Encrypt selected vault secrets for a recipient's SSH public key with an expiration.
    Share(crate::hydrate_cmd::LeaseShareArgs),
}

#[derive(Debug, Args)]
pub struct EnvGhostArgs {
    /// Path to the .env file to convert (defaults to .env).
    #[arg(default_value = ".env", value_name = "PATH")]
    pub path: PathBuf,

    /// Preview planned transformations without modifying disk or vault.
    #[arg(long)]
    pub dry_run: bool,

    /// Ghost every non-empty plaintext assignment, including non-secret config.
    #[arg(long, conflicts_with_all = ["only", "skip"])]
    pub all: bool,

    /// Ghost only these keys, whatever they look like (comma-separated or repeatable).
    #[arg(
        long,
        value_name = "KEYS",
        value_delimiter = ',',
        value_parser = crate::env_cmd::parse_env_key_arg,
        conflicts_with_all = ["all", "skip"]
    )]
    pub only: Vec<String>,

    /// Never ghost these keys; smart filtering still decides the rest (comma-separated or repeatable).
    #[arg(
        long,
        value_name = "KEYS",
        value_delimiter = ',',
        value_parser = crate::env_cmd::parse_env_key_arg,
        conflicts_with_all = ["all", "only"]
    )]
    pub skip: Vec<String>,
}

#[derive(Debug)]
pub struct EnvUnghostArgs {
    pub keys: Vec<String>,
    pub config: bool,
    pub allow_secret: bool,
    pub dry_run: bool,
    pub path: PathBuf,
}

#[derive(Debug, Args)]
struct EnvUnghostInput {
    /// Keys to restore (space- or comma-separated). Required unless --config is given.
    ///
    /// An optional PATH can be given alongside keys or with --config. Use a filename
    /// with a dot, a path such as ./envfile, or --file to distinguish it from a key.
    #[arg(value_name = "KEY|PATH")]
    positional: Vec<OsString>,

    /// Restore every ghosted key whose vault value classifies as non-secret config.
    #[arg(long, conflicts_with = "allow_secret")]
    config: bool,

    /// Also restore named keys whose values look like secrets, writing them to disk in plaintext.
    #[arg(long)]
    allow_secret: bool,

    /// Preview planned restores without modifying the file.
    #[arg(long)]
    dry_run: bool,

    /// Path to the .env file to rewrite (defaults to .env).
    #[arg(short, long, value_name = "PATH")]
    file: Option<PathBuf>,
}

impl Args for EnvUnghostArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        EnvUnghostInput::augment_args(cmd)
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        EnvUnghostInput::augment_args_for_update(cmd)
    }
}

impl FromArgMatches for EnvUnghostArgs {
    fn from_arg_matches(matches: &ArgMatches) -> Result<Self, clap::Error> {
        EnvUnghostInput::from_arg_matches(matches)?.try_into()
    }

    fn from_arg_matches_mut(matches: &mut ArgMatches) -> Result<Self, clap::Error> {
        EnvUnghostInput::from_arg_matches_mut(matches)?.try_into()
    }

    fn update_from_arg_matches(&mut self, matches: &ArgMatches) -> Result<(), clap::Error> {
        let mut input = EnvUnghostInput {
            positional: self.keys.iter().map(OsString::from).collect(),
            config: self.config,
            allow_secret: self.allow_secret,
            dry_run: self.dry_run,
            file: (self.path != Path::new(".env")).then(|| self.path.clone()),
        };
        if matches.contains_id("positional") {
            input.file = None;
        }
        input.update_from_arg_matches(matches)?;
        *self = input.try_into()?;
        Ok(())
    }
}

impl TryFrom<EnvUnghostInput> for EnvUnghostArgs {
    type Error = clap::Error;

    fn try_from(input: EnvUnghostInput) -> Result<Self, Self::Error> {
        let mut keys = Vec::new();
        let mut path = input.file;
        for token in input.positional {
            let bytes = token.as_encoded_bytes();
            if bytes.contains(&b'.')
                || bytes.contains(&b'/')
                || (cfg!(windows) && bytes.contains(&b'\\'))
            {
                if path.replace(token.into()).is_some() {
                    return Err(clap::Error::raw(
                        ErrorKind::ArgumentConflict,
                        "pass one env file path, either as a positional PATH or with --file",
                    ));
                }
            } else {
                let raw = token.to_str().ok_or_else(|| {
                    clap::Error::raw(ErrorKind::InvalidUtf8, "env key names must be UTF-8")
                })?;
                for key in raw.split(',') {
                    keys.push(
                        crate::env_cmd::parse_env_key_arg(key)
                            .map_err(|err| clap::Error::raw(ErrorKind::ValueValidation, err))?,
                    );
                }
            }
        }
        if input.config && (!keys.is_empty() || input.allow_secret) {
            return Err(clap::Error::raw(
                ErrorKind::ArgumentConflict,
                "--config cannot be combined with KEY arguments or --allow-secret",
            ));
        }
        if input.allow_secret && keys.is_empty() {
            return Err(clap::Error::raw(
                ErrorKind::MissingRequiredArgument,
                "--allow-secret requires at least one KEY",
            ));
        }
        Ok(Self {
            keys,
            config: input.config,
            allow_secret: input.allow_secret,
            dry_run: input.dry_run,
            path: path.unwrap_or_else(|| PathBuf::from(".env")),
        })
    }
}

#[derive(Debug, Args)]
pub struct EnvPlainArgs {
    /// Variables to keep plain.
    #[arg(
        value_name = "NAME",
        value_parser = crate::env_cmd::parse_env_key_arg,
        required_unless_present = "reset"
    )]
    pub names: Vec<String>,

    /// Forget earlier answers for NAMEs (all of this folder's if none), so they are asked again.
    #[arg(long)]
    pub reset: bool,

    /// The .env file that assigns them (defaults to .env).
    #[arg(short, long, default_value = ".env", value_name = "PATH")]
    pub file: PathBuf,
}

#[derive(Debug, Args)]
pub struct EnvStatusArgs {
    /// Path to the .env file to inspect (defaults to .env).
    #[arg(default_value = ".env", value_name = "PATH")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct UpArgs {
    /// Serve a lease-authenticated egress gateway for containers.
    #[arg(long)]
    pub gateway: bool,

    /// Path to hyperion.toml policy configuration.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Built-in dangerous-write policy preset(s) to merge (default, stripe, github, cloud, messaging, demo).
    #[arg(long = "preset", value_name = "NAME")]
    pub presets: Vec<String>,

    /// Disable automatically applying the built-in `default` preset when no custom rules or --preset are given.
    #[arg(long = "no-default-preset")]
    pub no_default_preset: bool,

    /// Load secrets ephemerally from .env file(s) as HYP_GHOST_* placeholders (never written to disk).
    ///
    /// Values become placeholders unless they are unambiguous or confirmed config.
    #[arg(long = "env-file", value_name = "PATH")]
    pub env_files: Vec<PathBuf>,

    /// Disable automatically loading ./.env (or ./.env.local) from the current working directory.
    #[arg(
        long = "no-env-file",
        env = "HYPERION_NO_ENV_FILE",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_env_file: bool,

    /// Address to bind the MITM HTTP/S proxy listener.
    #[arg(long = "listen", alias = "proxy-addr", default_value = DEFAULT_PROXY_ADDR)]
    pub proxy_addr: SocketAddr,

    /// Address to bind the localhost control-plane dashboard & API.
    #[arg(long, default_value = DEFAULT_CONTROL_ADDR)]
    pub control_addr: SocketAddr,

    /// Optional address to bind the isolated public escalation relay server.
    #[arg(long)]
    pub relay_addr: Option<SocketAddr>,

    /// Public base URL used when printing escalation capability links (e.g. https://relay.example.com).
    #[arg(long, value_name = "URL", conflicts_with = "tunnel")]
    pub public_url: Option<String>,

    /// Expose the isolated escalation relay via a quick Cloudflare Tunnel (`cloudflared`).
    #[arg(long = "tunnel", conflicts_with = "public_url")]
    pub tunnel: bool,

    /// Show native desktop notifications for frozen requests.
    #[arg(long)]
    pub notify_desktop: bool,

    /// Approval prompt surface (auto, terminal, tmux, floating, browser, none).
    #[arg(
        long = "surface",
        env = "HYPERION_SURFACE",
        value_enum,
        default_value_t = ApprovalSurface::Auto
    )]
    pub surface: ApprovalSurface,

    /// Disable automatically opening the permission card popup on frozen requests.
    #[arg(
        long = "no-popup",
        env = "HYPERION_NO_POPUP",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_popup: bool,
}

#[derive(Debug, Args)]
pub struct GatewayArgs {
    /// Path to hyperion.toml policy configuration.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Built-in dangerous-write policy preset(s) to merge (default, stripe, github, cloud, messaging, demo).
    #[arg(long = "preset", value_name = "NAME")]
    pub presets: Vec<String>,

    /// Disable automatically applying the built-in `default` preset when no custom rules or --preset are given.
    #[arg(long = "no-default-preset")]
    pub no_default_preset: bool,

    /// Load secrets ephemerally from .env file(s) as HYP_GHOST_* placeholders (never written to disk).
    #[arg(long = "env-file", value_name = "PATH")]
    pub env_files: Vec<PathBuf>,

    /// Disable automatically loading ./.env (or ./.env.local) from the current working directory.
    #[arg(
        long = "no-env-file",
        env = "HYPERION_NO_ENV_FILE",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_env_file: bool,

    /// Proxy data-plane bind address (default 127.0.0.1:8787, or the local Tailscale IPv4 with --tailscale).
    #[arg(long, alias = "proxy-addr")]
    pub listen: Option<SocketAddr>,

    /// Bind to the local Tailscale IPv4 and allow connections from Tailscale source ranges.
    #[arg(long)]
    pub tailscale: bool,

    /// Allow proxy connections from this source IPv4 or IPv6 CIDR (repeatable).
    #[arg(long = "allow-cidr", value_name = "CIDR")]
    pub allow_cidrs: Vec<CidrNet>,

    /// Address to bind the host-loopback control-plane dashboard & API (must be loopback).
    #[arg(long, default_value = DEFAULT_CONTROL_ADDR)]
    pub control_addr: SocketAddr,

    /// Optional address to bind the isolated public escalation relay server.
    #[arg(long)]
    pub relay_addr: Option<SocketAddr>,

    /// Public base URL used when printing escalation capability links (e.g. https://relay.example.com).
    #[arg(long, value_name = "URL", conflicts_with = "tunnel")]
    pub public_url: Option<String>,

    /// Expose the isolated escalation relay via a quick Cloudflare Tunnel (`cloudflared`).
    #[arg(long = "tunnel", conflicts_with = "public_url")]
    pub tunnel: bool,

    /// Show native desktop notifications for frozen requests.
    #[arg(long)]
    pub notify_desktop: bool,

    /// Approval prompt surface (auto, terminal, tmux, floating, browser, none).
    #[arg(
        long = "surface",
        env = "HYPERION_SURFACE",
        value_enum,
        default_value_t = ApprovalSurface::Auto
    )]
    pub surface: ApprovalSurface,

    /// Disable automatically opening the permission card popup on frozen requests.
    #[arg(
        long = "no-popup",
        env = "HYPERION_NO_POPUP",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_popup: bool,
}

impl From<UpArgs> for GatewayArgs {
    fn from(args: UpArgs) -> Self {
        Self {
            config: args.config,
            presets: args.presets,
            no_default_preset: args.no_default_preset,
            env_files: args.env_files,
            no_env_file: args.no_env_file,
            listen: Some(args.proxy_addr),
            tailscale: false,
            allow_cidrs: Vec::new(),
            control_addr: args.control_addr,
            relay_addr: args.relay_addr,
            public_url: args.public_url,
            tunnel: args.tunnel,
            notify_desktop: args.notify_desktop,
            surface: args.surface,
            no_popup: args.no_popup,
        }
    }
}

#[derive(Debug, Args)]
pub struct DockerArgs {
    #[command(subcommand)]
    pub command: DockerCommand,
}

#[derive(Debug, Subcommand)]
pub enum DockerCommand {
    /// Run a Docker container with zero host secrets behind an ephemeral Hyperion egress gateway.
    Run(DockerRunArgs),
}

#[derive(Debug, Args)]
pub struct DockerRunArgs {
    /// Capability scope(s) granted to the container's ephemeral lease (repeatable, required).
    #[arg(
        long = "scope",
        alias = "lease-scope",
        value_name = "SCOPE",
        required = true,
        value_parser = parse_scope_arg
    )]
    pub lease_scopes: Vec<CapabilityScope>,

    /// Lifetime of the container's ephemeral lease, e.g. 15m, 1h, 8h (default 8h, max 7d).
    /// The lease is always revoked when the container exits; the TTL bounds a crash of `hyp`.
    #[arg(
        long = "ttl",
        alias = "lease-ttl",
        value_name = "DURATION",
        default_value = "8h",
        value_parser = parse_lease_ttl
    )]
    pub lease_ttl: Duration,

    /// Address to bind the lease-authenticated proxy data plane (default 0.0.0.0:0 so
    /// host.docker.internal:host-gateway reaches it on an ephemeral port).
    #[arg(long, alias = "proxy-addr", default_value = "0.0.0.0:0")]
    pub listen: SocketAddr,

    /// Address to bind the host-loopback control-plane dashboard & API (must be loopback).
    #[arg(long, default_value = "127.0.0.1:0")]
    pub control_addr: SocketAddr,

    /// Path to hyperion.toml policy configuration.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Built-in dangerous-write policy preset(s) to merge (default, stripe, github, cloud, messaging, demo).
    #[arg(long = "preset", value_name = "NAME")]
    pub presets: Vec<String>,

    /// Disable automatically applying the built-in `default` preset when no custom rules or --preset are given.
    #[arg(long = "no-default-preset")]
    pub no_default_preset: bool,

    /// Load .env file(s) ephemerally: secrets become HYP_GHOST_* placeholders (never written
    /// to disk) and non-secret config such as PORT passes to the container as plaintext.
    #[arg(long = "env-file", value_name = "PATH")]
    pub env_files: Vec<PathBuf>,

    /// Disable automatically loading ./.env (or ./.env.local) from the current working directory.
    #[arg(
        long = "no-env-file",
        env = "HYPERION_NO_ENV_FILE",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_env_file: bool,

    /// Inject a Ghost Credential placeholder as an environment variable (ENV_VAR=SECRET_NAME).
    #[arg(short = 's', long = "secret", value_name = "ENV_VAR=SECRET_NAME")]
    pub secrets: Vec<String>,

    /// Optional address to bind an isolated public escalation relay server.
    #[arg(long)]
    pub relay_addr: Option<SocketAddr>,

    /// Public base URL used when printing escalation capability links (e.g. https://relay.example.com).
    #[arg(long, value_name = "URL", conflicts_with = "tunnel")]
    pub public_url: Option<String>,

    /// Expose the isolated escalation relay via a quick Cloudflare Tunnel (`cloudflared`).
    #[arg(long = "tunnel", conflicts_with = "public_url")]
    pub tunnel: bool,

    /// Approval prompt surface (auto, terminal, tmux, floating, browser, none).
    #[arg(
        long = "surface",
        env = "HYPERION_SURFACE",
        value_enum,
        default_value_t = ApprovalSurface::Auto
    )]
    pub surface: ApprovalSurface,

    /// Disable automatically opening the permission card popup on frozen requests.
    #[arg(
        long = "no-popup",
        env = "HYPERION_NO_POPUP",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_popup: bool,

    /// Path to the `docker` binary to invoke.
    #[arg(
        long = "docker-bin",
        env = "HYPERION_DOCKER_BIN",
        default_value = "docker",
        value_name = "PATH"
    )]
    pub docker_bin: String,

    /// Arguments passed through to `docker run` (e.g. `-- --rm alpine curl ...`).
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "DOCKER_ARGS"
    )]
    pub docker_args: Vec<String>,
}

#[derive(Debug, Args)]
#[command(after_help = "\
Examples:
  hyp npm run dev          Run your app with real secrets injected in memory
  hyp bun dev              Shorthand: you can omit \"run\" before any command
  hyp -S bash              Start a kernel-sandboxed shell behind the proxy
  hyp curl https://api.github.com/user")]
pub struct RunArgs {
    /// Require approval for each request that sends a Ghost Credential to an unpinned host.
    #[arg(long, help_heading = "Policy & Approvals")]
    pub push: bool,

    /// Path to hyperion.toml policy configuration.
    #[arg(long, value_name = "PATH", help_heading = "Policy & Approvals")]
    pub config: Option<PathBuf>,

    /// Built-in dangerous-write policy preset(s) to merge (default, stripe, github, cloud, messaging, demo).
    #[arg(
        long = "preset",
        value_name = "NAME",
        help_heading = "Policy & Approvals"
    )]
    pub presets: Vec<String>,

    /// Disable automatically applying the built-in `default` preset when no custom rules or --preset are given.
    #[arg(long = "no-default-preset", help_heading = "Policy & Approvals")]
    pub no_default_preset: bool,

    /// Load .env file(s) ephemerally: secrets become HYP_GHOST_* placeholders (never written
    /// to disk) and non-secret config such as PORT passes to the command as plaintext.
    #[arg(
        long = "env-file",
        value_name = "PATH",
        help_heading = "Secrets & Credentials"
    )]
    pub env_files: Vec<PathBuf>,

    /// Disable automatically loading ./.env (or ./.env.local) from the current working directory.
    #[arg(
        long = "no-env-file",
        env = "HYPERION_NO_ENV_FILE",
        value_parser = clap::builder::BoolishValueParser::new(),
        help_heading = "Secrets & Credentials"
    )]
    pub no_env_file: bool,

    /// Inject a Ghost Credential placeholder as an environment variable (ENV_VAR=SECRET_NAME).
    #[arg(
        short = 's',
        long = "secret",
        value_name = "ENV_VAR=SECRET_NAME",
        help_heading = "Secrets & Credentials"
    )]
    pub secrets: Vec<String>,

    /// Address to bind the ephemeral MITM proxy listener.
    #[arg(
        long = "listen",
        alias = "proxy-addr",
        default_value = "127.0.0.1:0",
        help_heading = "Networking & Relay"
    )]
    pub proxy_addr: SocketAddr,

    /// Address to bind the ephemeral control-plane server.
    #[arg(
        long,
        default_value = "127.0.0.1:0",
        help_heading = "Networking & Relay"
    )]
    pub control_addr: SocketAddr,

    /// Optional address to bind an isolated public escalation relay server.
    #[arg(long, help_heading = "Networking & Relay")]
    pub relay_addr: Option<SocketAddr>,

    /// Public base URL used when printing escalation capability links.
    #[arg(
        long,
        value_name = "URL",
        conflicts_with = "tunnel",
        help_heading = "Networking & Relay"
    )]
    pub public_url: Option<String>,

    /// Expose the isolated escalation relay via a quick Cloudflare Tunnel (`cloudflared`).
    #[arg(
        long = "tunnel",
        conflicts_with = "public_url",
        help_heading = "Networking & Relay"
    )]
    pub tunnel: bool,

    /// Show native desktop notifications for frozen requests.
    #[arg(long, help_heading = "Policy & Approvals")]
    pub notify_desktop: bool,

    /// Wrap the target command with `sandbox-agent`.
    #[arg(long, hide = true)]
    pub sandbox_agent: bool,

    /// Disable wrapping the child command in a PTY (skips the in-terminal overlay).
    #[arg(long = "no-pty", help_heading = "Policy & Approvals")]
    pub no_pty: bool,

    /// Enable the AWS credential broker for this run (v0.4): the child gets ghost AWS
    /// credentials and Hyperion re-signs requests with the real ones from the vault
    /// (`[aws] credentials`, default HYP_GHOST_AWS). Same as `[aws] enabled = true`.
    #[arg(long = "aws", help_heading = "Secrets & Credentials")]
    pub aws: bool,

    /// Bind an ephemeral Capability Lease to this session: every outbound request must fit
    /// one of these scopes (repeatable). The lease is revoked when the command exits.
    #[arg(
        long = "scope",
        alias = "lease-scope",
        value_name = "SCOPE",
        value_parser = parse_scope_arg,
        help_heading = "Sandbox & Isolation"
    )]
    pub lease_scopes: Vec<CapabilityScope>,

    /// Lifetime of the session lease, e.g. 15m, 1h, 24h (default 8h, max 7d). The lease is
    /// revoked when the command exits; the TTL bounds a crash of `hyp` itself.
    #[arg(
        long = "ttl",
        alias = "lease-ttl",
        value_name = "DURATION",
        value_parser = parse_lease_ttl,
        requires = "lease_scopes",
        help_heading = "Sandbox & Isolation"
    )]
    pub lease_ttl: Option<Duration>,

    /// Approval prompt surface (auto, terminal, tmux, floating, browser, none).
    #[arg(
        long = "surface",
        env = "HYPERION_SURFACE",
        value_enum,
        default_value_t = ApprovalSurface::Auto,
        help_heading = "Policy & Approvals"
    )]
    pub surface: ApprovalSurface,

    /// Disable automatically opening the permission card popup on frozen requests.
    #[arg(
        long = "no-popup",
        env = "HYPERION_NO_POPUP",
        value_parser = clap::builder::BoolishValueParser::new(),
        help_heading = "Policy & Approvals"
    )]
    pub no_popup: bool,

    /// Give the command a per-run ssh-agent socket that gates signatures by destination host
    /// (also enabled by `[ssh_agent] enabled = true`). Fails closed without SSH_AUTH_SOCK.
    #[arg(long = "ssh-agent", help_heading = "Secrets & Credentials")]
    pub ssh_agent: bool,
    /// Kernel-enforced sandbox (Linux Landlock ABI 4+ or macOS Seatbelt): the command may only open TCP
    /// connections to this run's Hyperion listeners and cannot read the Hyperion data dir or
    /// write the policy. Refuses to start where it cannot be enforced.
    #[arg(short = 'S', long, help_heading = "Sandbox & Isolation")]
    pub strict: bool,

    /// Run without a kernel sandbox or the legacy sandbox-agent wrapper.
    #[arg(
        long,
        conflicts_with_all = ["strict", "sandbox_agent"],
        help_heading = "Sandbox & Isolation"
    )]
    pub no_sandbox: bool,

    /// Command and arguments to execute.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub cmd: Vec<String>,
}

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Maximum number of recent audit events to display.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Include CONNECT tunnel rows in the table.
    #[arg(long)]
    pub all: bool,

    /// Output audit events as pretty-printed JSON, including tunnels.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LeaseArgs {
    #[command(subcommand)]
    pub command: LeaseCommand,
}

#[derive(Debug, Subcommand)]
pub enum LeaseCommand {
    /// Mint a scoped, time-bound lease and print its token once (only its hash is stored).
    Mint(LeaseMintArgs),

    /// List leases (active only unless --all).
    #[command(visible_alias = "ls")]
    List(LeaseListArgs),

    /// Show one lease, including its budget and remaining allowance.
    Inspect(LeaseInspectArgs),

    /// Revoke a lease; the proxy denies it from the next request on.
    Revoke(LeaseRevokeArgs),

    /// Encrypt selected vault secrets with a UTC TTL directly to a recipient's SSH public key.
    #[command(hide = true)]
    Share(crate::hydrate_cmd::LeaseShareArgs),
}

#[derive(Debug, Args)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommand,
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Show the policy digest and whether it is trusted, untrusted, or tampered.
    Status {
        /// Policy file (default: ./hyperion.toml).
        path: Option<PathBuf>,
    },
    /// Pin the policy's current SHA-256 in ~/.hyperion/trusted-policies.json (interactive).
    Trust {
        /// Policy file (default: ./hyperion.toml).
        path: Option<PathBuf>,
    },
    /// Trust the policy and also write a repo-committable `hyperion.lock` next to it.
    Lock {
        /// Policy file (default: ./hyperion.toml).
        path: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Target shell (zsh, bash, or fish).
    #[arg(value_enum)]
    pub shell: crate::hook_cmd::HookShell,
}

#[derive(Debug, Args)]
pub struct LeaseMintArgs {
    /// Who or what the lease is for (e.g. ci-bot, vps-1).
    #[arg(long, value_name = "NAME")]
    pub subject: String,

    /// Capability scope (repeatable): github:read, github:pr, stripe:read, stripe:write,
    /// vercel:preview, vercel:prod, cloudflare:read, resend:send, or
    /// custom:<host>:<METHODS>[:<path_prefix>].
    #[arg(long = "scope", alias = "lease-scope", value_name = "SCOPE", required = true, value_parser = parse_scope_arg)]
    pub scopes: Vec<CapabilityScope>,

    /// Lease lifetime, e.g. 30s, 15m, 1h, 24h (max 7d).
    #[arg(long, alias = "lease-ttl", value_name = "DURATION", default_value = "30m", value_parser = parse_lease_ttl)]
    pub ttl: Duration,

    /// Dollar budget for supported LLM APIs, with up to six decimal places.
    #[arg(long = "max-spend", value_name = "USD", value_parser = parse_spend_usd)]
    pub max_spend_usd_micros: Option<u64>,

    /// Total input and output token budget for supported LLM APIs.
    #[arg(long = "max-tokens", value_name = "N")]
    pub max_total_tokens: Option<u64>,

    /// Print the lease (including its one-time token) as JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LeaseListArgs {
    /// Include revoked and expired leases.
    #[arg(long)]
    pub all: bool,

    /// Output leases as JSON (never includes tokens or token hashes).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LeaseInspectArgs {
    /// Lease ID to inspect (e.g. lease_3f9a...).
    #[arg(value_name = "LEASE_ID")]
    pub lease_id: String,

    /// Output lease details as JSON (never includes the token or hash).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct LeaseRevokeArgs {
    /// Lease ID to revoke (e.g. lease_3f9a...).
    #[arg(value_name = "LEASE_ID")]
    pub lease_id: String,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub command: Option<McpCommand>,

    /// Base URL of the running Hyperion localhost control plane.
    #[arg(
        long,
        global = true,
        env = "HYPERION_CONTROL_URL",
        default_value = "http://127.0.0.1:8788",
        value_name = "URL"
    )]
    pub control_url: String,
}

#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Serve pending escalations over stdio. Approvals stay out of band.
    Serve,
    /// Detect installed AI harnesses and their approval surfaces.
    Detect,
    /// Print the MCP or hook configuration for a harness.
    Print {
        /// Target AI harness or ADE.
        #[arg(value_enum)]
        harness: HarnessKind,
    },
    /// Preview or apply a Hyperion MCP entry in a harness configuration file.
    Install {
        /// Target AI harness or ADE.
        #[arg(value_enum)]
        harness: HarnessKind,
        /// Write the configuration and back up any existing file.
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, Args)]
pub struct AdapterArgs {
    #[command(subcommand)]
    pub command: AdapterCommand,
}

#[derive(Debug, Subcommand)]
pub enum AdapterCommand {
    /// Detect installed/active AI harnesses and their native approval surfaces.
    Detect,

    /// Print the exact MCP / hook config snippet for a harness without modifying any files.
    Show(AdapterShowArgs),

    /// Preview (or with --apply, safely merge) the Hyperion MCP entry into a harness config file.
    Install(AdapterInstallArgs),
}

#[derive(Debug, Args)]
pub struct AdapterShowArgs {
    /// Target AI harness or ADE.
    #[arg(value_enum)]
    pub harness: HarnessKind,

    /// Control-plane URL to embed in the generated config.
    #[arg(
        long,
        env = "HYPERION_CONTROL_URL",
        default_value = "http://127.0.0.1:8788",
        value_name = "URL"
    )]
    pub control_url: String,
}

#[derive(Debug, Args)]
pub struct AdapterInstallArgs {
    /// Target AI harness or ADE.
    #[arg(value_enum)]
    pub harness: HarnessKind,

    /// Write the merged configuration to disk (creates parent dirs and a .bak backup if present).
    #[arg(long)]
    pub apply: bool,

    /// Control-plane URL to embed in the generated config.
    #[arg(
        long,
        env = "HYPERION_CONTROL_URL",
        default_value = "http://127.0.0.1:8788",
        value_name = "URL"
    )]
    pub control_url: String,
}

#[derive(Debug, Args)]
pub struct PromptArgs {
    /// Escalation ID to inspect and decide (e.g. esc_...).
    pub escalation_id: String,

    /// Base URL of the local Hyperion control plane (e.g. http://127.0.0.1:8788).
    #[arg(long, value_name = "URL")]
    pub url: String,

    /// Path to an ephemeral 0600 file containing the capability token (unlinked immediately on read).
    /// If omitted, the token is read from HYPERION_PROMPT_TOKEN in the environment.
    #[arg(long = "token-file", value_name = "PATH")]
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Emit machine-readable JSON with explicit `schema_version`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit machine-readable JSON with explicit `schema_version`.
    #[arg(long)]
    pub json: bool,

    /// Run a local-only live loopback MITM wire probe across installed runtimes (curl, python3, node, bun, deno) and SSE flush latency.
    #[arg(long)]
    pub deep: bool,

    /// Safely auto-repair deterministic issues (0700/0600 permissions, missing init, legacy 4096-01-01 root CA, broken `hyp` symlink).
    #[arg(long)]
    pub fix: bool,
}

#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Emit machine-readable JSON with explicit `schema_version`.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Check whether a newer release is available without modifying the installed binary.
    #[arg(long)]
    pub check: bool,

    /// Skip the interactive confirmation prompt and install the update immediately (Linux/macOS).
    #[arg(short = 'y', long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct CompletionArgs {
    /// Target shell (bash, zsh, fish, powershell, elvish).
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,

    /// Command name to generate completions for (defaults to `hyp`).
    #[arg(long = "bin", default_value = "hyp", value_name = "NAME")]
    pub bin_name: String,
}

#[cfg(test)]
mod tests;
