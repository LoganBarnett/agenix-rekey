use clap::{Parser, Subcommand};
use ragenix_rekey_lib::logging::{LogFormatParseError, LogLevelParseError};
use ragenix_rekey_lib::{LogFormat, LogLevel};
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
  // transparent: the parse errors already carry a complete
  // "Invalid log level/format: ..." message.
  #[error(transparent)]
  LogLevel(#[from] LogLevelParseError),

  #[error(transparent)]
  LogFormat(#[from] LogFormatParseError),
}

/// Subcommands mirroring the agenix-rekey operations.
#[derive(Debug, Subcommand)]
pub enum Command {
  /// Generate secrets using their configured generators.
  Generate {
    /// Limit generation to secrets at these paths (relative to flake root).
    /// If omitted along with --tags, all secrets with generators are processed.
    #[arg(value_name = "PATH")]
    filter: Vec<String>,

    /// Force re-generation even when the output file already exists and all
    /// dependencies are unchanged.
    #[arg(short, long)]
    force: bool,

    /// Stage generated (and removed orphan) files with `git add`.
    #[arg(short = 'a', long = "add-to-git", env = "AGENIX_REKEY_ADD_TO_GIT")]
    add_to_git: bool,

    /// Also select secrets whose tags overlap this comma-separated list.
    /// May be specified multiple times.
    #[arg(short, long, value_name = "TAGS")]
    tags: Vec<String>,

    /// After generating, also rekey all secrets for every host.
    /// Runs generate then rekey in one step with a single passphrase prompt.
    #[arg(long)]
    rekey: bool,
  },

  /// Re-encrypt master-encrypted secrets for each host's public key.
  Rekey {
    /// Force re-rekeying even when the output file already exists.
    #[arg(short, long)]
    force: bool,

    /// Stage rekeyed (and removed orphan) files with `git add`.
    #[arg(short = 'a', long = "add-to-git", env = "AGENIX_REKEY_ADD_TO_GIT")]
    add_to_git: bool,

    /// Use a dummy secret value instead of decrypting.
    /// Useful for testing NixOS builds in CI without master identity access.
    #[arg(short, long)]
    dummy: bool,
  },

  /// Decrypt a secret, open it in $EDITOR, and re-encrypt on save.
  Edit {
    /// Path to the secret file to edit. Uses fzf to select if omitted.
    file: Option<PathBuf>,
  },

  /// Re-encrypt all secrets under a new set of master keys.
  UpdateMasterkeys,
}

#[derive(Debug, Parser)]
#[command(
  author,
  version,
  about = "Rust runtime for agenix-rekey secret management",
  long_about = None,
)]
pub struct CliRaw {
  /// Log level (trace, debug, info, warn, error).
  #[arg(long, env = "LOG_LEVEL", global = true)]
  pub log_level: Option<String>,

  /// Log format (text, json).
  #[arg(long, env = "LOG_FORMAT", global = true)]
  pub log_format: Option<String>,

  /// Path to the JSON manifest produced by the Nix layer.
  /// The manifest contains all host configurations, secret definitions,
  /// master identities, and generator metadata.  When omitted, it is built
  /// from the flake above the working directory with `nix build`.
  #[arg(long, env = "RAGENIX_REKEY_MANIFEST", global = true)]
  pub manifest: Option<PathBuf>,

  /// Pass --show-trace to the nix build that produces the manifest.
  #[arg(long, env = "RAGENIX_REKEY_SHOW_TRACE", global = true)]
  pub show_trace: bool,

  /// Flake parameters for the manifest build, such as "?submodules=1".
  /// They sit between the flake path and the attribute, as in
  /// `.?submodules=1#agenix-rekey`.
  #[arg(long, env = "RAGENIX_REKEY_EXTRA_FLAKE_PARAMS", global = true)]
  pub extra_flake_params: Option<String>,

  /// Fail immediately if any identity requires a passphrase prompt.
  /// Useful for CI/automation to avoid blocking on interactive input.
  #[arg(long, global = true)]
  pub no_prompt: bool,

  #[command(subcommand)]
  pub command: Command,
}

#[derive(Debug)]
pub struct Config {
  pub log_level: LogLevel,
  pub log_format: LogFormat,
  pub manifest: Option<PathBuf>,
  pub show_trace: bool,
  pub extra_flake_params: Option<String>,
  pub no_prompt: bool,
  pub command: Command,
}

impl Config {
  pub fn from_cli(cli: CliRaw) -> Result<Self, ConfigError> {
    let log_level = cli
      .log_level
      .unwrap_or_else(|| "info".to_string())
      .parse::<LogLevel>()?;

    let log_format = cli
      .log_format
      .unwrap_or_else(|| "text".to_string())
      .parse::<LogFormat>()?;

    Ok(Config {
      log_level,
      log_format,
      manifest: cli.manifest,
      show_trace: cli.show_trace,
      extra_flake_params: cli.extra_flake_params,
      no_prompt: cli.no_prompt,
      command: cli.command,
    })
  }
}
