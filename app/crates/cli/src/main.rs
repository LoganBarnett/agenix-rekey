//! ragenix-rekey — Rust runtime for agenix-rekey
//!
//! Replaces the Nix-generated bash scripts with a single binary that:
//! - Prompts for master identity passphrases once per session
//! - Holds decrypted identities in memory for all subsequent operations
//! - Accepts a JSON manifest from the Nix layer describing all hosts,
//!   secrets, generators, and master identities
//!
//! # LLM Development Guidelines
//! When modifying this code:
//! - Keep configuration logic in config.rs
//! - Keep business logic out of main.rs - use separate modules
//! - Maintain the staged configuration pattern (CliRaw -> Config)
//! - Use semantic error types with thiserror - NO anyhow blindly wrapping
//! - Add context at each error site explaining WHAT failed and WHY
//! - Never log sensitive data (passphrases, plaintext secrets)

mod commands;
mod config;
mod flake;
mod manifest_source;
mod status;

use clap::Parser;
use config::{CliRaw, Command, Config};
use manifest_source::ManifestSourceError;
use ragenix_rekey_lib::init_logging;
use thiserror::Error;

use commands::combined::CombinedError;
use commands::generate::{GenerateArgs, GenerateError};
use commands::rekey::{RekeyArgs, RekeyError};
use ragenix_rekey_lib::{IdentityError, IdentitySession};

#[derive(Debug, Error)]
enum ApplicationError {
  #[error(transparent)]
  ManifestSource(#[from] ManifestSourceError),

  #[error("Failed to load identities: {0}")]
  Identity(#[from] IdentityError),

  #[error("Generate failed: {0}")]
  Generate(#[from] GenerateError),

  #[error("Rekey failed: {0}")]
  Rekey(#[from] RekeyError),

  #[error("Generate+rekey failed: {0}")]
  Combined(#[from] CombinedError),

  #[error("Operation not yet implemented: {0}")]
  NotImplemented(String),
}

fn main() {
  let cli = CliRaw::parse();

  let config = match Config::from_cli(cli) {
    Ok(config) => config,
    Err(e) => {
      eprintln!("Configuration error: {e}");
      std::process::exit(1);
    }
  };

  init_logging(config.log_level, config.log_format);

  // A `main` that returns `Result` prints the error's `Debug` form.  That
  // buries the message written for the user.
  if let Err(e) = run(config) {
    eprintln!("error: {e}");
    std::process::exit(1);
  }
}

fn run(config: Config) -> Result<(), ApplicationError> {
  match config.command {
    Command::Generate {
      filter,
      force,
      add_to_git,
      tags,
      rekey: also_rekey,
    } => {
      let manifest = manifest_source::resolve(
        config.manifest.as_deref(),
        config.show_trace,
        config.extra_flake_params.as_deref().unwrap_or(""),
      )?;
      let gen_args = GenerateArgs {
        force,
        add_to_git,
        tags,
        filter,
        no_prompt: config.no_prompt,
      };

      if also_rekey {
        let rekey_args = RekeyArgs {
          force: false,
          add_to_git,
          dummy: false,
          no_prompt: config.no_prompt,
        };

        let plan = commands::combined::plan(&gen_args, &rekey_args, &manifest)?;

        if plan.is_empty() {
          tracing::info!(
            "nothing to generate or rekey (all secrets up to date)"
          );
          return Ok(());
        }

        let session = IdentitySession::load(
          &manifest.master_identities,
          &manifest.extra_encryption_pubkeys,
          config.no_prompt,
        )?;

        commands::combined::execute(plan, &gen_args, &rekey_args, &session)?;
      } else {
        commands::generate::run(&gen_args, &manifest)?;
      }

      Ok(())
    }

    Command::Rekey {
      force,
      add_to_git,
      dummy,
    } => {
      let manifest = manifest_source::resolve(
        config.manifest.as_deref(),
        config.show_trace,
        config.extra_flake_params.as_deref().unwrap_or(""),
      )?;
      let args = RekeyArgs {
        force,
        add_to_git,
        dummy,
        no_prompt: config.no_prompt,
      };
      commands::rekey::run(&args, &manifest)?;
      Ok(())
    }

    Command::Edit { file } => {
      let _ = file;
      Err(ApplicationError::NotImplemented("edit".into()))
    }

    Command::UpdateMasterkeys => {
      Err(ApplicationError::NotImplemented("update-masterkeys".into()))
    }
  }
}
