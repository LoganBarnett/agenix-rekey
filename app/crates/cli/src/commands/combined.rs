//! Combined `generate --rekey` workflow.
//!
//! This module exposes a single [`plan`] + [`execute`] pair that handles the
//! complete generate-then-rekey workflow as a unified operation with no
//! re-planning between steps.
//!
//! # Problem with the naïve two-plan approach
//!
//! A straightforward "plan generate, plan rekey, execute both" approach breaks
//! for two categories of secrets:
//!
//! 1. **New secrets** whose source `.age` file does not yet exist: `rekey::plan`
//!    skips them (no file to hash), so they would never be rekeyed.
//! 2. **Stale secrets** scheduled for regeneration: `rekey::plan` reads the
//!    current (old) file content, computes an old identity hash, and considers
//!    the rekeyed output up-to-date.  After generation the file changes, but
//!    the rekey plan is never updated.
//!
//! # Solution: deferred rekey items
//!
//! At plan time, secrets whose source path is in the generate plan's output set
//! are classified as **deferred**.  The existing `rekey::plan` receives an
//! exclusion set that skips those paths.  After `generate::execute` writes the
//! fresh files, `execute_deferred` reads each file, computes the correct
//! identity hash, and performs the rekey — no second planning pass required.
//!
//! # Orphan cleanup
//!
//! The existing `rekey::execute` handles orphan cleanup for the non-deferred
//! secrets.  For deferred secrets the freshly-written rekeyed file is always
//! new (the identity hash changes with the content), so there are no pre-existing
//! copies to clean up.  Any orphaned old-hash rekeyed file from a previously
//! rekeyed secret that is now being regenerated will already be absent from
//! `all_outputs` in the existing rekey plan, and the orphan sweep in
//! `rekey::execute` removes it before `execute_deferred` writes the new copy.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use thiserror::Error;

use ragenix_rekey_lib::{
  decrypt_file, encrypt_to_recipients, parse_recipient_string, IdentitySession,
};
use ragenix_rekey_lib::manifest::{HostConfig, HostSecret, Manifest, StorageMode};

use crate::status;
use super::generate::{self, GenerateArgs, GenerateError, GeneratePlan};
use super::rekey::{self, RekeyArgs, RekeyError, RekeyPlan, DUMMY_PUBKEY, DUMMY_PLAINTEXT};
use super::rekey::{compute_ident_hash, write_atomic};

// ── Errors ────────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum CombinedError {
  #[error("generate step failed: {0}")]
  Generate(#[from] GenerateError),

  #[error("rekey step failed: {0}")]
  Rekey(#[from] RekeyError),
}

// ── Types ─────────────────────────────────────────────────────────────────────

/// A host-secret pair whose source file will be written by the generate step.
///
/// The identity hash (and therefore the output path) cannot be computed until
/// after generation completes — it depends on the freshly-written file content.
struct DeferredItem<'m> {
  hostname: &'m str,
  host: &'m HostConfig,
  storage_dir: PathBuf,
  secret_name: &'m String,
  /// Where the generate step will write the source `.age` file (CWD-absolute).
  src_path: PathBuf,
}

/// All work to be done for a `generate --rekey` invocation.
pub struct CombinedPlan<'m> {
  /// Secrets to (re)generate.
  gen_plan: GeneratePlan<'m>,
  /// Rekey work for secrets whose source already exists and is NOT scheduled
  /// for regeneration.  Identity hashes are pre-computed from current content.
  existing_rekey: RekeyPlan<'m>,
  /// Rekey work for secrets whose source will be written by `gen_plan`.
  /// Identity hashes are computed after generation.
  deferred: Vec<DeferredItem<'m>>,
  cwd: PathBuf,
}

impl CombinedPlan<'_> {
  /// True when there is nothing to do.
  pub fn is_empty(&self) -> bool {
    self.gen_plan.is_empty() && self.existing_rekey.is_empty() && self.deferred.is_empty()
  }

}

// ── Public API ────────────────────────────────────────────────────────────────

/// Build the combined plan: determine what to generate and what to rekey.
///
/// Returns a [`CombinedPlan`] that can be passed to [`execute`] once an
/// [`IdentitySession`] is available.
pub fn plan<'m>(
  gen_args: &GenerateArgs,
  rekey_args: &RekeyArgs,
  manifest: &'m Manifest,
) -> Result<CombinedPlan<'m>, CombinedError> {
  let cwd = std::env::current_dir().map_err(GenerateError::Io)?;

  // 1. Plan generation — validate filters, determine staleness.
  let gen_plan = generate::plan(gen_args, manifest)?;

  // 2. Collect absolute paths the generate step will write.
  //    Any secret whose rekey_file resolves to one of these is deferred.
  let gen_output_paths: HashSet<PathBuf> = gen_plan.output_paths();

  // 3. Plan rekey for secrets whose source already exists and is NOT scheduled
  //    for regeneration.  Pass the generate outputs as an exclusion set so
  //    rekey::plan skips them (they'll be handled as deferred items).
  let existing_rekey = rekey::plan(rekey_args, manifest, &gen_output_paths)?;

  // 4. Build deferred items: host-secret pairs that reference a file in the
  //    generate output set.  These secrets will be rekeyed after generation.
  let deferred = build_deferred_items(manifest, &gen_output_paths, &cwd)?;

  Ok(CombinedPlan { gen_plan, existing_rekey, deferred, cwd })
}

/// Execute the combined plan using a pre-loaded identity session.
pub fn execute(
  plan: CombinedPlan<'_>,
  gen_args: &GenerateArgs,
  rekey_args: &RekeyArgs,
  session: &IdentitySession,
) -> Result<(), CombinedError> {
  // Step 1: Generate secrets (may be empty if all are up-to-date).
  if !plan.gen_plan.is_empty() {
    if session.recipients.is_empty() {
      return Err(CombinedError::Generate(GenerateError::NoRecipients));
    }
    generate::execute(plan.gen_plan, gen_args, session)?;
  }

  // Step 2: Rekey secrets whose source was already on disk at plan time.
  rekey::execute(plan.existing_rekey, rekey_args, session)?;

  // Step 3: Rekey secrets that were just generated.
  execute_deferred(&plan.deferred, rekey_args, session, &plan.cwd)?;

  Ok(())
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Build deferred rekey items for every host-secret pair whose source file
/// matches one of the paths the generate plan will write.
fn build_deferred_items<'m>(
  manifest: &'m Manifest,
  gen_output_paths: &HashSet<PathBuf>,
  cwd: &Path,
) -> Result<Vec<DeferredItem<'m>>, RekeyError> {
  if gen_output_paths.is_empty() {
    return Ok(Vec::new());
  }

  let mut deferred: Vec<DeferredItem<'m>> = Vec::new();

  let mut hosts: Vec<(&String, &HostConfig)> = manifest.hosts.iter().collect();
  hosts.sort_by_key(|(name, _)| name.as_str());

  for (hostname, host) in hosts {
    if host.pubkey == DUMMY_PUBKEY {
      continue;
    }

    let storage_dir = match (&host.storage_mode, &host.local_storage_dir) {
      (StorageMode::Local, Some(dir)) => cwd.join(dir),
      (StorageMode::Local, None) => {
        return Err(RekeyError::MissingLocalStorageDir { host: hostname.clone() });
      }
      (StorageMode::Derivation, _) => {
        // Already warned by rekey::plan for the same host; skip silently.
        continue;
      }
    };

    let mut secrets: Vec<(&String, &HostSecret)> = host.secrets.iter().collect();
    secrets.sort_by_key(|(name, _): &(&String, &HostSecret)| name.as_str());

    for (secret_name, secret) in secrets {
      if secret.intermediary {
        continue;
      }

      let src_path = cwd.join(&secret.rekey_file);
      if gen_output_paths.contains(&src_path) {
        deferred.push(DeferredItem {
          hostname,
          host,
          storage_dir: storage_dir.clone(),
          secret_name,
          src_path,
        });
      }
    }
  }

  Ok(deferred)
}

/// Rekey each deferred item now that its source file has been generated.
///
/// Deferred items are grouped by host so that `git add` is batched per host,
/// matching the behaviour of `rekey::execute`.
fn execute_deferred(
  deferred: &[DeferredItem<'_>],
  args: &RekeyArgs,
  session: &IdentitySession,
  cwd: &Path,
) -> Result<(), RekeyError> {
  if deferred.is_empty() {
    return Ok(());
  }

  // Collect unique hosts in sorted order so output is deterministic.
  let mut seen_hosts: Vec<&str> = deferred.iter().map(|d| d.hostname).collect();
  seen_hosts.sort_unstable();
  seen_hosts.dedup();

  for hostname in seen_hosts {
    let host_items: Vec<&DeferredItem<'_>> =
      deferred.iter().filter(|d| d.hostname == hostname).collect();

    // All items for this host share the same host config.
    let host = host_items[0].host;
    let storage_dir = &host_items[0].storage_dir;

    let host_recipients = vec![
      parse_recipient_string(&host.pubkey).map_err(|e| RekeyError::InvalidPubkey {
        host: hostname.to_string(),
        source: e,
      })?,
    ];

    std::fs::create_dir_all(storage_dir)?;

    let mut wrote_any = false;

    for item in &host_items {
      tracing::debug!(host = %hostname, secret = %item.secret_name, "rekeying (deferred)");

      // Read the freshly generated file; compute the correct identity hash
      // from its actual content (not from a stale manifest value).
      let file_content = std::fs::read(&item.src_path)?;
      let ident_hash = compute_ident_hash(&host.pubkey_hash, &file_content);
      let output_path = item.storage_dir.join(format!("{}-{}.age", ident_hash, item.secret_name));

      if !args.force && output_path.exists() {
        status::skipped(&format!("{}/{}", hostname, item.secret_name));
        continue;
      }

      let plaintext = if args.dummy {
        DUMMY_PLAINTEXT.to_vec()
      } else {
        decrypt_file(&item.src_path, &session.identities).map_err(|e| {
          RekeyError::DecryptFailed {
            src: item.src_path.display().to_string(),
            host: hostname.to_string(),
            source: e,
          }
        })?
      };

      let ciphertext =
        encrypt_to_recipients(&plaintext, &host_recipients).map_err(|e| {
          RekeyError::EncryptFailed {
            host: hostname.to_string(),
            source: e,
          }
        })?;

      write_atomic(&output_path, &ciphertext)?;

      status::rekeyed(&format!("{}/{}", hostname, item.secret_name));
      wrote_any = true;
    }

    if args.add_to_git && wrote_any {
      let status = std::process::Command::new("git")
        .arg("add")
        .arg(storage_dir)
        .current_dir(cwd)
        .status()?;
      if !status.success() {
        tracing::warn!(path = %storage_dir.display(), "git add returned non-zero");
      }
    }
  }

  Ok(())
}
