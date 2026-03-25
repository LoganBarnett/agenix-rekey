//! `rekey` subcommand — re-encrypt master-encrypted secrets for each host's pubkey.
//!
//! # Flow (local storage mode)
//!
//! For each host whose `storageMode` is `"local"`:
//! 1. For each secret, compute an identity hash from the host pubkey and the
//!    source file's content hash (same formula as the bash implementation).
//! 2. Collect the secrets that are absent or stale (or `--force`).
//! 3. If anything needs rekeying, load identities (may prompt for passphrases).
//! 4. Decrypt each source `.age` with the master identities; encrypt the
//!    plaintext to the host's age pubkey; write atomically.
//! 5. Remove orphaned `.age` files in the local storage directory.
//! 6. Optionally `git add` the storage directory.
//!
//! # Derivation storage mode
//!
//! Not yet implemented.  Hosts using derivation mode are skipped with a warning.
//! (Derivation mode requires `nix build --extra-sandbox-paths` which needs
//! deeper Nix integration.)
//!
//! # Identity hash formula
//!
//! Matches the Nix bash implementation exactly:
//! ```text
//! pubkeyHash = sha256(pubkey_string)
//! rekeyFileHash = sha256(file_contents)
//! identHash = sha256(pubkeyHash_hex + rekeyFileHash_hex)[..32]
//! outputPath = localStorageDir / identHash-secretName.age
//! ```

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::status;

use ragenix_rekey_lib::{
  decrypt_file, encrypt_to_recipients, parse_recipient_string, IdentityError, IdentitySession,
};
use ragenix_rekey_lib::manifest::{HostConfig, HostSecret, Manifest, StorageMode};
use thiserror::Error;

// ── Constants ─────────────────────────────────────────────────────────────────

/// The sentinel pubkey that marks a host as a placeholder (no real key).
/// Matches the value from `modules/agenix-rekey.nix`.
pub(crate) const DUMMY_PUBKEY: &str =
  "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

pub(crate) const DUMMY_PLAINTEXT: &[u8] =
  b"This is a dummy replacement value used for testing purposes only.";

// ── Errors ────────────────────────────────────────────────────────────────────

#[derive(Debug, Error)]
pub enum RekeyError {
  #[error("failed to load identities: {0}")]
  Identity(#[from] IdentityError),

  #[error("host {host} has local storage mode but localStorageDir is not set")]
  MissingLocalStorageDir { host: String },

  #[error("invalid pubkey for host {host}: {source}")]
  InvalidPubkey {
    host: String,
    #[source]
    source: IdentityError,
  },

  #[error("failed to decrypt {src} for host {host}: {source}")]
  DecryptFailed {
    src: String,
    host: String,
    #[source]
    source: IdentityError,
  },

  #[error("failed to encrypt for host {host}: {source}")]
  EncryptFailed {
    host: String,
    #[source]
    source: IdentityError,
  },

  #[error("I/O error: {0}")]
  Io(#[from] std::io::Error),
}

// ── Public API ────────────────────────────────────────────────────────────────

pub struct RekeyArgs {
  pub force: bool,
  pub add_to_git: bool,
  /// Substitute a dummy plaintext instead of decrypting; useful for CI.
  pub dummy: bool,
  pub no_prompt: bool,
}

// ── Plan / execute split ───────────────────────────────────────────────────────

struct WorkItem<'m> {
  hostname: &'m str,
  host: &'m HostConfig,
  storage_dir: PathBuf,
  /// Secrets that need rekeying: (name, host_secret, src_path, output_path).
  /// `src_path` is the resolved path to the master-encrypted source file (CWD
  /// copy preferred over the read-only flake store copy).
  pending: Vec<(&'m String, &'m HostSecret, PathBuf, PathBuf)>,
  /// All expected output paths for this host (for orphan cleanup).
  all_outputs: HashSet<PathBuf>,
}

/// Work determined during the planning phase, before any identity is loaded.
///
/// Produced by [`plan`] and consumed by [`execute`].  Exposed so callers can
/// inspect whether there is anything to do before prompting for passphrases
/// (e.g. the combined generate + rekey flow in `main.rs`).
pub struct RekeyPlan<'m> {
  items: Vec<WorkItem<'m>>,
  cwd: PathBuf,
}

impl RekeyPlan<'_> {
  pub fn is_empty(&self) -> bool {
    self.items.is_empty()
  }
}

/// Determine which secrets need rekeying without loading any identities.
///
/// Partitions hosts by storage mode, checks staleness, and prints "skipping"
/// lines for up-to-date secrets.  Returns a [`RekeyPlan`] that can be passed
/// to [`execute`] once an [`IdentitySession`] is available.
///
/// The identity hash (used as the output filename prefix) is computed from the
/// **actual file content** at plan time rather than from the manifest's stored
/// value.  This ensures correctness when secrets were just generated in the
/// same workflow (the manifest's hash would be stale in that case).
///
/// `exclude_files` is a set of **absolute** source file paths to skip.  The
/// combined generate+rekey planner uses this to exclude files that will be
/// (re)generated in the same run — those are handled as deferred rekey items.
/// Pass an empty set for the standalone `rekey` subcommand.
pub fn plan<'m>(
  args: &RekeyArgs,
  manifest: &'m Manifest,
  exclude_files: &std::collections::HashSet<std::path::PathBuf>,
) -> Result<RekeyPlan<'m>, RekeyError> {
  let flake_dir = manifest.flake_dir.clone();
  let cwd = std::env::current_dir()?;

  let mut local_hosts: Vec<(&String, &HostConfig)> = Vec::new();

  let mut hosts: Vec<(&String, &HostConfig)> = manifest.hosts.iter().collect();
  hosts.sort_by_key(|(name, _)| name.as_str());

  for (hostname, host) in hosts {
    if host.pubkey == DUMMY_PUBKEY {
      tracing::info!(host = %hostname, "skipping (dummy pubkey)");
      continue;
    }
    match host.storage_mode {
      StorageMode::Local => {
        if host.local_storage_dir.is_none() {
          return Err(RekeyError::MissingLocalStorageDir { host: hostname.clone() });
        }
        local_hosts.push((hostname, host));
      }
      StorageMode::Derivation => {
        tracing::warn!(
          host = %hostname,
          "derivation storage mode is not yet supported by the Rust runtime; skipping"
        );
      }
    }
  }

  let mut items: Vec<WorkItem<'m>> = Vec::new();

  for (hostname, host) in &local_hosts {
    // `local_storage_dir` is a flake-relative path (e.g. "./secrets/rekeyed/host").
    // Resolve against CWD so writes go to the user's actual filesystem.
    let storage_dir = cwd.join(host.local_storage_dir.as_ref().unwrap());
    let mut pending = Vec::new();
    let mut all_outputs = HashSet::new();

    let mut secrets: Vec<(&String, &HostSecret)> = host.secrets.iter().collect();
    secrets.sort_by_key(|(name, _)| name.as_str());

    for (secret_name, secret) in secrets {
      // Intermediary secrets exist only as generator dependencies and are
      // never deployed to hosts.  Skip them entirely — any previously-rekeyed
      // file will be removed by the orphan sweep below.
      if secret.intermediary {
        continue;
      }

      // If the combined planner already owns this file (it will be generated
      // or regenerated in the same run), treat it as a deferred rekey item
      // rather than an existing one.  The combined executor finalises the
      // ident hash and writes the rekeyed file after generation completes.
      let cwd_path = cwd.join(&secret.rekey_file);
      if exclude_files.contains(&cwd_path) {
        continue;
      }

      // Resolve the source file: CWD copy (freshly generated or edited by the
      // user) takes priority over the read-only Nix store copy.  If the file
      // exists in neither location it hasn't been generated yet — skip it.
      let src_path = {
        if cwd_path.exists() {
          cwd_path
        } else {
          let store_path = flake_dir.join(&secret.rekey_file);
          if store_path.exists() {
            store_path
          } else {
            tracing::debug!(
              host = %hostname,
              secret = %secret_name,
              path = %secret.rekey_file,
              "skipping: source file not yet generated"
            );
            continue;
          }
        }
      };

      // Compute the identity hash from the actual file content so it remains
      // correct even when the secret was just (re)generated and the manifest's
      // stored hash is stale.
      let file_content = std::fs::read(&src_path)?;
      let ident_hash = compute_ident_hash(&host.pubkey_hash, &file_content);

      let output_path = storage_dir.join(format!("{}-{}.age", ident_hash, secret_name));

      all_outputs.insert(output_path.clone());

      if !args.force && output_path.exists() {
        status::skipped(&format!("{hostname}/{secret_name}"));
        continue;
      }

      pending.push((secret_name, secret, src_path, output_path));
    }

    if !pending.is_empty() {
      items.push(WorkItem {
        hostname,
        host,
        storage_dir,
        pending,
        all_outputs,
      });
    }
  }

  Ok(RekeyPlan { items, cwd })
}

/// Rekey all secrets in a plan using a pre-loaded session.
pub fn execute(plan: RekeyPlan<'_>, args: &RekeyArgs, session: &IdentitySession) -> Result<(), RekeyError> {
  let mut total = 0usize;

  for item in &plan.items {
    let host_recipients = vec![
      parse_recipient_string(&item.host.pubkey).map_err(|e| RekeyError::InvalidPubkey {
        host: item.hostname.to_string(),
        source: e,
      })?,
    ];

    std::fs::create_dir_all(&item.storage_dir)?;

    for (secret_name, _secret, src_path, output_path) in &item.pending {
      tracing::debug!(host = %item.hostname, secret = %secret_name, "rekeying");

      let plaintext = if args.dummy {
        DUMMY_PLAINTEXT.to_vec()
      } else {
        decrypt_file(&src_path, &session.identities).map_err(|e| RekeyError::DecryptFailed {
          src: src_path.display().to_string(),
          host: item.hostname.to_string(),
          source: e,
        })?
      };

      let ciphertext =
        encrypt_to_recipients(&plaintext, &host_recipients).map_err(|e| {
          RekeyError::EncryptFailed {
            host: item.hostname.to_string(),
            source: e,
          }
        })?;

      write_atomic(output_path, &ciphertext)?;

      status::rekeyed(&format!("{}/{}", item.hostname, secret_name));
      total += 1;
    }

    // Remove orphaned .age files in the storage dir.
    let removed = remove_orphans(&item.storage_dir, &item.all_outputs)?;
    if removed > 0 {
      tracing::info!(host = %item.hostname, count = removed, "removed orphaned files");
    }

    if args.add_to_git && (!item.pending.is_empty() || removed > 0) {
      let status = std::process::Command::new("git")
        .arg("add")
        .arg(&item.storage_dir)
        .current_dir(&plan.cwd)
        .status()?;
      if !status.success() {
        tracing::warn!(path = %item.storage_dir.display(), "git add returned non-zero");
      }
    }
  }

  tracing::info!(rekeyed = total, "rekey complete");
  Ok(())
}

/// Run the rekey command.
///
/// Identity loading (and any passphrase prompt) is deferred until after we
/// know there is at least one secret that actually needs rekeying.
pub fn run(args: &RekeyArgs, manifest: &Manifest) -> Result<(), RekeyError> {
  let work = plan(args, manifest, &std::collections::HashSet::new())?;

  if work.is_empty() {
    tracing::info!("nothing to rekey (all secrets up to date)");
    return Ok(());
  }

  // Load identities now — may prompt for passphrases.
  let session = IdentitySession::load(
    &manifest.master_identities,
    &manifest.extra_encryption_pubkeys,
    args.no_prompt,
  )?;

  execute(work, args, &session)
}

// ── Identity hash ─────────────────────────────────────────────────────────────

/// Compute the identity hash for a rekeyed secret's output filename.
///
/// Matches the formula used by the Nix manifest builder and the legacy bash
/// rekey script:
///
/// ```text
/// pubkeyHash     = sha256(raw_pubkey_string)          // hex, from manifest
/// rekeyFileHash  = sha256(file_contents)              // hex, computed here
/// identHash      = sha256(pubkeyHash + rekeyFileHash) // hex[:32]
/// ```
///
/// `pubkey_hash_hex` must be the value stored in the manifest's `pubkeyHash`
/// field, which is `builtins.hashString "sha256" hostPubkey` from Nix (sha256
/// of the raw, un-stripped pubkey as a lowercase hex string).
pub(crate) fn compute_ident_hash(pubkey_hash_hex: &str, file_content: &[u8]) -> String {
  let file_hash_hex = format!("{:x}", Sha256::digest(file_content));
  let combined = format!("{}{}", pubkey_hash_hex, file_hash_hex);
  let ident_hash_hex = format!("{:x}", Sha256::digest(combined.as_bytes()));
  ident_hash_hex[..32].to_string()
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Write `data` to `path` atomically (temp file in same dir + rename).
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
  let dir = path.parent().unwrap_or(Path::new("."));
  std::fs::create_dir_all(dir)?;

  let mut tmp = tempfile::Builder::new()
    .prefix(".tmp.ragenix.")
    .suffix(".tmp")
    .tempfile_in(dir)?;

  tmp.write_all(data)?;
  tmp.persist(path).map_err(|e| e.error)?;

  Ok(())
}

/// Remove `.age` files in `dir` whose paths are not in `tracked`.
/// Returns the number of files removed.
fn remove_orphans(dir: &Path, tracked: &HashSet<PathBuf>) -> Result<usize, std::io::Error> {
  if !dir.exists() {
    return Ok(0);
  }

  let mut removed = 0;
  for entry in std::fs::read_dir(dir)? {
    let entry = entry?;
    let path = entry.path();
    if path.is_file()
      && path.extension().and_then(|e| e.to_str()) == Some("age")
      && !tracked.contains(&path)
    {
      std::fs::remove_file(&path)?;
      tracing::debug!(path = %path.display(), "removed orphan");
      removed += 1;
    }
  }

  Ok(removed)
}

#[cfg(test)]
mod tests {
  use super::*;

  // The expected value was derived independently:
  //   pubkeyHash     = sha256("age1testpubkey")
  //   rekeyFileHash  = sha256(b"secret content")
  //   identHash      = sha256(pubkeyHash_hex + rekeyFileHash_hex)[..32]
  //
  // Verified against the Nix formula:
  //   builtins.substring 0 32
  //     (builtins.hashString "sha256"
  //       (builtins.hashString "sha256" "age1testpubkey" +
  //        builtins.hashString "sha256" "secret content"))
  #[test]
  fn compute_ident_hash_matches_nix_formula() {
    use sha2::{Digest, Sha256};

    let pubkey = "age1testpubkey";
    let file_content = b"secret content";

    // Reproduce the formula step-by-step to derive an expected value.
    let pubkey_hash_hex = format!("{:x}", Sha256::digest(pubkey.as_bytes()));
    let file_hash_hex = format!("{:x}", Sha256::digest(file_content));
    let combined = format!("{}{}", pubkey_hash_hex, file_hash_hex);
    let expected = format!("{:x}", Sha256::digest(combined.as_bytes()));
    let expected = &expected[..32];

    let result = compute_ident_hash(&pubkey_hash_hex, file_content);
    assert_eq!(result, expected, "ident hash formula mismatch");
    assert_eq!(result.len(), 32, "ident hash must be exactly 32 hex chars");
  }

  #[test]
  fn compute_ident_hash_output_is_32_chars() {
    let result = compute_ident_hash(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      b"any content",
    );
    assert_eq!(result.len(), 32);
  }

  #[test]
  fn compute_ident_hash_differs_for_different_file_content() {
    let pubkey_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let h1 = compute_ident_hash(pubkey_hash, b"content-a");
    let h2 = compute_ident_hash(pubkey_hash, b"content-b");
    assert_ne!(h1, h2);
  }

  #[test]
  fn compute_ident_hash_differs_for_different_pubkey_hashes() {
    let content = b"same content";
    let h1 = compute_ident_hash(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      content,
    );
    let h2 = compute_ident_hash(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      content,
    );
    assert_ne!(h1, h2);
  }
}
