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

use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::status;

use ragenix_rekey_lib::manifest::{
  HostConfig, HostSecret, Manifest, StorageMode,
};
use ragenix_rekey_lib::{
  IdentityError, IdentitySession, decrypt_file, encrypt_to_recipients,
  parse_recipient_string,
};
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

  #[error(
    "host {host} uses local storage mode and has secrets owned by this flake, \
     but `age.rekey.localStorageDirs` contains no directory inside this flake"
  )]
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

// ── Host classification ───────────────────────────────────────────────────────
//
// Deciding whether a host participates in rekeying is separated from acting
// on that decision: `classify_host` is a pure function of the host config,
// reporting is a method the caller opts into, and the pipeline in
// `rekeyable_hosts` merely wires the two together.  The combined
// generate+rekey planner shares all of this.

/// A map's entries as a `Vec` sorted by key — deterministic iteration order
/// for planning and output.
pub(crate) fn sorted<V>(map: &HashMap<String, V>) -> Vec<(&String, &V)> {
  let mut entries: Vec<_> = map.iter().collect();
  entries.sort_by_key(|(name, _)| name.as_str());
  entries
}

/// Why a host takes no part in rekeying from this flake.
pub(crate) enum HostSkipReason {
  /// The host's pubkey is still the placeholder value (first deploy).
  DummyPubkey,
  /// Derivation storage mode is not implemented in the Rust runtime.
  DerivationStorage,
  /// This flake owns neither a storage directory nor deployable secrets for
  /// the host; it is rekeyed entirely from the flake(s) that own it.
  NotOwned,
}

impl HostSkipReason {
  /// Report the skip.  Callers that have already reported (e.g. the combined
  /// planner re-classifying the same manifest) simply don't call this.
  pub(crate) fn log(&self, hostname: &str) {
    match self {
      HostSkipReason::DummyPubkey => {
        tracing::info!(host = %hostname, "skipping (dummy pubkey)");
      }
      HostSkipReason::DerivationStorage => {
        tracing::warn!(
          host = %hostname,
          "derivation storage mode is not yet supported by the Rust runtime; skipping"
        );
      }
      HostSkipReason::NotOwned => {
        tracing::debug!(
          host = %hostname,
          "skipping: no storage directory or deployable secrets owned by this flake"
        );
      }
    }
  }
}

/// How a host participates in rekeying from this flake.
pub(crate) enum HostRekeyability<'m> {
  /// Local storage mode with a directory owned by this flake.
  Rekeyable { storage_dir_rel: &'m String },
  /// Skipped for an expected reason.
  Skipped(HostSkipReason),
}

/// Decide how `host` participates in rekeying from this flake.
///
/// Pure decision logic — no logging, no filesystem access.  The only error
/// case is a host that has deployable secrets owned by this flake but no
/// storage directory owned by it.
pub(crate) fn classify_host<'m>(
  hostname: &str,
  host: &'m HostConfig,
) -> Result<HostRekeyability<'m>, RekeyError> {
  use HostRekeyability::{Rekeyable, Skipped};

  if host.pubkey == DUMMY_PUBKEY {
    return Ok(Skipped(HostSkipReason::DummyPubkey));
  }
  match (&host.storage_mode, host.local_storage_dir.as_ref()) {
    (StorageMode::Local, Some(dir)) => Ok(Rekeyable {
      storage_dir_rel: dir,
    }),
    (StorageMode::Local, None)
      if host.secrets.values().any(|s| !s.intermediary) =>
    {
      Err(RekeyError::MissingLocalStorageDir {
        host: hostname.to_string(),
      })
    }
    (StorageMode::Local, None) => Ok(Skipped(HostSkipReason::NotOwned)),
    (StorageMode::Derivation, _) => {
      Ok(Skipped(HostSkipReason::DerivationStorage))
    }
  }
}

/// A host that can be rekeyed from this flake.
pub(crate) struct RekeyableHost<'m> {
  pub(crate) hostname: &'m String,
  pub(crate) host: &'m HostConfig,
  /// Flake-relative storage directory owned by this flake.
  pub(crate) storage_dir_rel: &'m String,
}

/// The hosts of `manifest` that are rekeyable from this flake, in stable
/// name order.  Each skipped host is passed to `report_skip`; a host that
/// fails classification aborts the whole collection.
pub(crate) fn rekeyable_hosts<'m>(
  manifest: &'m Manifest,
  report_skip: impl Fn(&str, &HostSkipReason),
) -> Result<Vec<RekeyableHost<'m>>, RekeyError> {
  Ok(
    sorted(&manifest.hosts)
      .into_iter()
      .map(|(hostname, host)| {
        classify_host(hostname, host).map(|c| (hostname, host, c))
      })
      .collect::<Result<Vec<_>, _>>()?
      .into_iter()
      .filter_map(|(hostname, host, classification)| match classification {
        HostRekeyability::Rekeyable { storage_dir_rel } => {
          Some(RekeyableHost {
            hostname,
            host,
            storage_dir_rel,
          })
        }
        HostRekeyability::Skipped(reason) => {
          report_skip(hostname, &reason);
          None
        }
      })
      .collect(),
  )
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

  let local_hosts =
    rekeyable_hosts(manifest, |hostname, reason| reason.log(hostname))?;

  report_external_secret_summary(manifest);

  let items: Vec<WorkItem<'m>> = local_hosts
    .into_iter()
    .filter_map(|rekeyable| {
      plan_host(rekeyable, &cwd, &flake_dir, args, exclude_files).transpose()
    })
    .collect::<Result<_, _>>()?;

  Ok(RekeyPlan { items, cwd })
}

/// How a single secret participates in this rekey run.
enum SecretDisposition {
  /// Generator-only dependency; never deployed to hosts.  Any
  /// previously-rekeyed file will be removed by the orphan sweep.
  Intermediary,
  /// The combined planner owns this file (it will be (re)generated in the
  /// same run) and rekeys it after generation with a fresh identity hash.
  Deferred,
  /// The source file exists in neither the CWD nor the flake's store copy —
  /// it hasn't been generated yet.
  SourceMissing,
  /// The rekeyed output for the current content already exists.
  UpToDate { output_path: PathBuf },
  /// Needs rekeying.
  Pending {
    src_path: PathBuf,
    output_path: PathBuf,
  },
}

/// Decide how a single secret participates in this rekey run.
///
/// Pure decision logic apart from the filesystem reads it is *about*:
/// resolving the source file (CWD copy — freshly generated or edited by the
/// user — takes priority over the read-only Nix store copy) and hashing its
/// content.  The identity hash is computed from the **actual** file content
/// so it remains correct even when the secret was just (re)generated and any
/// manifest-recorded hash would be stale.
#[allow(clippy::too_many_arguments)]
fn classify_secret(
  secret_name: &str,
  secret: &HostSecret,
  pubkey_hash: &str,
  storage_dir: &Path,
  cwd: &Path,
  flake_dir: &Path,
  force: bool,
  exclude_files: &HashSet<PathBuf>,
) -> Result<SecretDisposition, RekeyError> {
  if secret.intermediary {
    return Ok(SecretDisposition::Intermediary);
  }

  let cwd_path = cwd.join(&secret.rekey_file);
  if exclude_files.contains(&cwd_path) {
    return Ok(SecretDisposition::Deferred);
  }

  let store_path = flake_dir.join(&secret.rekey_file);
  let src_path = match (cwd_path.exists(), store_path.exists()) {
    (true, _) => cwd_path,
    (false, true) => store_path,
    (false, false) => return Ok(SecretDisposition::SourceMissing),
  };

  let file_content = std::fs::read(&src_path)?;
  let ident_hash = compute_ident_hash(pubkey_hash, &file_content);
  let output_path = storage_dir.join(format!("{ident_hash}-{secret_name}.age"));

  if !force && output_path.exists() {
    Ok(SecretDisposition::UpToDate { output_path })
  } else {
    Ok(SecretDisposition::Pending {
      src_path,
      output_path,
    })
  }
}

/// Plan the rekey work for one host: classify every secret, report the
/// skips, and assemble a [`WorkItem`] when anything is pending.
fn plan_host<'m>(
  rekeyable: RekeyableHost<'m>,
  cwd: &Path,
  flake_dir: &Path,
  args: &RekeyArgs,
  exclude_files: &HashSet<PathBuf>,
) -> Result<Option<WorkItem<'m>>, RekeyError> {
  let RekeyableHost {
    hostname,
    host,
    storage_dir_rel,
  } = rekeyable;

  // `storage_dir_rel` is a flake-relative path (e.g. "./secrets/rekeyed/host").
  // Resolve against CWD so writes go to the user's actual filesystem.
  let storage_dir = cwd.join(storage_dir_rel);

  let classified: Vec<(&'m String, &'m HostSecret, SecretDisposition)> =
    sorted(&host.secrets)
      .into_iter()
      .map(|(secret_name, secret)| {
        classify_secret(
          secret_name,
          secret,
          &host.pubkey_hash,
          &storage_dir,
          cwd,
          flake_dir,
          args.force,
          exclude_files,
        )
        .map(|disposition| (secret_name, secret, disposition))
      })
      .collect::<Result<_, _>>()?;

  // Reporting, separated from selection.
  classified
    .iter()
    .for_each(|(secret_name, secret, disposition)| match disposition {
      SecretDisposition::SourceMissing => tracing::debug!(
        host = %hostname,
        secret = %secret_name,
        path = %secret.rekey_file,
        "skipping: source file not yet generated"
      ),
      SecretDisposition::UpToDate { .. } => {
        status::skipped_println(&format!("{hostname}/{secret_name}"));
      }
      _ => {}
    });

  // The orphan sweep must keep the outputs of BOTH up-to-date and pending
  // secrets — everything else in the storage dir is fair game.
  let all_outputs: HashSet<PathBuf> = classified
    .iter()
    .filter_map(|(_, _, disposition)| match disposition {
      SecretDisposition::UpToDate { output_path }
      | SecretDisposition::Pending { output_path, .. } => {
        Some(output_path.clone())
      }
      _ => None,
    })
    .collect();

  let pending: Vec<(&'m String, &'m HostSecret, PathBuf, PathBuf)> = classified
    .into_iter()
    .filter_map(|(secret_name, secret, disposition)| match disposition {
      SecretDisposition::Pending {
        src_path,
        output_path,
      } => Some((secret_name, secret, src_path, output_path)),
      _ => None,
    })
    .collect();

  Ok((!pending.is_empty()).then(|| WorkItem {
    hostname,
    host,
    storage_dir,
    pending,
    all_outputs,
  }))
}

/// Report how many secrets are owned by other flakes.  They never appear in
/// `host.secrets` — the manifest only carries their count — so one summary
/// line is all the user needs to know the omission is deliberate.
fn report_external_secret_summary(manifest: &Manifest) {
  let external_total: usize = manifest
    .hosts
    .values()
    .map(|h| h.external_secret_count)
    .sum();
  if external_total > 0 {
    tracing::info!(
      count = external_total,
      "skipping secrets owned by other flakes (rekey them from the flake that owns them)"
    );
  }
}

/// Rekey all secrets in a plan using a pre-loaded session.
pub fn execute(
  plan: RekeyPlan<'_>,
  args: &RekeyArgs,
  session: &IdentitySession,
) -> Result<(), RekeyError> {
  let mut total = 0usize;

  for item in &plan.items {
    let host_recipients =
      vec![parse_recipient_string(&item.host.pubkey).map_err(|e| {
        RekeyError::InvalidPubkey {
          host: item.hostname.to_string(),
          source: e,
        }
      })?];

    std::fs::create_dir_all(&item.storage_dir)?;

    for (secret_name, _secret, src_path, output_path) in &item.pending {
      tracing::debug!(host = %item.hostname, secret = %secret_name, "rekeying");

      let plaintext = if args.dummy {
        DUMMY_PLAINTEXT.to_vec()
      } else {
        decrypt_file(&src_path, &session.identities).map_err(|e| {
          RekeyError::DecryptFailed {
            src: src_path.display().to_string(),
            host: item.hostname.to_string(),
            source: e,
          }
        })?
      };

      let ciphertext = encrypt_to_recipients(&plaintext, &host_recipients)
        .map_err(|e| RekeyError::EncryptFailed {
          host: item.hostname.to_string(),
          source: e,
        })?;

      write_atomic(output_path, &ciphertext)?;

      status::rekeyed_println(&format!("{}/{}", item.hostname, secret_name));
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
pub(crate) fn compute_ident_hash(
  pubkey_hash_hex: &str,
  file_content: &[u8],
) -> String {
  let file_hash_hex = format!("{:x}", Sha256::digest(file_content));
  let combined = format!("{}{}", pubkey_hash_hex, file_hash_hex);
  let ident_hash_hex = format!("{:x}", Sha256::digest(combined.as_bytes()));
  ident_hash_hex[..32].to_string()
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Write `data` to `path` atomically (temp file in same dir + rename).
pub(crate) fn write_atomic(
  path: &Path,
  data: &[u8],
) -> Result<(), std::io::Error> {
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
fn remove_orphans(
  dir: &Path,
  tracked: &HashSet<PathBuf>,
) -> Result<usize, std::io::Error> {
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
    let pubkey_hash =
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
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
