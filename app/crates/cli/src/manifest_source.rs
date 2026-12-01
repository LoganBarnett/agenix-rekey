//! Where the manifest comes from.
//!
//! A caller may name a manifest file.  Otherwise the flake above the working
//! directory builds one.  Either way the result is the [`Manifest`] every
//! subcommand reads.

use crate::flake::{self, FlakeError};
use ragenix_rekey_lib::manifest::Manifest;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestSourceError {
  #[error(transparent)]
  Flake(#[from] FlakeError),

  #[error("Failed to read the working directory: {0}")]
  WorkingDirectory(#[source] std::io::Error),

  #[error("Failed to change into flake root {}: {source}", path.display())]
  ChangeDirectory {
    path: PathBuf,
    #[source]
    source: std::io::Error,
  },

  #[error("Failed to read manifest {}: {source}", path.display())]
  Read {
    path: PathBuf,
    #[source]
    source: std::io::Error,
  },

  #[error("Failed to parse manifest {}: {source}", path.display())]
  Parse {
    path: PathBuf,
    #[source]
    source: serde_json::Error,
  },
}

/// The manifest, read from `path` when given and built from the flake above
/// the working directory otherwise.
///
/// When a caller supplies a manifest path, we use the current working
/// directory.  Otherwise the flake's root becomes the working directory.
pub fn resolve(
  path: Option<&Path>,
  show_trace: bool,
  extra_flake_params: &str,
) -> Result<Manifest, ManifestSourceError> {
  match path {
    Some(path) => read(path),
    None => {
      let cwd = std::env::current_dir()
        .map_err(ManifestSourceError::WorkingDirectory)?;
      let root = flake::find_flake_root(&cwd)
        .ok_or(FlakeError::RootNotFound { start: cwd })?;
      std::env::set_current_dir(&root).map_err(|e| {
        ManifestSourceError::ChangeDirectory {
          path: root.clone(),
          source: e,
        }
      })?;
      let built = flake::build_manifest(
        &root,
        &flake::nix_system(),
        show_trace,
        extra_flake_params,
      )?;
      read(&built)
    }
  }
}

/// Read and deserialise the JSON manifest at `path`.
fn read(path: &Path) -> Result<Manifest, ManifestSourceError> {
  let content =
    std::fs::read_to_string(path).map_err(|e| ManifestSourceError::Read {
      path: path.to_path_buf(),
      source: e,
    })?;
  serde_json::from_str(&content).map_err(|e| ManifestSourceError::Parse {
    path: path.to_path_buf(),
    source: e,
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_named_file_that_does_not_exist_is_a_read_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("manifest.json");
    let result = resolve(Some(&missing), false, "");
    assert!(matches!(
      result,
      Err(ManifestSourceError::Read { ref path, .. }) if *path == missing
    ));
  }

  #[test]
  fn a_named_file_that_is_not_json_is_a_parse_error() {
    let dir = tempfile::tempdir().unwrap();
    let broken = dir.path().join("manifest.json");
    std::fs::write(&broken, "not json").unwrap();
    let result = resolve(Some(&broken), false, "");
    assert!(matches!(result, Err(ManifestSourceError::Parse { .. })));
  }
}
