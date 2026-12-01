//! Finds the user's flake and builds its manifest.
//!
//! The manifest is a Nix evaluation of every host.  Only Nix can produce it.
//! This module runs `nix build` on the `manifest` app that
//! `agenix-rekey.configure` places in the user's flake and hands back the store
//! path it prints.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FlakeError {
  #[error(
    "no flake.nix found in {} or any directory above it.  Run from inside \
     your flake, or pass --manifest.",
    start.display()
  )]
  RootNotFound { start: PathBuf },

  #[error(
    "nix was not found on PATH.  The manifest is built with `nix build`.  \
     Install nix or pass --manifest."
  )]
  NixNotFound,

  #[error("failed to run nix: {0}")]
  NixSpawn(#[source] std::io::Error),

  #[error(
    "`nix build` of the manifest failed with {status}.  Its output is above.  \
     Add --show-trace for the evaluation trace, or pass --manifest to skip \
     the build."
  )]
  NixBuild { status: std::process::ExitStatus },

  #[error("`nix build --print-out-paths` printed no store path")]
  NoOutputPath,
}

/// The Nix system double of this binary.
///
/// Rust and Nix agree on the architecture names for every system `configure`
/// builds for and differ only on `macos` versus `darwin`.  The result names the
/// system the binary was built for, which is the `configure` key that built it.
pub fn nix_system() -> String {
  let os = match std::env::consts::OS {
    "macos" => "darwin",
    other => other,
  };
  format!("{}-{}", std::env::consts::ARCH, os)
}

/// The nearest directory at or above `start` that holds a `flake.nix`.
///
/// This walks to the filesystem root until one is found, and is `None` if there
/// is no flake anywhere in the path hierarchy.
pub fn find_flake_root(start: &Path) -> Option<PathBuf> {
  start
    .ancestors()
    .find(|dir| dir.join("flake.nix").is_file())
    .map(Path::to_path_buf)
}

/// Builds the manifest app of the flake at `root` and returns its store path.
///
/// This is the step that evaluates every host.  stderr stays attached.  Nix's
/// progress, warnings, and trace reach the user through it.
pub fn build_manifest(
  root: &Path,
  system: &str,
  show_trace: bool,
  extra_flake_params: &str,
) -> Result<PathBuf, FlakeError> {
  let installable =
    format!(".{extra_flake_params}#agenix-rekey.{system}.manifest");
  tracing::info!(
    "building the manifest from {} as {installable}",
    root.display()
  );

  let mut command = Command::new("nix");
  command
    .args(["build", "--no-link", "--print-out-paths"])
    .current_dir(root)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
  if show_trace {
    command.arg("--show-trace");
  }
  command.arg(&installable);

  let output = command.output().map_err(|e| match e.kind() {
    std::io::ErrorKind::NotFound => FlakeError::NixNotFound,
    _ => FlakeError::NixSpawn(e),
  })?;
  if !output.status.success() {
    return Err(FlakeError::NixBuild {
      status: output.status,
    });
  }

  String::from_utf8_lossy(&output.stdout)
    .lines()
    .map(str::trim)
    .find(|line| !line.is_empty())
    .map(PathBuf::from)
    .ok_or(FlakeError::NoOutputPath)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn nix_system_is_an_arch_os_double() {
    let system = nix_system();
    let (arch, os) = system.split_once('-').expect("a double has a dash");
    assert_eq!(arch, std::env::consts::ARCH);
    assert!(!os.is_empty());
    assert_ne!(os, "macos", "Nix calls it darwin");
  }

  #[cfg(target_os = "macos")]
  #[test]
  fn nix_system_names_darwin() {
    assert_eq!(nix_system(), format!("{}-darwin", std::env::consts::ARCH));
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn nix_system_names_linux() {
    assert_eq!(nix_system(), format!("{}-linux", std::env::consts::ARCH));
  }

  #[test]
  fn flake_root_is_found_from_a_nested_directory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("flake.nix"), "{ }").unwrap();
    let nested = dir.path().join("a/b/c");
    std::fs::create_dir_all(&nested).unwrap();
    assert_eq!(find_flake_root(&nested).as_deref(), Some(dir.path()));
  }

  #[test]
  fn flake_root_is_none_without_a_flake() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(find_flake_root(dir.path()), None);
  }
}
