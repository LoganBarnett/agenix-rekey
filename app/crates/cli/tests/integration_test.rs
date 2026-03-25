use std::{path::PathBuf, process::Command};

fn binary_path() -> PathBuf {
  let mut path =
    std::env::current_exe().expect("Failed to get current executable path");
  path.pop(); // remove test executable name
  path.pop(); // remove deps dir
  path.push("ragenix-rekey");

  if !path.exists() {
    path.pop();
    path.pop();
    path.push("debug");
    path.push("ragenix-rekey");
  }

  path
}

#[test]
fn help_flag_succeeds() {
  let output = Command::new(binary_path())
    .arg("--help")
    .output()
    .expect("Failed to execute ragenix-rekey --help");

  assert!(
    output.status.success(),
    "Expected success exit code, got: {:?}",
    output.status.code()
  );
  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(
    stdout.contains("Usage:"),
    "Expected help text to contain 'Usage:', got: {}",
    stdout
  );
}

#[test]
fn version_flag_succeeds() {
  let output = Command::new(binary_path())
    .arg("--version")
    .output()
    .expect("Failed to execute ragenix-rekey --version");

  assert!(
    output.status.success(),
    "Expected success exit code, got: {:?}",
    output.status.code()
  );
  let stdout = String::from_utf8_lossy(&output.stdout);
  assert!(
    stdout.contains("ragenix-rekey"),
    "Expected version text to contain 'ragenix-rekey', got: {}",
    stdout
  );
}

/// End-to-end test for `generate --rekey` in a single invocation.
///
/// Verifies that when a secret's source `.age` file does not exist before the
/// run (i.e. it has to be generated first), the rekeyed copy is also produced
/// in the same run without requiring a second invocation.
///
/// This exercises the bug where `manifest.nix` previously excluded secrets
/// from the host config when `rekeyFile` didn't yet exist on disk, causing the
/// re-plan after generation to find nothing to rekey.
#[test]
fn generate_rekey_produces_rekeyed_file_in_one_run() {
  use age::x25519;
  use age::secrecy::ExposeSecret;
  use ragenix_rekey_lib::decrypt_bytes;
  use sha2::{Digest, Sha256};
  use tempfile::tempdir;

  let dir = tempdir().expect("Failed to create temp dir");
  let flake_dir = dir.path();

  // ── Keys ──────────────────────────────────────────────────────────────────

  // Master identity (no passphrase — used to encrypt generated secrets).
  let master_identity = x25519::Identity::generate();
  let master_pubkey = master_identity.to_public().to_string();
  let master_secret_key = master_identity.to_string();

  let identity_path = flake_dir.join("master.key");
  std::fs::write(
    &identity_path,
    format!("# public key: {}\n{}\n", master_pubkey, master_secret_key.expose_secret()),
  )
  .unwrap();

  // Host key (the rekeyed secret will be encrypted to this key).
  let host_identity = x25519::Identity::generate();
  let host_pubkey = host_identity.to_public().to_string();

  // pubkeyHash mirrors `builtins.hashString "sha256" hostPubkey` in Nix.
  // In Nix the raw pubkey (without removeSuffix "\n") is hashed; for keys
  // generated here there is no trailing newline, so this equals sha256 of
  // the pubkey string.
  let pubkey_hash = format!("{:x}", Sha256::digest(host_pubkey.as_bytes()));

  // ── Directory layout ──────────────────────────────────────────────────────

  std::fs::create_dir_all(flake_dir.join("secrets/rekeyed/testhost")).unwrap();

  // ── Manifest ──────────────────────────────────────────────────────────────

  // `secrets/mysecret.age` does NOT exist yet — it will be created by generate.
  let manifest = serde_json::json!({
    "flakeDir": flake_dir.to_str().unwrap(),
    "masterIdentities": [{
      "identity": identity_path.to_str().unwrap(),
      "pubkey": master_pubkey
    }],
    "extraEncryptionPubkeys": [],
    "generate": [{
      "path": "./secrets/mysecret.age",
      "defs": ["testhost:mysecret"],
      "script": "printf '%s' 'the-secret-value'",
      "tags": [],
      "settings": null,
      "dependencies": []
    }],
    "hosts": {
      "testhost": {
        "pubkey": host_pubkey,
        "pubkeyHash": pubkey_hash,
        "storageMode": "local",
        "localStorageDir": "./secrets/rekeyed/testhost",
        "secrets": {
          "mysecret": {
            "rekeyFile": "./secrets/mysecret.age",
            "intermediary": false
          }
        }
      }
    }
  });

  let manifest_path = flake_dir.join("manifest.json");
  std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

  // ── Run `generate --rekey` ────────────────────────────────────────────────

  let output = Command::new(binary_path())
    .arg("generate")
    .arg("--rekey")
    .arg("--no-prompt")
    .arg("--manifest")
    .arg(&manifest_path)
    .current_dir(flake_dir)
    .output()
    .expect("Failed to spawn ragenix-rekey");

  let stderr = String::from_utf8_lossy(&output.stderr);
  assert!(
    output.status.success(),
    "generate --rekey failed (exit {:?}):\n{stderr}",
    output.status.code()
  );

  // ── Assert: generated file exists ────────────────────────────────────────

  let generated_path = flake_dir.join("secrets/mysecret.age");
  assert!(
    generated_path.exists(),
    "generated file secrets/mysecret.age should exist after generate --rekey"
  );

  // ── Assert: rekeyed file exists ───────────────────────────────────────────

  let rekeyed_dir = flake_dir.join("secrets/rekeyed/testhost");
  let rekeyed_files: Vec<_> = std::fs::read_dir(&rekeyed_dir)
    .unwrap()
    .filter_map(|e| e.ok())
    .filter(|e| e.path().extension().map_or(false, |ext| ext == "age"))
    .collect();

  assert_eq!(
    rekeyed_files.len(),
    1,
    "expected exactly 1 rekeyed .age file in {}, got {}",
    rekeyed_dir.display(),
    rekeyed_files.len()
  );

  // ── Assert: rekeyed file decrypts correctly with the host key ─────────────

  let rekeyed_path = rekeyed_files[0].path();
  let rekeyed_bytes = std::fs::read(&rekeyed_path).unwrap();

  let host_ids: Vec<Box<dyn age::Identity>> = vec![Box::new(host_identity)];
  let decrypted = decrypt_bytes(&rekeyed_bytes, &host_ids)
    .expect("rekeyed file should be decryptable with the host identity");

  assert_eq!(
    decrypted,
    b"the-secret-value",
    "decrypted rekeyed secret should match the generator output"
  );
}
