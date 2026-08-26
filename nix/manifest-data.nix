# Builds the manifest attrset consumed (as JSON) by the `ragenix-rekey` Rust
# binary.  This file is pure data construction; apps/manifest.nix serialises
# the result with writeText.  Keeping the builder separate makes it directly
# evaluatable in eval-time tests.
#
# The manifest is the contract between the Nix eval layer and the Rust runtime:
# - Nix evaluates all configuration, resolves paths, and serialises to JSON.
# - Rust reads the JSON, loads age identities (prompting for passphrases once),
#   and executes generator scripts / performs rekeying.
#
# Multi-flake ownership: a secret is "owned" by the flake whose source tree
# contains its `rekeyFile`.  Only secrets owned by the invoking flake
# (`userFlake`) are generated and rekeyed; secrets owned by flake inputs are
# omitted from the per-host `secrets` set entirely — the runtime therefore
# cannot generate or rekey them from here — and only surface as a per-host
# `externalSecretCount` used for reporting.  Generator dependencies owned by
# other flakes keep their absolute store paths and are decrypted straight
# from the store.
#
# Key difference vs apps/generate.nix: generator scripts receive
# `decrypt = "__RAGENIX_DECRYPT__"` instead of the real ageWrapper path.
# The Rust runtime substitutes the placeholder at runtime with a per-invocation
# wrapper script that maps dependency paths to pre-decrypted temp files.
{
  pkgs,
  nodes,
  ...
}@inputs:
let
  inherit (pkgs.lib)
    any
    assertMsg
    attrNames
    attrValues
    concatLists
    concatMapStrings
    concatStringsSep
    filter
    filterAttrs
    flip
    foldl'
    hasAttr
    head
    length
    mapAttrs
    mapAttrsToList
    removeSuffix
    stringsWithDeps
    unique
    warnIf
    ;

  inherit (import ./lib.nix inputs)
    userFlakeDir
    isLocalPath
    relativeToFlakeStrict
    flakePathKey
    localStorageDirFor
    mergedMasterIdentities
    mergedExtraEncryptionPubkeys
    ;

  # Hosts whose hostPubkey still is this placeholder are skipped by the
  # runtime, so they must not trip storage-directory validation either.
  # Mirrors dummyPubkey in modules/agenix-rekey.nix and DUMMY_PUBKEY in the
  # Rust runtime.
  dummyPubkey = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

  mapListOrAttrs = f: x: if builtins.isList x then map f x else mapAttrs (_: f) x;
  mapListOrAttrValues = f: x: if builtins.isList x then map f x else mapAttrsToList (_: f) x;
  filterListOrAttrValues = f: x: if builtins.isList x then filter f x else filterAttrs (_: f) x;

  findHost =
    secret:
    let
      matchingHosts = filter (
        host:
        any (s: s.id == secret.id && s.rekeyFile == secret.rekeyFile) (
          attrValues nodes.${host}.config.age.secrets
        )
      ) (attrNames nodes);
    in
    warnIf (length matchingHosts > 1 && !(secret.intermediary or false) && !(secret.shared or false))
      "Secret '${secret.id}' (rekeyFile=${toString secret.rekeyFile}) is defined on multiple hosts; '${head matchingHosts}' was picked arbitrarily for dep.host. This is only a concern if your generator script branches on dep.host — if it doesn't, set age.secrets.${secret.id}.shared = true to silence this warning."
      (head matchingHosts);

  # ── Collect secrets with generators ─────────────────────────────────────────

  addGeneratedSecretChecked =
    host: set: secretName:
    let
      secret = nodes.${host}.config.age.secrets.${secretName};
      sourceFile = relativeToFlakeStrict secret.rekeyFile;

      # Generate the script string with placeholders for runtime values.
      # The Rust runtime substitutes these at invocation time.
      script = secret.generator._script {
        inherit secret pkgs;
        inherit (pkgs) lib;
        file = sourceFile;
        name = secretName;
        decrypt = "__RAGENIX_DECRYPT__";
        gitAdd = "__RAGENIX_GIT_ADD__";
        settings = if secret.settings != null then secret.settings else { };
        deps = flip mapListOrAttrs secret.generator.dependencies (dep: {
          host = findHost dep;
          name = dep.id;
          # Dependencies owned by other flakes keep their absolute store
          # path; the Rust runtime decrypts them straight from the store.
          file = flakePathKey dep.rekeyFile;
          settings = if dep.settings != null then dep.settings else { };
        });
      };
    in
    if secret.generator == null then
      set
    else
      assert assertMsg (
        secret.rekeyFile != null
      ) "Host ${host}: age.secrets.${secretName}: `rekeyFile` must be set when using a generator.";
      if !isLocalPath secret.rekeyFile then
        # Owned by another flake: it is generated from that flake, not here.
        set
      else
        assert assertMsg (hasAttr sourceFile set -> script == set.${sourceFile}.script)
          "Generator definition of ${secretName} on ${host} differs from definitions on other hosts: ${
            concatStringsSep "," set.${sourceFile}.defs
          }";
        set
        // {
          ${sourceFile} = {
            inherit
              secret
              sourceFile
              secretName
              script
              ;
            defs = (set.${sourceFile}.defs or [ ]) ++ [ "${host}:${secretName}" ];
          };
        };

  secretsWithContext = foldl' (
    set: host: foldl' (addGeneratedSecretChecked host) set (attrNames nodes.${host}.config.age.secrets)
  ) { } (attrNames nodes);

  # ── Topological ordering of generate entries ─────────────────────────────────
  #
  # Reuse stringsWithDeps: each "string" is the sourceFile path itself.
  # textClosureMap concatenates them with newlines in topological order.
  # Splitting gives the ordered path list.

  orderedPaths =
    let
      stages = flip mapAttrs secretsWithContext (
        sourceFile: contextSecret:
        stringsWithDeps.fullDepEntry sourceFile (
          filter (p: hasAttr p secretsWithContext) (
            mapListOrAttrValues (x: flakePathKey x.rekeyFile) (
              filterListOrAttrValues (dep: dep.generator != null) contextSecret.secret.generator.dependencies
            )
          )
        )
      );
      ordered = stringsWithDeps.textClosureMap (x: x) stages (attrNames stages);
    in
    filter (p: p != "") (pkgs.lib.splitString "\n" ordered);

  makeManifestEntry =
    sourceFile: contextSecret:
    let
      inherit (contextSecret) secret;
    in
    {
      path = sourceFile;
      inherit (contextSecret) defs;
      inherit (contextSecret) script;
      inherit (secret.generator) tags;
      settings = null;
      dependencies = mapListOrAttrValues (dep: {
        name = dep.id;
        host = findHost dep;
        path = flakePathKey dep.rekeyFile;
      }) secret.generator.dependencies;
    };

  orderedEntries = map (
    sourceFile: makeManifestEntry sourceFile secretsWithContext.${sourceFile}
  ) orderedPaths;

  # ── Per-host config (used by rekey / update-masterkeys) ──────────────────────

  makeHostConfig =
    hostname: node:
    let
      # Include all secrets with a non-null rekeyFile that this flake owns.
      # Previously this filter also required builtins.pathExists, which
      # excluded brand-new generated secrets (whose rekeyFile hadn't been
      # created yet).  The Rust runtime now skips secrets whose source file
      # doesn't exist at rekey time, and computes identHash dynamically from
      # actual file content — so we no longer need to pre-filter or
      # pre-compute the hash here.
      rekeyableSecrets = filterAttrs (_: s: s.rekeyFile != null) node.config.age.secrets;
      hostSecrets = filterAttrs (_: s: isLocalPath s.rekeyFile) rekeyableSecrets;
      # Secrets owned by other flakes are omitted from `secrets` (the runtime
      # can never touch them from here); the count is reported instead.
      externalSecretCount = length (attrNames rekeyableSecrets) - length (attrNames hostSecrets);
      # Use the raw pubkey (not removeSuffix "\n") to match the bash rekey formula.
      # Stored in the manifest so the Rust runtime can reproduce the identHash
      # without re-deriving it from the stripped pubkey (avoids trailing-newline
      # ambiguity).
      pubkeyHash = builtins.hashString "sha256" node.config.age.rekey.hostPubkey;
      localDir = localStorageDirFor hostname node;
      hasOwnedDeployableSecrets = any (s: !(s.intermediary or false)) (attrValues hostSecrets);
    in
    if
      node.config.age.rekey.storageMode == "local"
      && localDir == null
      && hasOwnedDeployableSecrets
      && node.config.age.rekey.hostPubkey != dummyPubkey
    then
      throw ''
        Host ${hostname} defines secrets owned by this flake (${userFlakeDir}), but `age.rekey.localStorageDirs` contains no directory inside this flake.
        Configured entries:
        ${
          if node.config.age.rekey.localStorageDirs == [ ] then
            "  (none)"
          else
            concatMapStrings (d: "  - ${toString d}\n") node.config.age.rekey.localStorageDirs
        }
        Add a storage directory owned by this flake, e.g.:

          age.rekey.localStorageDirs = [ (./. + "/secrets/rekeyed/<host>") ];''
    else
      {
        pubkey = removeSuffix "\n" node.config.age.rekey.hostPubkey;
        # pubkeyHash is the sha256 of the raw (un-stripped) pubkey string.  The
        # Rust rekey command uses it to recompute identHash at runtime from the
        # actual file content, which may differ from what Nix saw at eval time
        # (e.g. for secrets that were just generated in the same workflow).
        inherit pubkeyHash;
        inherit (node.config.age.rekey) storageMode;
        # Store as a flake-relative path (e.g. "./secrets/rekeyed/hostname") so
        # the Rust binary can resolve it against CWD (the user's actual flake
        # root) at runtime, rather than against the read-only Nix store copy.
        # Null when this flake owns no storage directory for this host (all of
        # the host's secrets belong to other flakes).
        localStorageDir = localDir;
        inherit externalSecretCount;
        secrets = mapAttrs (_secretName: secret: {
          rekeyFile = relativeToFlakeStrict secret.rekeyFile;
          intermediary = secret.intermediary or false;
        }) hostSecrets;
      };

  # ── Assemble final manifest ───────────────────────────────────────────────────

  manifest = {
    flakeDir = userFlakeDir;

    masterIdentities = map (mi: {
      identity = builtins.unsafeDiscardStringContext (toString mi.identity);
      inherit (mi) pubkey;
    }) mergedMasterIdentities;

    extraEncryptionPubkeys = mergedExtraEncryptionPubkeys;

    generate = orderedEntries;

    hosts = mapAttrs makeHostConfig nodes;
  };

  # External secrets whose rekeyFile does not exist in the owning flake.
  # Usually this means the owning flake simply hasn't generated them yet — but
  # it is also the symptom of a secret that was *meant* to be owned by this
  # flake falling through to a `secretsDir`/`generatedSecretsDir` default that
  # points into a flake input.
  missingExternalRekeyFiles = builtins.sort (a: b: a < b) (
    unique (
      concatLists (
        flip mapAttrsToList nodes (
          _: node:
          map (s: builtins.unsafeDiscardStringContext (toString s.rekeyFile)) (
            attrValues (
              filterAttrs (
                _: s: s.rekeyFile != null && !isLocalPath s.rekeyFile && !builtins.pathExists s.rekeyFile
              ) node.config.age.secrets
            )
          )
        )
      )
    )
  );
in
warnIf (missingExternalRekeyFiles != [ ]) ''
  The following secrets are owned by another flake, but their rekeyFile does
  not exist there yet:
  ${concatMapStrings (f: "  - ${f}\n") missingExternalRekeyFiles}
  Run `agenix generate` from the flake that owns them.  If any of these should
  be owned by _this_ flake instead, set `rekeyFile` explicitly on the secret —
  the `age.rekey.secretsDir`/`generatedSecretsDir` defaults resolve inside the
  flake that defines them.
'' manifest
