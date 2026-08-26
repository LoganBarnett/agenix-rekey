# Evaluation-time tests for multi-flake secret ownership.
#
# Covers two layers:
#
# 1. The manifest data builder (nix/manifest-data.nix): secrets whose
#    `rekeyFile` lives in another flake's source tree ("external") must be
#    excluded from generation and rekeying, counted per host, and generator
#    dependencies on them must keep their absolute store paths.
#
# 2. The NixOS module (modules/agenix-rekey.nix): rekeyed secrets must be
#    found across all `age.rekey.localStorageDirs` entries, and the singular
#    `localStorageDir` must fold into that list.
#
# These tests run at Nix evaluation time, not inside a VM.  Each test is a Nix
# assertion: if it fails the expression throws and the derivation cannot be
# created, causing `nix flake check` to fail with a descriptive message.
{
  pkgs,
  lib,
  nixpkgs,
}:
let
  rekeyModule = import ../modules/agenix-rekey.nix nixpkgs;

  # Returns "PASS: <msg>" on success, throws on failure.
  passIf = cond: msg: if cond then "PASS: ${msg}" else throw "FAIL: ${msg}";

  # ══ Layer 1: manifest data builder ══════════════════════════════════════════

  # Fake store roots.  The private root plays the role of the invoking flake
  # (userFlake); the public root plays a flake input.  The "-other" root
  # exercises the prefix-boundary rule: sharing a string prefix with the
  # private root must NOT make a path local.
  privRoot = "/nix/store/00000000000000000000000000000000-private-source";
  pubRoot = "/nix/store/11111111111111111111111111111111-public-source";
  boundaryRoot = privRoot + "-other";

  mkSecret =
    attrs:
    {
      generator = null;
      settings = null;
      intermediary = false;
      shared = false;
    }
    // attrs;

  pubPlain = mkSecret {
    id = "pub-plain";
    rekeyFile = pubRoot + "/secrets/pub-plain.age";
  };
  pubGen = mkSecret {
    id = "pub-gen";
    rekeyFile = pubRoot + "/secrets/pub-gen.age";
    generator = {
      _script = _args: "echo pub";
      dependencies = [ ];
      tags = [ ];
    };
  };
  privPlain = mkSecret {
    id = "priv-plain";
    rekeyFile = privRoot + "/secrets/priv-plain.age";
  };
  # A locally-owned generated secret depending on a secret owned by the
  # public flake.
  privGen = mkSecret {
    id = "priv-gen";
    rekeyFile = privRoot + "/secrets/priv-gen.age";
    generator = {
      _script = args: "gen-from:" + (builtins.head args.deps).file;
      dependencies = [ pubGen ];
      tags = [ ];
    };
  };
  boundarySecret = mkSecret {
    id = "boundary";
    rekeyFile = boundaryRoot + "/secrets/boundary.age";
  };

  realPubkey = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

  mkNode =
    {
      secrets,
      localStorageDirs ? [ ],
      storageMode ? "local",
    }:
    {
      config.age = {
        inherit secrets;
        rekey = {
          hostPubkey = realPubkey;
          inherit storageMode localStorageDirs;
          masterIdentities = [ ];
          extraEncryptionPubkeys = [ ];
        };
      };
    };

  manifestFor =
    nodes:
    import ../nix/manifest-data.nix {
      inherit pkgs nodes;
      userFlake = {
        outPath = privRoot;
      };
      agePackage = _: null;
    };

  goodNodes = {
    "nixos:pub" = mkNode {
      secrets = {
        pub-plain = pubPlain;
        pub-gen = pubGen;
      };
      localStorageDirs = [ (pubRoot + "/rekeyed/pub") ];
    };
    "nixos:priv" = mkNode {
      secrets = {
        priv-plain = privPlain;
        priv-gen = privGen;
        pub-plain = pubPlain;
        boundary = boundarySecret;
      };
      localStorageDirs = [
        (pubRoot + "/rekeyed/priv")
        (privRoot + "/rekeyed/priv")
      ];
    };
  };

  manifest = manifestFor goodNodes;

  testExternalHostHasNoSecrets = passIf (
    manifest.hosts."nixos:pub".secrets == { }
    && manifest.hosts."nixos:pub".externalSecretCount == 2
    && manifest.hosts."nixos:pub".localStorageDir == null
  ) "host with only external secrets has empty secrets, a count, and no storage dir";

  testLocalSecretsSelected = passIf (
    builtins.attrNames manifest.hosts."nixos:priv".secrets == [
      "priv-gen"
      "priv-plain"
    ]
    && manifest.hosts."nixos:priv".externalSecretCount == 2
  ) "only locally-owned secrets are listed; external and boundary paths are counted";

  testBoundaryPathIsExternal = passIf (
    !(manifest.hosts."nixos:priv".secrets ? boundary)
  ) "a path sharing a string prefix with the flake root is still external";

  testLocalStorageDirSelected = passIf (
    manifest.hosts."nixos:priv".localStorageDir == "./rekeyed/priv"
  ) "the storage dir owned by this flake is selected and made relative";

  testGenerateOnlyLocal = passIf (
    map (e: e.path) manifest.generate == [ "./secrets/priv-gen.age" ]
  ) "only locally-owned generated secrets appear in the generate list";

  testExternalDepKeepsAbsolutePath = passIf (
    (builtins.head (builtins.head manifest.generate).dependencies).path
    == pubRoot + "/secrets/pub-gen.age"
  ) "generator dependencies owned by another flake keep their absolute store path";

  testExternalDepAbsoluteInScript = passIf (
    (builtins.head manifest.generate).script == "gen-from:" + pubRoot + "/secrets/pub-gen.age"
  ) "generator scripts receive the dependency's absolute store path";

  # A host with locally-owned secrets but no locally-owned storage dir must
  # fail manifest evaluation with an actionable error.
  testMissingLocalDirThrows =
    let
      badNodes = {
        "nixos:priv" = mkNode {
          secrets = {
            priv-plain = privPlain;
          };
          localStorageDirs = [ (pubRoot + "/rekeyed/priv") ];
        };
      };
      result = builtins.tryEval (manifestFor badNodes).hosts."nixos:priv";
    in
    passIf (!result.success) "local secrets without a local storage dir abort manifest evaluation";

  # More than one locally-owned storage dir is ambiguous and must fail.
  testAmbiguousLocalDirsThrow =
    let
      badNodes = {
        "nixos:priv" = mkNode {
          secrets = {
            priv-plain = privPlain;
          };
          localStorageDirs = [
            (privRoot + "/rekeyed/a")
            (privRoot + "/rekeyed/b")
          ];
        };
      };
      result = builtins.tryEval (manifestFor badNodes).hosts."nixos:priv";
    in
    passIf (!result.success) "multiple locally-owned storage dirs abort manifest evaluation";

  # ══ Layer 2: NixOS module ═══════════════════════════════════════════════════

  evalHost =
    extraConfig:
    (nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        rekeyModule
        ./lib/agenix-stub.nix
        {
          age.rekey.masterIdentities = [ { identity = "/dev/null"; } ];
          age.rekey.storageMode = "local";
          age.rekey.hostPubkey = realPubkey;
          rekey.secrets = { };
        }
        extraConfig
      ];
    }).config;

  # The expected rekeyed filename, mirroring rekeyedLocalSecret's formula.
  expectedFileName =
    rekeyFile: name:
    let
      pubkeyHash = builtins.hashString "sha256" realPubkey;
      identHash = builtins.substring 0 32 (
        builtins.hashString "sha256" (pubkeyHash + builtins.hashFile "sha256" rekeyFile)
      );
    in
    "${identHash}-${name}.age";

  multiDirConfig = evalHost {
    age.rekey.localStorageDirs = [
      ./fixtures/multi-flake/public/rekeyed/host
      ./fixtures/multi-flake/private/rekeyed/host
    ];
    age.secrets.pub-secret.rekeyFile = ./fixtures/multi-flake/public/secrets/pub-secret.age;
    age.secrets.priv-secret.rekeyFile = ./fixtures/multi-flake/private/secrets/priv-secret.age;
    age.secrets.no-rekeyed.rekeyFile = ./fixtures/multi-flake/private/secrets/no-rekeyed.age;
  };

  testModuleFindsPublicRekeyed = passIf (
    baseNameOf (toString multiDirConfig.age.secrets.pub-secret.file)
    == expectedFileName ./fixtures/multi-flake/public/secrets/pub-secret.age "pub-secret"
  ) "module finds a rekeyed secret in the first (public) storage dir";

  testModuleFindsPrivateRekeyed = passIf (
    baseNameOf (toString multiDirConfig.age.secrets.priv-secret.file)
    == expectedFileName ./fixtures/multi-flake/private/secrets/priv-secret.age "priv-secret"
  ) "module finds a rekeyed secret in the second (private) storage dir";

  testModuleMissingRekeyedThrows = passIf (
    !(builtins.tryEval multiDirConfig.age.secrets.no-rekeyed.file).success
  ) "a secret with no rekeyed output in any storage dir fails evaluation";

  testSingularFoldsIntoList =
    let
      cfg = evalHost {
        age.rekey.localStorageDir = ./fixtures/multi-flake/public/rekeyed/host;
        age.rekey.localStorageDirs = [ ./fixtures/multi-flake/private/rekeyed/host ];
      };
    in
    passIf (
      builtins.length cfg.age.rekey.localStorageDirs == 2
    ) "localStorageDir folds into localStorageDirs alongside explicit entries";

  testAssertionFiresWithoutDirs =
    let
      cfg = evalHost {
        age.secrets.priv-secret.rekeyFile = ./fixtures/multi-flake/private/secrets/priv-secret.age;
      };
    in
    passIf (lib.any (
      a: !a.assertion && lib.hasInfix "localStorageDir" a.message
    ) cfg.assertions) "local storage mode without any storage dir trips the module assertion";

  # Only failing assertions may have their message forced: some assertion
  # messages interpolate values that are null when the assertion passes, and
  # a bare nixosSystem legitimately fails unrelated base assertions (root
  # filesystem, bootloader, ...), so we check that no FAILING assertion is
  # about storage dirs.
  testAssertionQuietWithDirs = passIf (
    !lib.any (a: !a.assertion && lib.hasInfix "localStorageDir" a.message) multiDirConfig.assertions
  ) "the storage-dir assertion does not fire when storage dirs are configured";

  # ── run all tests ────────────────────────────────────────────────────────────

  allResults = [
    testExternalHostHasNoSecrets
    testLocalSecretsSelected
    testBoundaryPathIsExternal
    testLocalStorageDirSelected
    testGenerateOnlyLocal
    testExternalDepKeepsAbsolutePath
    testExternalDepAbsoluteInScript
    testMissingLocalDirThrows
    testAmbiguousLocalDirsThrow
    testModuleFindsPublicRekeyed
    testModuleFindsPrivateRekeyed
    testModuleMissingRekeyedThrows
    testSingularFoldsIntoList
    testAssertionFiresWithoutDirs
    testAssertionQuietWithDirs
  ];
in
# Build a derivation whose shell script is constructed by Nix string
# interpolation over allResults.  If any test throws, the interpolation fails
# at evaluation time and the derivation is never created.
pkgs.runCommand "multi-flake-tests" { } (
  lib.concatMapStrings (r: "echo ${lib.escapeShellArg r}\n") allResults + "touch $out\n"
)
