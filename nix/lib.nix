{
  userFlake,
  pkgs,
  nodes,
  agePackage,
  ...
}:
let
  inherit (pkgs.lib)
    assertMsg
    catAttrs
    concatLists
    concatMapStrings
    concatStringsSep
    escapeShellArg
    filter
    getExe
    hasPrefix
    head
    length
    mapAttrsToList
    removePrefix
    removeSuffix
    substring
    unique
    ;

  # Collect rekeying options from all hosts
  mergeArray = f: unique (concatLists (mapAttrsToList (_: f) nodes));
  mergedAgePlugins = mergeArray (x: x.config.age.rekey.agePlugins or [ ]);
  mergedMasterIdentities = mergeArray (x: x.config.age.rekey.masterIdentities or [ ]);
  mergedExtraEncryptionPubkeys = mergeArray (x: x.config.age.rekey.extraEncryptionPubkeys or [ ]);
  mergedSecrets = mergeArray (
    x: filter (y: y != null) (mapAttrsToList (_: s: s.rekeyFile) x.config.age.secrets)
  );

  isAbsolutePath = x: substring 0 1 x == "/";
  pubkeyOpt = x: if isAbsolutePath x then "-R ${escapeShellArg x}" else "-r ${escapeShellArg x}";
  toIdentityArgs = identities: concatStringsSep " " (map (x: "-i ${x.identity}") identities);

  ageProgram = getExe (agePackage pkgs);
  # Collect all paths to enabled age plugins
  envPath = ''PATH="$PATH"${concatMapStrings (x: ":${escapeShellArg x}/bin") mergedAgePlugins}'';
  # Explicitly specified recipients, containing both the explicit master pubkeys as well as the extra pubkeys
  extraEncryptionPubkeys =
    filter (x: x != null) (catAttrs "pubkey" mergedMasterIdentities) ++ mergedExtraEncryptionPubkeys;

  extraEncryptionPubkeyArgs = concatStringsSep " " (map pubkeyOpt extraEncryptionPubkeys);
  # For decryption, we require access to all master identities
  decryptionMasterIdentityArgs = toIdentityArgs mergedMasterIdentities;

  userFlakeDir = toString userFlake.outPath;

  # Whether a path is owned by the user's flake, as opposed to a flake input.
  # Boundary-correct: `/nix/store/<hash>-source-other/...` is NOT inside
  # `/nix/store/<hash>-source`, hence the explicit `/` in the prefix.
  isLocalPath =
    filePath:
    let
      fileStr = builtins.unsafeDiscardStringContext (toString filePath);
    in
    fileStr == userFlakeDir || hasPrefix (userFlakeDir + "/") fileStr;

  # Strict conversion to a flake-relative path ("./...").  Only valid for local
  # paths; asserts otherwise.
  relativeToFlakeStrict =
    filePath:
    let
      fileStr = builtins.unsafeDiscardStringContext (toString filePath);
    in
    assert assertMsg (isLocalPath filePath)
      "Cannot use ${fileStr} as a flake-relative path: it isn't a subpath of the flake directory ${userFlakeDir}.";
    "." + removePrefix userFlakeDir fileStr;

  # Canonical manifest representation of a path: flake-relative ("./...") when
  # owned by this flake, the absolute (store) path string when owned by a flake
  # input.
  flakePathKey =
    filePath:
    if isLocalPath filePath then
      relativeToFlakeStrict filePath
    else
      builtins.unsafeDiscardStringContext (toString filePath);

  # Soft variant: flake-relative path, or null when the path is owned by a
  # flake input.
  relativeToFlake = filePath: if isLocalPath filePath then relativeToFlakeStrict filePath else null;

  # Among a host's `age.rekey.localStorageDirs`, the single directory owned by
  # this flake, as a flake-relative path.  Null when the host has none (all of
  # its secrets are rekeyed by other flakes); throws when more than one entry is
  # owned by this flake, because each flake writes rekeyed outputs for a
  # host to exactly one place.
  localStorageDirFor =
    hostName: hostCfg:
    let
      localDirs = unique (filter isLocalPath (hostCfg.config.age.rekey.localStorageDirs or [ ]));
    in
    if localDirs == [ ] then
      null
    else if length localDirs == 1 then
      relativeToFlakeStrict (head localDirs)
    else
      throw ''
        Host ${hostName}: `age.rekey.localStorageDirs` contains more than one
        directory owned by this flake (${userFlakeDir}):
        ${concatMapStrings (d: "  - ${toString d}\n") localDirs}
        Each flake may own at most one rekeyed-secret directory per host.
      '';

  # Relative path to all rekeyable secrets owned by this flake.  Secrets owned
  # by flake inputs are excluded; they are managed from their own flake.
  validRelativeSecretPaths = builtins.sort (a: b: a < b) (
    filter (x: x != null) (map relativeToFlake mergedSecrets)
  );

  gitAddScript = pkgs.writeShellScript "agenix-git-add" ''
    if [[ "${_ADD_TO_GIT: -false}" == true ]]; then
      exec ${pkgs.git}/bin/git add "$@"
    fi
  '';

  ageWrapperScript = pkgs.writeShellApplication {
    name = "ageWrapper";
    runtimeInputs = with pkgs; [ gnugrep ];
    text = ''
      # Redirect messages to stderr.
      warn() { echo "warning:" "$@" >&2; }
      error() { echo "error:" "$@" >&2; }

      # Collect identities in a dictionary with mapping:
      # pubkey -> identity file
      declare -A masterIdentityMap
      # Master identities that have a pubkey can be added without further treatment.
      ${concatStringsSep "\n" (
        map (x: "masterIdentityMap[${escapeShellArg (removeSuffix "\n" x.pubkey)}]=${x.identity}") (
          filter (x: x.pubkey != null) mergedMasterIdentities
        )
      )}

      # For master identies with no explicit pubkey, try extracting a pubkey from the file first.
      # Collect final identity arguments for encryption in an array.
      masterIdentityArgs=()
      # shellcheck disable=SC2041,SC2043,SC2086
      for file in ${
        concatStringsSep " " (map (x: x.identity) (filter (x: x.pubkey == null) mergedMasterIdentities))
      }; do
        # Keep track if a file was processed.
        file_processed=false
        age_plugin=""
        prefix=""
        pubkeys=()

        # Only consider files that contain exactly one identity, since files with multiple identities are allowed,
        # but are ambiguous with respect to the pairings between identities and pubkeys.
        if [[ $(grep -c "^AGE-" "$file") == 1 ]]; then
          if grep -q "^AGE-PLUGIN-YUBIKEY-" "$file"; then
            age_plugin="age-plugin-yubikey"
            prefix="Recipient: age1yubikey1"
            # If the file specifies "Recipient: age1yubikey1<pubkey>", extract recipient
            mapfile -t pubkeys < <(grep 'Recipient: age1yubikey1' "$file" | grep -Eoh 'age1yubikey1[0-9a-z]+')
          elif grep -q "^AGE-PLUGIN-FIDO2-HMAC-" "$file"; then
            age_plugin="age-plugin-fido2-hmac"
            prefix="public key: age1"
            # If the file specifies "public key: age1<pubkey>", extract public key
            mapfile -t pubkeys < <(grep 'public key: age1' "$file" | grep -Eoh 'age1[0-9a-z]+')
          fi

          if [[ -n "$age_plugin" ]]; then
            if [[ ''${#pubkeys[@]} -eq 0 ]]; then
              error "Failed to find public key for master identity: $file"
              error "If this is a keygrab, a comment should have been added by $age_plugin that seems to be missing here"
              error "Please re-export the identity from $age_plugin or manually add the \"# $prefix<your_pubkey>\""
              error "string in front of the key."
              error "Alternatively, you can also specify the correct public key in \`config.age.rekey.masterIdentities\`."
              exit 1
            # If one key, specify recipient via -r
            elif [[ ''${#pubkeys[@]} -eq 1 ]]; then
              masterIdentityMap["''${pubkeys[0]}"]="$file"
              masterIdentityArgs+=("-r" "''${pubkeys[0]}")
              file_processed=true
            else
              error "Found more than one public key in master identity: $file"
              error "agenix-rekey only supports a one-to-one correspondence between identities and their pubkeys."
              error "If this is not intended, please avoid the \"# $prefix: \" comment in front of the incorrect key."
              error "Alternatively, specify the correct public key in \`config.age.rekey.masterIdentities\`."
              error "List of public keys found in the file:"
              for pubkey in "''${pubkeys[@]}"; do
                error "  $pubkey"
              done
              exit 1
            fi
          fi
        fi

        # If the identity was not processed at this point, pass it to (r)age as a regular identity file,
        # so that the program can decide what to do with it.
        if [[ "$file_processed" == false ]]; then
          masterIdentityArgs+=("-i" "$file")
        fi
      done

      primaryIdentityArgs=()
      if [[ -n "''${AGENIX_REKEY_PRIMARY_IDENTITY:-}" ]]; then
        pubkey_found=false
        for pubkey in "''${!masterIdentityMap[@]}"; do
          if [[ "$pubkey" == "$AGENIX_REKEY_PRIMARY_IDENTITY" ]]; then
            primaryIdentityArgs=("-i" "''${masterIdentityMap["$pubkey"]}")
            pubkey_found=true
            break
          fi
        done
        if [[ "$pubkey_found" == false ]]; then
          warn "Environment variable AGENIX_REKEY_PRIMARY_IDENTITY is set, but matches none of the pubkeys found by agenix-rekey."
          warn "Please verify that your pubkeys and identities are set up correctly."
          warn "Value of AGENIX_REKEY_PRIMARY_IDENTITY: \"$AGENIX_REKEY_PRIMARY_IDENTITY\""
          warn "Pubkeys found:"
          for pubkey in "''${!masterIdentityMap[@]}"; do
            warn "  $pubkey for file \"''${masterIdentityMap["$pubkey"]}\""
          done
        fi
      fi

      # Use first argument to determine encryption mode.
      # Pass all other arguments to (r)age.
      if [[ "$1" == "encrypt" ]]; then
        ${envPath} ${ageProgram} -e "''${masterIdentityArgs[@]}" ${extraEncryptionPubkeyArgs} "''${@:2}"
      else
        # Prepend primary key argument before all others to it gets the first attempt at decrypting.
        if [[ -n "''${AGENIX_REKEY_PRIMARY_IDENTITY:-}" ]] && [[ "''${AGENIX_REKEY_PRIMARY_IDENTITY_ONLY:-}" == true ]]; then
          ${envPath} ${ageProgram} -d "''${primaryIdentityArgs[@]}" "''${@:2}"
        else
          # splitting args is intentional here, files with spaces must be quoted by the user
          extraArgs=(${decryptionMasterIdentityArgs})
          ${envPath} ${ageProgram} -d "''${primaryIdentityArgs[@]}" "''${extraArgs[@]}" "''${@:2}"
        fi
      fi
    '';
  };
in
{
  inherit userFlakeDir;
  inherit isLocalPath;
  inherit relativeToFlake;
  inherit relativeToFlakeStrict;
  inherit flakePathKey;
  inherit localStorageDirFor;
  inherit validRelativeSecretPaths;
  inherit mergedSecrets;
  inherit mergedMasterIdentities;
  inherit mergedExtraEncryptionPubkeys;

  # Shell command that git-adds its arguments when -a/--add-to-git is active,
  # and silently no-ops otherwise.  Generator scripts receive this as `gitAdd`
  # (Nix interpolation) or `$gitAdd` (env var) and can call it unconditionally
  # on any companion files they write (e.g. a .pub key alongside a private key).
  # The script reads $ADD_TO_GIT from the environment, which is exported by the
  # generate script after argument parsing.
  gitAdd = toString gitAddScript;

  # Premade shell commands to encrypt and decrypt secrets.
  # NOTE: In order to keep compatibility with existing generator setups,
  # any command here must be directly compatible with the (r)age CLI.
  # Therefore, any shellscript must pass "$@" to `ageProgram`,
  # while packaged scripts must be unwrapped, e.g. like so:
  # ```
  # "${
  #   pkgs.writeShellApplication {
  #     name = "<name>";
  #     ...
  #   }
  # }/bin/<name>"
  # ```.
  # Furthermore, warnings and other notifications should be deferred to stderr,
  # as to not interfere with generator setups that use stdin and stdout to pass data through (r)age.
  ageMasterEncrypt = "${ageWrapperScript}/bin/ageWrapper encrypt";
  ageMasterDecrypt = "${ageWrapperScript}/bin/ageWrapper decrypt";
  ageHostEncrypt =
    hostAttrs:
    let
      hostPubkey = removeSuffix "\n" hostAttrs.config.age.rekey.hostPubkey;
    in
    "${envPath} ${ageProgram} -e ${pubkeyOpt hostPubkey}";
}
