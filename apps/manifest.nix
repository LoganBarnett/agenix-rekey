# Produces a JSON manifest consumed by the `ragenix-rekey` Rust binary.
#
# The manifest data itself is built in ../nix/manifest-data.nix (a pure
# attrset, directly evaluatable in tests); this file only serialises it.
{ pkgs, ... }@inputs:
pkgs.writeText "ragenix-manifest.json" (builtins.toJSON (import ../nix/manifest-data.nix inputs))
