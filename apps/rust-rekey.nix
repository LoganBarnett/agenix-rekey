# This shim only names the subcommand.  The binary builds the manifest
# itself, and `nix run .#agenix-rekey.<system>.rekey` stays an app.
{ pkgs, ragenixBinary, ... }:
pkgs.writeShellScriptBin "agenix-rekey" ''
  exec ${ragenixBinary}/bin/ragenix-rekey rekey "$@"
''
