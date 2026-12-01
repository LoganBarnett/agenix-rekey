# This shim only names the subcommand.  The binary builds the manifest
# itself, and `nix run .#agenix-rekey.<system>.generate` stays an app.
{ pkgs, ragenixBinary, ... }:
pkgs.writeShellScriptBin "agenix-generate" ''
  exec ${ragenixBinary}/bin/ragenix-rekey generate "$@"
''
