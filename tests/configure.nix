# Evaluation-time tests of what `configure` returns.  That attribute set is the
# surface a user's flake sees.  Its shape is public API.
#
# Usage, from flake.nix perSystem.checks:
#   checks.configure-tests = import ./tests/configure.nix {
#     inherit pkgs lib system;
#     configure = inputs.self.configure;
#   };
{
  pkgs,
  lib,
  system,
  configure,
}:
let
  # No hosts.  The attributes under test never force a host, and a fixture
  # flake root only has to be a store path string.
  output =
    (configure {
      userFlake = {
        outPath = "/nix/store/00000000000000000000000000000000-fixture";
      };
      nixosConfigurations = { };
      systems = [ system ];
    }).${system};

  # Reading name fields off the derivation does not build it.  This check adds
  # no Rust build to `nix flake check`.
  binary = output.ragenix-rekey;

  # Returns "PASS: <msg>" on success, throws on failure.
  passIf = cond: msg: if cond then "PASS: ${msg}" else throw "FAIL: ${msg}";

  allResults = [
    (passIf (lib.isDerivation binary) "configure returns the ragenix-rekey binary")
    (passIf (binary.pname == "ragenix-rekey") "the attribute is the Rust binary")
    (passIf (binary.meta.mainProgram == "ragenix-rekey") "lib.getExe resolves the binary")
  ];
in
pkgs.runCommand "configure-tests" { } (
  lib.concatMapStrings (r: "echo ${lib.escapeShellArg r}\n") allResults + "touch $out\n"
)
