{
  description = "Lean 4 MCP gateway";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      each = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      build =
        pkgs:
        pkgs.stdenv.mkDerivation {
          pname = "mcp-gateway";
          version = "0.1.0-lean";
          src = nixpkgs.lib.fileset.toSource {
            root = ./.;
            fileset = nixpkgs.lib.fileset.unions [
              ./Gateway
              ./Gateway.lean
              ./Weblib
              ./Weblib.lean
              ./Main.lean
              ./native.c
              ./lakefile.lean
              ./lean-toolchain
              ./lake-manifest.json
              ./examples
              ./tests
            ];
          };
          nativeBuildInputs = [
            pkgs.lean4
            pkgs.python3
          ];
          buildInputs = [
            pkgs.libsodium
            pkgs.curl
          ];
          buildPhase = ''
            export HOME=$TMPDIR
            export LEAN_NUM_THREADS=$NIX_BUILD_CORES
            lake build Weblib Gateway mcp-gateway
          '';
          doCheck = true;
          checkPhase = ''
            lake env lean tests/Proofs.lean
            python3 tests/e2e.py
          '';
          installPhase = "install -Dm755 .lake/build/bin/mcp-gateway $out/bin/mcp-gateway";
          meta.mainProgram = "mcp-gateway";
        };
    in
    {
      packages = each (system: {
        default = build nixpkgs.legacyPackages.${system};
        mcp-gateway = self.packages.${system}.default;
      });
      checks = each (system: {
        inherit (self.packages.${system}) mcp-gateway;
      });
      nixosModules.default = import ./nix/module.nix;
      devShells = each (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              lean4
              libsodium
              curl.dev
              pkg-config
              python3
            ];
          };
        }
      );
    };
}
