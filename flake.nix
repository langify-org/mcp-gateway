{
  description = "Lean 4 MCP gateway";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
  inputs.lean-nixpkgs.url = "github:NixOS/nixpkgs/67d0f2afb9ccc6780bb52a4c80872775477becc7";

  outputs =
    {
      self,
      nixpkgs,
      lean-nixpkgs,
    }:
    let
      each = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
      ];
      toolchain = nixpkgs.lib.strings.trim (builtins.readFile ./lean-toolchain);
      leanFor =
        system:
        let
          lean = lean-nixpkgs.legacyPackages.${system}.lean4;
          actual = "leanprover/lean4:v${lean.version}";
        in
        assert nixpkgs.lib.assertMsg (
          actual == toolchain
        ) "lean-nixpkgs provides ${actual}, but lean-toolchain requires ${toolchain}";
        lean;

      build =
        pkgs:
        let
          manifest = builtins.fromJSON (builtins.readFile ./lake-manifest.json);
          weblib = builtins.head manifest.packages;
          source = pkgs.fetchFromGitHub {
            owner = "langify-org";
            repo = "weblib";
            name = "weblib-${weblib.rev}";
            inherit (weblib) rev;
            hash = "sha256-K3f2X17rxaMyDldM832Pnc8RKrBgK+1vBZ2LX+GzAk8=";
          };
          overrides = pkgs.writeText "package-overrides.json" (
            builtins.toJSON {
              inherit (manifest) version;
              packages = [
                {
                  inherit (weblib) name inherited configFile;
                  type = "path";
                  dir = ".lake/packages/weblib";
                }
              ];
            }
          );
        in
        assert nixpkgs.lib.assertMsg (
          builtins.length manifest.packages == 1
          && weblib.name == "weblib"
          && weblib.type == "git"
          && weblib.rev == weblib.inputRev
          && builtins.match "[0-9a-f]{40}" weblib.rev != null
          && weblib.url == "https://github.com/langify-org/weblib.git"
        ) "Review the Lake dependencies and their Nix sources together";
        pkgs.stdenv.mkDerivation {
          pname = "mcp-gateway";
          version = "0.1.0-lean";
          src = nixpkgs.lib.fileset.toSource {
            root = ./.;
            fileset = nixpkgs.lib.fileset.unions [
              ./Gateway
              ./Gateway.lean
              ./LICENSE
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
            (leanFor pkgs.stdenv.hostPlatform.system)
            pkgs.python3
          ];
          buildInputs = [
            pkgs.libsodium
            pkgs.curl
          ];
          buildPhase = ''
            export HOME=$TMPDIR
            export LEAN_NUM_THREADS=$NIX_BUILD_CORES
            mkdir -p .lake/packages
            # Keep Lake's Git pin intact while building from the verified local copy.
            cp -R ${source} .lake/packages/weblib
            chmod -R u+w .lake/packages/weblib
            cp ${overrides} .lake/package-overrides.json
            lake build Gateway mcp-gateway
          '';
          doCheck = true;
          checkPhase = ''
            lake env lean tests/Proofs.lean
            python3 tests/e2e.py
          '';
          installPhase = ''
            install -Dm755 .lake/build/bin/mcp-gateway "$out/bin/mcp-gateway"
            install -Dm644 LICENSE "$out/share/doc/mcp-gateway/LICENSE"
            install -Dm644 -t "$out/share/doc/mcp-gateway/weblib" ${source}/LICENSE ${source}/THIRD_PARTY_NOTICES.md
          '';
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
              (leanFor system)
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
