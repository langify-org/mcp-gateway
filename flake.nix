{
  description = "Single-binary Rust MCP gateway aggregating remote MCP servers and upstream OAuth 2.1 credentials behind OAuth 2.1-protected endpoints";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs, ... }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      workspaceVersion = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;

      workspaceSrc =
        pkgs:
        pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./Cargo.toml
            ./Cargo.lock
            ./crates
          ];
        };

      mkPackage =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "mcp-gateway";
          version = workspaceVersion;
          src = workspaceSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "-p"
            "mcp-gateway"
          ];
          cargoTestFlags = [ "--workspace" ];

          meta = with pkgs.lib; {
            description = "Single-binary Rust MCP gateway with OAuth 2.1 AS, MCP 2026-07-28 mux, and upstream token vault";
            license = licenses.mit;
            mainProgram = "mcp-gateway";
          };
        };

      mkFmtCheck =
        pkgs:
        let
          fmtSrc = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./crates
              ./flake.nix
              ./nix/module.nix
            ];
          };
        in
        pkgs.runCommand "mcp-gateway-fmt-check"
          {
            nativeBuildInputs = [
              pkgs.cargo
              pkgs.rustfmt
              pkgs.nixfmt
            ];
          }
          ''
            cp -r ${fmtSrc} src
            chmod -R u+w src
            cd src
            cargo fmt --all -- --check
            nixfmt --check flake.nix nix/module.nix
            touch "$out"
          '';

      mkLintCheck =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "mcp-gateway-lint";
          version = workspaceVersion;
          src = workspaceSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [ pkgs.clippy ];
          CARGO_PROFILE_DEV_DEBUG = "0";
          doCheck = false;
          buildPhase = ''
            runHook preBuild
            cargo clippy --workspace --all-targets --offline -- -D warnings
            RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --offline
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            touch "$out"
            runHook postInstall
          '';
        };

      mkNixosModuleCheck =
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          eval = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                system.stateVersion = "26.11";
                boot.loader.grub.enable = false;
                fileSystems."/" = {
                  device = "/dev/null";
                  fsType = "ext4";
                };

                services.mcp-gateway = {
                  enable = true;
                  uid = 901;
                  gid = 901;

                  credentials = {
                    "storage.key" = "/run/secrets/mcp-gateway/storage.key";
                    "operator.token" = "/run/secrets/mcp-gateway/operator.token";
                    "mcp_signing.key" = "/run/secrets/mcp-gateway/mcp_signing.key";
                    "mcp_signing_prev.key" = "/run/secrets/mcp-gateway/mcp_signing_prev.key";
                    "assistant.secret" = "/run/secrets/mcp-gateway/assistant.secret";
                    "static-api.token" = "/run/secrets/mcp-gateway/static-api.token";
                    "oauth-provider.client_secret" = "/run/secrets/mcp-gateway/oauth-provider.client_secret";
                    "docs-header.secret" = "/run/secrets/mcp-gateway/docs-header.secret";
                  };

                  settings = {
                    server = {
                      mcp_listen = "127.0.0.1:8080";
                      ui_listen = "127.0.0.1:8092";
                      max_mcp_connections = 512;
                      max_ui_connections = 64;
                      refresh_margin_secs = 300;
                      upstream_oauth_ttl_secs = 600;
                      connect_timeout_secs = 10;
                      rpc_header_timeout_secs = 30;
                      rpc_json_total_timeout_secs = 120;
                      stream_idle_timeout_secs = 300;
                      downstream_sse_write_timeout_secs = 30;
                      max_concurrent_rpc = 256;
                      max_concurrent_streams = 64;
                    };

                    storage = {
                      vault_key_file = "storage.key";
                    };

                    ui = {
                      public_base_url = "https://admin.example.com";
                      title = "Example MCP Gateway";
                      operator_token_file = "operator.token";
                    };

                    mcp = {
                      public_base_url = "https://mcp.example.com";
                      signing_key_file = "mcp_signing.key";
                      previous_signing_key_file = "mcp_signing_prev.key";
                      tv_login_ttl_secs = 300;
                      access_token_ttl_secs = 3600;
                      refresh_token_ttl_secs = 2592000;
                      max_grant_lifetime_secs = 7776000;
                    };

                    credentials = {
                      static-api = {
                        type = "static";
                        token_file = "static-api.token";
                        header = "X-API-Key";
                        prefix = "";
                      };
                      oauth-provider = {
                        type = "oauth_static";
                        auth_server = "https://accounts.example.com";
                        client_id = "example-oauth-client-id";
                        client_secret_file = "oauth-provider.client_secret";
                        scopes = [
                          "read"
                          "write"
                        ];
                        extra_auth_params = {
                          access_type = "offline";
                          prompt = "consent";
                        };
                      };
                      dcr-provider = {
                        type = "oauth_dcr";
                        resource = "https://mcp-upstream.example.com/v1";
                        client_name = "mcp-gateway-check";
                      };
                    };

                    upstreams = {
                      static-svc = {
                        url = "https://static.example.com/mcp";
                        credential = "static-api";
                        protocol = "2026-07-28";
                      };
                      calendar = {
                        url = "https://calendar.example.com/mcp";
                        credential = "oauth-provider";
                        protocol = "auto";
                      };
                      dcr-svc = {
                        url = "https://mcp-upstream.example.com/v1";
                        credential = "dcr-provider";
                        protocol = "auto";
                      };
                      public-docs = {
                        url = "https://docs.example.com/mcp";
                        protocol = "2025-11-25";
                        extra_header_files = {
                          X-Docs-Token = "docs-header.secret";
                        };
                      };
                    };

                    clients = {
                      assistant = {
                        client_secret_file = "assistant.secret";
                        redirect_uris = [ "https://client.example.com/oauth/callback" ];
                        revocation_epoch = 0;
                      };
                    };

                    endpoints = {
                      default = {
                        path = "/mcp";
                        upstreams = [
                          "calendar"
                          "static-svc"
                          "public-docs"
                        ];
                        clients = [ "assistant" ];
                        allow_legacy_2025 = true;
                        max_concurrent_subscriptions = 16;
                        max_subscriptions_per_caller = 4;
                      };
                    };
                  };
                };
              }
            ];
          };
          failedAssertions = map (a: a.message) (nixpkgs.lib.filter (a: !a.assertion) eval.config.assertions);
          configToml = eval.config.environment.etc."mcp-gateway/config.toml".source;
          evalWithBad =
            override:
            (nixpkgs.lib.nixosSystem {
              inherit system;
              modules = [
                self.nixosModules.default
                {
                  system.stateVersion = "26.11";
                  boot.loader.grub.enable = false;
                  fileSystems."/" = {
                    device = "/dev/null";
                    fsType = "ext4";
                  };
                  services.mcp-gateway = override;
                }
              ];
            }).config.assertions;
          hasFailedAssertion = override: nixpkgs.lib.any (a: !a.assertion) (evalWithBad override);
        in
        assert nixpkgs.lib.assertMsg (failedAssertions == [ ]) (
          "NixOS module assertions failed:\n" + nixpkgs.lib.concatStringsSep "\n" failedAssertions
        );
        assert nixpkgs.lib.assertMsg (
          eval.config.systemd.services.mcp-gateway.serviceConfig.TimeoutStopSec == 30
        ) "systemd TimeoutStopSec must be 30";
        assert nixpkgs.lib.assertMsg (hasFailedAssertion {
          enable = true;
          stateDir = "/var/lib/mcp-gateway/../escape";
        }) "stateDir containing '..' must fail assertion";
        assert nixpkgs.lib.assertMsg (hasFailedAssertion {
          enable = true;
          settings.storage.dir = "/var/lib/mcp-gateway/..";
        }) "settings.storage.dir ending with '/..' must fail assertion";
        assert nixpkgs.lib.assertMsg (hasFailedAssertion {
          enable = true;
          credentials."bad:name" = "/run/secrets/mcp-gateway/a";
        }) "LoadCredential name containing ':' must fail assertion";
        assert nixpkgs.lib.assertMsg (hasFailedAssertion {
          enable = true;
          credentials."bad name" = "/run/secrets/mcp-gateway/a";
        }) "LoadCredential name containing whitespace must fail assertion";
        pkgs.runCommand "mcp-gateway-nixos-module-check" { } ''
          ${nixpkgs.lib.getExe self.packages.${system}.default} check --config ${configToml} --offline
          mkdir -p "$out"
          cp ${configToml} "$out/config.toml"
        '';
    in
    {
      overlays.default = final: _prev: {
        mcp-gateway = self.packages.${final.stdenv.hostPlatform.system}.default;
      };

      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          pkg = mkPackage pkgs;
        in
        {
          mcp-gateway = pkg;
          default = pkg;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.clippy
              pkgs.rustfmt
            ]
            ++ pkgs.lib.optionals (pkgs ? nixfmt) [ pkgs.nixfmt ];
          };
        }
      );

      nixosModules = {
        mcp-gateway = import ./nix/module.nix;
        default =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/module.nix ];
            services.mcp-gateway.package =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          };
      };

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          package = self.packages.${system}.default;
          nixos-module = mkNixosModuleCheck system;
          fmt = mkFmtCheck pkgs;
          lint = mkLintCheck pkgs;
        }
      );
    };
}
