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

      mkPackage =
        pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "mcp-gateway";
          version = workspaceVersion;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./crates
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          nativeBuildInputs = [
            pkgs.pkg-config
            pkgs.cmake
          ];
          buildInputs = pkgs.lib.optional (pkgs ? aws-lc) pkgs.aws-lc;
          cargoBuildFlags = [
            "-p"
            "mcp-gateway"
          ];
          cargoTestFlags = [ "--workspace" ];
          # reqwest 0.13 uses rustls-platform-verifier, which requires a CA bundle even when
          # tests only talk to loopback HTTP; the Nix build sandbox has no /etc/ssl/certs.
          preCheck = ''
            export SSL_CERT_FILE="${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
          '';

          meta = with pkgs.lib; {
            description = "Single-binary Rust MCP gateway with OAuth 2.1 AS, MCP 2026-07-28 mux, and upstream token vault";
            license = licenses.mit;
            mainProgram = "mcp-gateway";
          };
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
                    "mcp_approve.token" = "/run/secrets/mcp-gateway/mcp_approve.token";
                    "mcp_client.secret" = "/run/secrets/mcp-gateway/mcp_client.secret";
                    "proxy_client.token" = "/run/secrets/mcp-gateway/proxy_client.token";
                    "static-api.token" = "/run/secrets/mcp-gateway/static-api.token";
                    "oauth-provider.client_secret" = "/run/secrets/mcp-gateway/oauth-provider.client_secret";
                  };

                  settings = {
                    server = {
                      mcp_listen = "127.0.0.1:8080";
                      ui_listen = "127.0.0.1:8092";
                      proxy_listen = "127.0.0.1:8090";
                      refresh_margin_secs = 300;
                      pending_auth_ttl_secs = 600;
                      connect_timeout_secs = 10;
                      max_concurrent_requests = 256;
                    };

                    storage = {
                      key_file = "storage.key";
                    };

                    ui = {
                      public_base_url = "https://admin.example.com";
                      title = "Example MCP Gateway";
                      operator_token_file = "operator.token";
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

                    routes = {
                      "/static" = {
                        credential = "static-api";
                        upstream = "https://static.example.com/mcp";
                      };
                      "/oauth/calendar" = {
                        credential = "oauth-provider";
                        upstream = "https://calendar.example.com/mcp";
                      };
                      "/dcr" = {
                        credential = "dcr-provider";
                        upstream = "https://mcp-upstream.example.com/v1";
                      };
                    };

                    clients = {
                      legacy = {
                        token_file = "proxy_client.token";
                        routes = [ "/static" ];
                      };
                    };

                    mcp = {
                      public_base_url = "https://mcp.example.com";
                      signing_key_file = "mcp_signing.key";
                      approve_token_file = "mcp_approve.token";
                      access_token_ttl_secs = 3600;
                      refresh_token_ttl_secs = 2592000;

                      clients = {
                        example = {
                          client_id = "my-mcp-client";
                          client_secret_file = "mcp_client.secret";
                          redirect_uri_prefixes = [ "https://client.example.com/oauth/callback" ];
                        };
                      };

                      endpoints = {
                        default = {
                          path = "/mcp";
                          clients = [ "example" ];
                          upstreams = {
                            calendar = "/oauth/calendar";
                            static = "/static";
                          };
                        };
                      };
                    };
                  };
                };
              }
            ];
          };
          failedAssertions = map (a: a.message) (nixpkgs.lib.filter (a: !a.assertion) eval.config.assertions);
          configToml = eval.config.environment.etc."mcp-gateway/config.toml".source;
        in
        assert nixpkgs.lib.assertMsg (failedAssertions == [ ]) (
          "NixOS module assertions failed:\n" + nixpkgs.lib.concatStringsSep "\n" failedAssertions
        );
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
              pkgs.pkg-config
              pkgs.cmake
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

      checks = forAllSystems (system: {
        package = self.packages.${system}.default;
        nixos-module = mkNixosModuleCheck system;
      });
    };
}
