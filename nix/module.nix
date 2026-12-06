{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.mcp-gateway;
  t = lib.types;
  opt =
    type: default: description:
    lib.mkOption { inherit type default description; };
  assertThat = assertion: message: { inherit assertion message; };
  settingsFormat = pkgs.formats.toml { };

  isStorePath =
    p:
    builtins.isPath p
    || (
      builtins.isString p
      && (
        lib.hasPrefix "/nix/store/" p || lib.hasPrefix "${builtins.storeDir}/" p || builtins.hasContext p
      )
    );

  # Strict runtime directory path check: absolute, outside /nix/store, no `..` path
  # segments, and restricted to safe path characters (no whitespace, newlines, quotes,
  # backslashes, or control chars).
  isSafeRuntimePath =
    p:
    builtins.isString p
    && !(isStorePath p)
    && !(lib.hasInfix "/.." p)
    && !(lib.hasSuffix "/.." p)
    && p != ".."
    && builtins.match "/[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*" p != null;

  # Systemd LoadCredential=ID:PATH forbids ':', '/', '..', and whitespace in credential IDs.
  isSafeCredentialName =
    n:
    builtins.isString n
    && n != ""
    && n != "."
    && n != ".."
    && !(lib.hasInfix ":" n)
    && !(lib.hasInfix "/" n)
    && builtins.match "[^ \t\r\n]+" n != null;

  normAbsPath =
    p:
    let
      resolved = lib.foldl' (
        acc: s: if s == ".." then (if acc == [ ] then [ ] else lib.init acc) else acc ++ [ s ]
      ) [ ] (lib.filter (s: s != "" && s != ".") (lib.splitString "/" p));
    in
    "/" + lib.concatStringsSep "/" resolved;

  isInsideDir =
    dir: path:
    builtins.isString dir
    && builtins.isString path
    && lib.hasPrefix "/" dir
    && lib.hasPrefix "/" path
    && (
      let
        d = normAbsPath dir;
        p = normAbsPath path;
      in
      d == "/" || p == d || lib.hasPrefix "${d}/" p
    );

  assertNotStore =
    name: val:
    assertThat (
      val == null || !(isStorePath val)
    ) "${name} must not point to /nix/store or a Nix path literal";

  attrsOr = x: if builtins.isAttrs x then x else { };
  storageCfg = attrsOr (cfg.settings.storage or null);
  uiCfg = attrsOr (cfg.settings.ui or null);
  mcpCfg = attrsOr (cfg.settings.mcp or null);

  storageDir = storageCfg.dir or "${cfg.stateDir}/vault";
  stateDirNorm = normAbsPath cfg.stateDir;
  storageDirNorm = normAbsPath storageDir;
  isUnderVarLib = p: lib.hasPrefix "/var/lib/" p && p != "/var/lib";
  stateDirs = lib.unique (
    lib.concatMap (p: lib.optional (isUnderVarLib p) (lib.removePrefix "/var/lib/" p)) [
      stateDirNorm
      storageDirNorm
    ]
  );
  needsTmpfilesOrder = !(isUnderVarLib stateDirNorm && isUnderVarLib storageDirNorm);

  # Inspect canonical `vault_key_file` (falling back to the serde compat alias `key_file`
  # only for safety assertions; this module never emits `key_file`).
  vaultKeyFile = storageCfg.vault_key_file or (storageCfg.key_file or null);
  credPaths = cfg.credentials // cfg.encryptedCredentials;
  resolvedVaultKeyFile =
    if
      builtins.isString vaultKeyFile
      && !(lib.hasPrefix "/" vaultKeyFile)
      && builtins.hasAttr vaultKeyFile credPaths
    then
      credPaths.${vaultKeyFile}
    else
      vaultKeyFile;

  # Single source of truth for offline schema, cross-reference, host-separation,
  # plaintext extra_headers, /nix/store/ secret-path, and M-5 stream-budget checks.
  rawConfigFile = settingsFormat.generate "mcp-gateway-raw.toml" cfg.settings;
  configFile =
    if pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform then
      pkgs.runCommand "mcp-gateway.toml" { } ''
        ${lib.getExe cfg.package} check --config ${rawConfigFile} --offline
        cp ${rawConfigFile} "$out"
      ''
    else
      rawConfigFile;

  credentialNameAssertions =
    lib.mapAttrsToList (
      n: _:
      assertThat (isSafeCredentialName n) "services.mcp-gateway.credentials.${n}: credential name must be non-empty and must not contain ':', '/', '..', or whitespace"
    ) cfg.credentials
    ++ lib.mapAttrsToList (
      n: _:
      assertThat (isSafeCredentialName n) "services.mcp-gateway.encryptedCredentials.${n}: credential name must be non-empty and must not contain ':', '/', '..', or whitespace"
    ) cfg.encryptedCredentials;

  secretFileAssertions =
    lib.mapAttrsToList (n: p: assertNotStore "services.mcp-gateway.credentials.${n}" p) cfg.credentials
    ++ lib.mapAttrsToList (
      n: p: assertNotStore "services.mcp-gateway.encryptedCredentials.${n}" p
    ) cfg.encryptedCredentials
    ++ [
      (assertNotStore "services.mcp-gateway.settings.storage.vault_key_file" vaultKeyFile)
      (assertNotStore "services.mcp-gateway.settings.ui.operator_token_file" (
        uiCfg.operator_token_file or null
      ))
      (assertNotStore "services.mcp-gateway.settings.mcp.signing_key_file" (
        mcpCfg.signing_key_file or null
      ))
      (assertNotStore "services.mcp-gateway.settings.mcp.previous_signing_key_file" (
        mcpCfg.previous_signing_key_file or null
      ))
    ]
    ++ lib.mapAttrsToList (
      n: c:
      assertNotStore "services.mcp-gateway.settings.clients.${n}.client_secret_file" (
        (attrsOr c).client_secret_file or null
      )
    ) (attrsOr (cfg.settings.clients or null))
    ++ lib.concatLists (
      lib.mapAttrsToList (
        n: c:
        let
          sc = attrsOr c;
        in
        [
          (assertNotStore "services.mcp-gateway.settings.credentials.${n}.token_file" (sc.token_file or null))
          (assertNotStore "services.mcp-gateway.settings.credentials.${n}.client_secret_file" (
            sc.client_secret_file or null
          ))
        ]
      ) (attrsOr (cfg.settings.credentials or null))
    )
    ++ lib.concatLists (
      lib.mapAttrsToList (
        u: up:
        let
          hdrFiles = attrsOr ((attrsOr up).extra_header_files or null);
        in
        lib.mapAttrsToList (
          h: p: assertNotStore "services.mcp-gateway.settings.upstreams.${u}.extra_header_files.${h}" p
        ) hdrFiles
      ) (attrsOr (cfg.settings.upstreams or null))
    );
in
{
  options.services.mcp-gateway = {
    enable = lib.mkEnableOption "MCP Gateway daemon with OAuth 2.1 AS, MCP mux, and upstream token vault";
    package = lib.mkOption {
      type = t.package;
      default = pkgs.mcp-gateway or (throw "services.mcp-gateway.package must be set");
      defaultText = lib.literalExpression "pkgs.mcp-gateway";
      description = "The mcp-gateway package to run.";
    };
    user = opt t.str "mcp-gateway" "System user running mcp-gateway.";
    group = opt t.str "mcp-gateway" "System group running mcp-gateway.";
    uid = opt (t.nullOr t.int) null "Optional fixed UID for the default mcp-gateway user.";
    gid = opt (t.nullOr t.int) null "Optional fixed GID for the default mcp-gateway group.";
    stateDir = opt t.str "/var/lib/mcp-gateway" "Persistent state directory (mode 0700).";
    credentials =
      opt (t.attrsOf t.path) { }
        "Credential name to host path map passed via systemd LoadCredential=.";
    encryptedCredentials =
      opt (t.attrsOf t.path) { }
        "Credential name to host path map passed via systemd LoadCredentialEncrypted=.";
    settings =
      opt settingsFormat.type { }
        "Flat MCP-only TOML configuration written to /etc/mcp-gateway/config.toml (validated at build time by `mcp-gateway check --offline`).";
  };

  config = lib.mkIf cfg.enable {
    services.mcp-gateway.settings.storage.dir = lib.mkDefault "${cfg.stateDir}/vault";

    assertions = [
      (assertThat (isSafeRuntimePath cfg.stateDir) "services.mcp-gateway.stateDir must be an absolute runtime path outside /nix/store with no '..' segments and only safe path characters (no whitespace, newlines, or control characters)")
      (assertThat (isSafeRuntimePath storageDir) "services.mcp-gateway.settings.storage.dir must be an absolute runtime path outside /nix/store with no '..' segments and only safe path characters (no whitespace, newlines, or control characters)")
      (assertThat (
        cfg.uid == null || cfg.user == "mcp-gateway"
      ) "services.mcp-gateway.uid only applies when user is \"mcp-gateway\"")
      (assertThat (
        cfg.gid == null || cfg.group == "mcp-gateway"
      ) "services.mcp-gateway.gid only applies when group is \"mcp-gateway\"")
      (assertThat (resolvedVaultKeyFile == null || !(isInsideDir storageDir resolvedVaultKeyFile))
        "services.mcp-gateway.settings.storage.vault_key_file must not be located inside settings.storage.dir"
      )
    ]
    ++ credentialNameAssertions
    ++ secretFileAssertions;

    environment.systemPackages = [ cfg.package ];
    environment.etc."mcp-gateway/config.toml".source = configFile;

    users.users = lib.optionalAttrs (cfg.user == "mcp-gateway") {
      mcp-gateway = {
        isSystemUser = true;
        group = cfg.group;
        home = cfg.stateDir;
      }
      // lib.optionalAttrs (cfg.uid != null) { inherit (cfg) uid; };
    };
    users.groups = lib.optionalAttrs (cfg.group == "mcp-gateway") {
      mcp-gateway = lib.optionalAttrs (cfg.gid != null) { inherit (cfg) gid; };
    };

    systemd.tmpfiles.rules = map (d: "d \"${d}\" 0700 ${cfg.user} ${cfg.group} -") (
      lib.unique [
        cfg.stateDir
        storageDir
      ]
    );

    systemd.services.mcp-gateway = {
      description = "MCP Gateway daemon";
      wantedBy = [ "multi-user.target" ];
      after = [
        "network-online.target"
      ]
      ++ lib.optional needsTmpfilesOrder "systemd-tmpfiles-setup.service";
      wants = [
        "network-online.target"
      ]
      ++ lib.optional needsTmpfilesOrder "systemd-tmpfiles-setup.service";
      restartTriggers = [ configFile ];

      serviceConfig = {
        Type = "exec";
        ExecStart = "${lib.getExe cfg.package} serve --config /etc/mcp-gateway/config.toml";
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = lib.mkIf (stateDirs != [ ]) (lib.concatStringsSep " " stateDirs);
        StateDirectoryMode = lib.mkIf (stateDirs != [ ]) "0700";
        LoadCredential = lib.mkIf (cfg.credentials != { }) (
          lib.mapAttrsToList (n: p: "${n}:${p}") cfg.credentials
        );
        LoadCredentialEncrypted = lib.mkIf (cfg.encryptedCredentials != { }) (
          lib.mapAttrsToList (n: p: "${n}:${p}") cfg.encryptedCredentials
        );
        ReadWritePaths = [ "-${storageDir}" ];
        UMask = "0077";
        Restart = "on-failure";
        RestartSec = 3;
        TimeoutStopSec = 30;
        # Core security hardening (not mkDefault so overrides require explicit intent).
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        PrivateUsers = true;
        RemoveIPC = true;
        NoNewPrivileges = true;
        RestrictNamespaces = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        LimitNOFILE = 65536;
        MemorySwapMax = 0;
        LimitCORE = 0;
      }
      // lib.mapAttrs (_: lib.mkDefault) {
        ProtectProc = "invisible";
        ProcSubset = "pid";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictRealtime = true;
      };
    };
  };
}
