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
  isAbsRuntimePath = p: builtins.isString p && lib.hasPrefix "/" p && !(isStorePath p);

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
  serverCfg = attrsOr (cfg.settings.server or null);
  storageCfg = attrsOr (cfg.settings.storage or null);
  uiCfg = attrsOr (cfg.settings.ui or null);
  mcpCfg = attrsOr (cfg.settings.mcp or null);

  allowUnauth = (uiCfg.allow_unauthenticated or false) == true;
  uiPublicBaseUrl = uiCfg.public_base_url or null;
  mcpPublicBaseUrl = mcpCfg.public_base_url or null;

  isLoopbackHttpUrl =
    u:
    builtins.isString u
    && (builtins.match "http://(127\\.0\\.0\\.1|\\[::1])(:[0-9]+)?(/.*)?" (lib.toLower u) != null);

  isLoopbackListen =
    addr:
    builtins.isString addr
    && (builtins.match "(127\\.[0-9]+\\.[0-9]+\\.[0-9]+|\\[::1]):[0-9]+" addr != null);

  stripTrailingDots =
    s: if lib.hasSuffix "." s then stripTrailingDots (lib.removeSuffix "." s) else s;

  urlHostLower =
    u:
    if builtins.isString u then
      let
        lower = lib.toLower u;
        m = builtins.match "https?://(\\[[^]]+]|[^:/]+)(:[0-9]+)?(/.*)?" lower;
      in
      if m == null then null else stripTrailingDots (builtins.head m)
    else
      null;

  uiHost = urlHostLower uiPublicBaseUrl;
  mcpHost = urlHostLower mcpPublicBaseUrl;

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

  keyFile = storageCfg.key_file or null;
  credPaths = cfg.credentials // cfg.encryptedCredentials;
  resolvedKeyFile =
    if
      builtins.isString keyFile && !(lib.hasPrefix "/" keyFile) && builtins.hasAttr keyFile credPaths
    then
      credPaths.${keyFile}
    else
      keyFile;

  mcpListen = serverCfg.mcp_listen or "127.0.0.1:8080";
  uiListen = serverCfg.ui_listen or "127.0.0.1:8092";
  proxyListen = serverCfg.proxy_listen or null;

  extractPort =
    addr:
    let
      m = if builtins.isString addr then builtins.match ".*:([0-9]+)" addr else null;
    in
    if m == null then null else lib.toIntBase10 (builtins.head m);

  mcpPort = extractPort mcpListen;
  proxyPort = extractPort proxyListen;

  rawConfigFile = settingsFormat.generate "mcp-gateway-raw.toml" cfg.settings;
  configFile =
    if pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform then
      pkgs.runCommand "mcp-gateway.toml" { } ''
        ${lib.getExe cfg.package} check --config ${rawConfigFile} --offline
        cp ${rawConfigFile} "$out"
      ''
    else
      rawConfigFile;

  secretFileAssertions =
    lib.mapAttrsToList (n: p: assertNotStore "services.mcp-gateway.credentials.${n}" p) cfg.credentials
    ++ lib.mapAttrsToList (
      n: p: assertNotStore "services.mcp-gateway.encryptedCredentials.${n}" p
    ) cfg.encryptedCredentials
    ++ [
      (assertNotStore "services.mcp-gateway.settings.storage.key_file" keyFile)
      (assertNotStore "services.mcp-gateway.settings.ui.operator_token_file" (
        uiCfg.operator_token_file or null
      ))
      (assertNotStore "services.mcp-gateway.settings.mcp.signing_key_file" (
        mcpCfg.signing_key_file or null
      ))
      (assertNotStore "services.mcp-gateway.settings.mcp.approve_token_file" (
        mcpCfg.approve_token_file or null
      ))
    ]
    ++ lib.mapAttrsToList (
      n: c:
      assertNotStore "services.mcp-gateway.settings.clients.${n}.token_file" (
        (attrsOr c).token_file or null
      )
    ) (attrsOr (cfg.settings.clients or null))
    ++ lib.mapAttrsToList (
      n: c:
      assertNotStore "services.mcp-gateway.settings.mcp.clients.${n}.client_secret_file" (
        (attrsOr c).client_secret_file or null
      )
    ) (attrsOr (mcpCfg.clients or null))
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
    openFirewall =
      opt t.bool false
        "Whether to open the MCP listener port (and optional proxy listener port) in the firewall; never opens ui_listen.";
    settings =
      opt settingsFormat.type { }
        "Freeform TOML configuration written to /etc/mcp-gateway/config.toml.";
  };

  config = lib.mkIf cfg.enable {
    services.mcp-gateway.settings.storage.dir = lib.mkDefault "${cfg.stateDir}/vault";

    assertions = [
      (assertThat (isAbsRuntimePath cfg.stateDir) "services.mcp-gateway.stateDir must be an absolute runtime path outside /nix/store")
      (assertThat (isAbsRuntimePath storageDir) "services.mcp-gateway.settings.storage.dir must be an absolute runtime path outside /nix/store")
      (assertThat (
        cfg.uid == null || cfg.user == "mcp-gateway"
      ) "services.mcp-gateway.uid only applies when user is \"mcp-gateway\"")
      (assertThat (
        cfg.gid == null || cfg.group == "mcp-gateway"
      ) "services.mcp-gateway.gid only applies when group is \"mcp-gateway\"")
      (assertThat (
        resolvedKeyFile == null || !(isInsideDir storageDir resolvedKeyFile)
      ) "services.mcp-gateway.settings.storage.key_file must not be located inside settings.storage.dir")
      (assertThat (
        !cfg.openFirewall || mcpPort != null
      ) "services.mcp-gateway.openFirewall requires settings.server.mcp_listen to end with :<port>")
      (assertThat (!cfg.openFirewall || proxyListen == null || proxyPort != null)
        "services.mcp-gateway.openFirewall requires settings.server.proxy_listen to end with :<port> when set"
      )
      (assertThat (!allowUnauth || isLoopbackHttpUrl uiPublicBaseUrl)
        "services.mcp-gateway.settings.ui.allow_unauthenticated requires settings.ui.public_base_url to start with http://127.0.0.1 or http://[::1]"
      )
      (assertThat (!allowUnauth || isLoopbackListen uiListen)
        "services.mcp-gateway.settings.ui.allow_unauthenticated requires settings.server.ui_listen to bind a loopback address"
      )
      (assertThat (uiHost == null || mcpHost == null || uiHost != mcpHost)
        "services.mcp-gateway.settings.ui.public_base_url and settings.mcp.public_base_url must not share the same hostname (cookie scope isolation)"
      )
    ]
    ++ secretFileAssertions;

    environment.systemPackages = [ cfg.package ];
    environment.etc."mcp-gateway/config.toml".source = configFile;
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall (
      [ mcpPort ] ++ lib.optional (proxyPort != null) proxyPort
    );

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

    systemd.tmpfiles.rules = map (d: "d ${d} 0700 ${cfg.user} ${cfg.group} -") (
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
        # Core security hardening (not mkDefault so overrides require explicit intent).
        MemorySwapMax = 0;
        LimitCORE = 0;
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        SystemCallArchitectures = "native";
      }
      // lib.mapAttrs (_: lib.mkDefault) {
        ProtectProc = "invisible";
        ProcSubset = "pid";
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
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
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
      };
    };
  };
}
