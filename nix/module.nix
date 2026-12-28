# NixOS module for the Freenet Loophole workbench (`services.loophole`).
#
# Import it from the flake:
#
#   {
#     inputs.freenet-loophole.url = "path:/path/to/freenet-loophole";
#     # ...
#     modules = [
#       inputs.freenet-loophole.nixosModules.default
#       { services.loophole.enable = true; }
#     ];
#   }
#
# or (non-flake) copy this tree and `imports = [ /path/to/freenet-loophole/nix/module.nix ];`.
#
# The unit is a plain systemd service running as an unprivileged system user.
# Deliberately NO hardening options are set: agent tool calls run under
# bubblewrap with `--unshare-all`, which needs unprivileged user namespaces, and
# the sandbox bind-mounts the real `/nix` (including the Nix daemon socket) when
# agents run nix. `PrivateUsers=`, `ProtectSystem=strict`,
# `RestrictNamespaces=` and friends would break that; see docs/NIX.md.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.loophole;

  # A path, a path string, or a package whose outPath is the directory/binary.
  pathLike = lib.types.either lib.types.package (lib.types.either lib.types.path lib.types.str);
  binLike = lib.types.either lib.types.path lib.types.str;

  # `StateDirectory=` is relative to /var/lib; only auto-manage dirs there.
  useStateDirectory = lib.hasPrefix "/var/lib/" cfg.dataDir;
  stateDirRel = lib.removePrefix "/var/lib/" cfg.dataDir;

  workDir = if cfg.workingDir != null then cfg.workingDir else cfg.dataDir;

  serveArgs =
    [
      "serve"
      "--data-dir"
      cfg.dataDir
      "--addr"
      "${cfg.address}:${toString cfg.port}"
    ]
    ++ lib.optionals cfg.testnet [
      "--testnet"
      "--gateways"
      (toString cfg.gateways)
      "--peers"
      (toString cfg.peers)
    ]
    ++ cfg.extraArgs;

  # Option-managed env wins over `environment` so address/port/dataDir stay in
  # sync with the unit (and StateDirectory / ExecStart).
  computedEnv = {
    LOOPHOLE_DATA_DIR = cfg.dataDir;
    LOOPHOLE_ADDR = "${cfg.address}:${toString cfg.port}";
    # The sandbox runner prefers BWRAP_BIN over PATH lookup; keep it pinned.
    BWRAP_BIN = lib.getExe pkgs.bubblewrap;
  }
  // lib.optionalAttrs (cfg.chromiumBinary != null) {
    LOOPHOLE_CHROMIUM_BIN = toString cfg.chromiumBinary;
  }
  // lib.optionalAttrs (cfg.freenetBinary != null) {
    FREENET_BIN = toString cfg.freenetBinary;
  }
  // lib.optionalAttrs (cfg.fdevBinary != null) {
    FDEV_BIN = toString cfg.fdevBinary;
  }
  // lib.optionalAttrs (cfg.subnetBin != null) {
    SUBNET_BIN = toString cfg.subnetBin;
  }
  // lib.optionalAttrs (cfg.toolboxDir != null) {
    LOOPHOLE_TOOLBOX = toString cfg.toolboxDir;
  }
  // lib.optionalAttrs (cfg.freenetSrcDir != null) {
    LOOPHOLE_FREENET_SRC = toString cfg.freenetSrcDir;
  }
  // lib.optionalAttrs (cfg.promptsDir != null) {
    LOOPHOLE_PROMPTS_DIR = toString cfg.promptsDir;
  }
  // lib.optionalAttrs (cfg.skillsDir != null) {
    LOOPHOLE_SKILLS_DIR = toString cfg.skillsDir;
  }
  // lib.optionalAttrs (cfg.assetsDir != null) {
    LOOPHOLE_ASSETS_DIR = toString cfg.assetsDir;
  };

  env = cfg.environment // computedEnv;

  # Tools the workbench shells out to directly (bwrap, node vectors, git for
  # Freenet source info, jq/curl/socat used by diagnostics/scripts). The
  # toolbox itself supplies the in-sandbox toolset.
  servicePath = [
    cfg.package
    pkgs.bubblewrap
    pkgs.socat
    pkgs.jq
    pkgs.curl
    pkgs.git
    pkgs.nodejs
    pkgs.coreutils
    pkgs.bash
    pkgs.gnugrep
    pkgs.gnused
  ]
  ++ cfg.extraPackages;
in
{
  options.services.loophole = {
    enable = lib.mkEnableOption "Freenet Loophole workbench";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = ''
        The `freenet-loophole` package providing `bin/freenet-loophole` (see
        `nix/package.nix`). The default is built with the NixOS pkgs; flake users
        can override it with `inputs.freenet-loophole.packages.${pkgs.system}.default`.
      '';
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "loophole";
      description = ''
        User the service runs as. When left at `loophole`, a system user is
        created automatically; set another existing user to reuse it.
      '';
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "loophole";
      description = ''
        Group the service runs as. A `loophole` system group is created when this
        is the default.
      '';
    };

    dataDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/loophole";
      example = "/var/lib/loophole";
      description = ''
        Workbench data directory (`LOOPHOLE_DATA_DIR`): SQLite database, evidence,
        run workspaces, subnet sidecar state, crate cache and browser profile.
        When this is under `/var/lib/`, systemd creates and owns it via
        `StateDirectory=` (`loophole` or a nested path). Otherwise it must exist
        and be writable by `user` (the unit runs `mkdir -p` before starting).
      '';
    };

    workingDir = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/loophole";
      description = ''
        Working directory of the service process. Defaults to `dataDir`. Note that
        a `.env` file in the working directory is auto-loaded by the binary;
        prefer `envFile` (systemd `EnvironmentFile=`) for secrets.
      '';
    };

    address = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      example = "0.0.0.0";
      description = ''
        Bind address for the HTTP UI/API (`LOOPHOLE_ADDR`, `--addr`). Keep the
        default loopback unless you terminate TLS / authenticate in front of it:
        the workbench API and MCP endpoint are unauthenticated by design for
        local use.
      '';
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 8787;
      description = "TCP port for the HTTP UI/API (`LOOPHOLE_ADDR`).";
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open `port` in the NixOS firewall. Only useful when `address` is not
        loopback; the API has no authentication, so expose it only on trusted
        networks.
      '';
    };

    envFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      example = "/run/secrets/loophole.env";
      description = ''
        systemd `EnvironmentFile=` with runtime settings/secrets, e.g.
        `LOOPHOLE_LLM_API_KEY=...`, `LOOPHOLE_LLM_BASE_URL=...`,
        `LOOPHOLE_LLM_MODEL=...`, `RUST_LOG=...`. Use the `KEY=value` format
        supported by systemd (no `export`); keep it root-readable only (0600) and
        outside the Nix store. Values already in the process environment
        (`environment`) win.
      '';
    };

    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = {
        RUST_LOG = "info,freenet_loophole=debug";
        LOOPHOLE_BROWSER_WIDTH = "1440";
        LOOPHOLE_BROWSER_HEIGHT = "900";
      };
      description = ''
        Extra environment variables for the service. Options (`dataDir`,
        `address`/`port`, binary paths, ...) take precedence over the same keys
        here. Do not put secrets in this option: it is written to the world-
        readable unit file; use `envFile` instead.
      '';
    };

    testnet = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Start the embedded Freenet testnet on boot (`serve --testnet`). Requires a
        `freenet` binary (`freenetBinary`) or one on the service `PATH`.
      '';
    };

    gateways = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 1;
      description = "Gateway nodes for `--testnet --gateways N` (only used with `testnet = true`).";
    };

    peers = lib.mkOption {
      type = lib.types.ints.unsigned;
      default = 2;
      description = "Peer nodes for `--testnet --peers N` (only used with `testnet = true`).";
    };

    chromiumBinary = lib.mkOption {
      type = lib.types.nullOr binLike;
      default = lib.getExe pkgs.chromium;
      defaultText = lib.literalExpression "lib.getExe pkgs.chromium";
      example = "/run/current-system/sw/bin/google-chrome-stable";
      description = ''
        Chromium/Chrome executable for the shared browser (`LOOPHOLE_CHROMIUM_BIN`).
        Defaults to nixpkgs `chromium`; set `null` to auto-detect
        `google-chrome-stable`/`google-chrome`/`chromium`/`chromium-browser` on the
        service `PATH`, or point at a system browser. Set
        `LOOPHOLE_BROWSER_DISABLED=1` in `environment` to disable the feature.
      '';
    };

    freenetBinary = lib.mkOption {
      type = lib.types.nullOr binLike;
      default = null;
      example = "/home/maciej/.local/bin/freenet";
      description = ''
        Pinned `freenet` binary (`FREENET_BIN`), required for testnets and agent
        tool calls. `freenet` is not in nixpkgs; install it and point here, or
        leave `null` to resolve `freenet` from the service `PATH`
        (`extraPackages` or a system profile). Must be readable/executable by
        `user`.
      '';
    };

    fdevBinary = lib.mkOption {
      type = lib.types.nullOr binLike;
      default = null;
      example = "/home/maciej/.local/bin/fdev";
      description = ''
        `fdev` binary (`FDEV_BIN`). Used by the toolbox and agent workflows; not
        in nixpkgs. Defaults to `fdev` on `PATH` when `null`.
      '';
    };

    subnetBin = lib.mkOption {
      type = lib.types.nullOr binLike;
      default = null;
      example = "/run/current-system/sw/bin/subnet";
      description = ''
        The vendored subagent-net `subnet` sidecar binary (`SUBNET_BIN`),
        required for autonomous agent runs. Build it with
        `scripts/build-subnet.sh` (or `nix build .#subnet`) and point here, or
        leave `null`: basic serve and vector runs work, while autonomous runs
        fail closed with a clear missing-binary error.
      '';
    };

    toolboxDir = lib.mkOption {
      type = lib.types.nullOr pathLike;
      default = null;
      example = "/home/maciej/freenet-rev/freenet-loophole/nix/toolbox/result";
      description = ''
        Nix FHS toolbox output directory (`LOOPHOLE_TOOLBOX`), containing
        `rootfs` and `manifest.json`. Built by `scripts/build-toolbox.sh`
        (`nix-build nix/toolbox`) or `pkgs.callPackage ./nix/toolbox { freenetBin =
        ...; fdevBin = ...; }`. Required for agent tool sandboxes; without it the
        sandbox doctor reports the missing toolbox and agent runs fail closed.
      '';
    };

    freenetSrcDir = lib.mkOption {
      type = lib.types.nullOr pathLike;
      default = null;
      example = "/home/maciej/freenet-rev/freenet-core";
      description = ''
        Latest Freenet source reference checkout (`LOOPHOLE_FREENET_SRC`), mounted
        read-only at `/freenet-src` in agent sandboxes. Fetch with
        `scripts/fetch-freenet-source.sh` or point at an existing
        `freenet/freenet-core` checkout. Optional for basic serve; the sandbox
        doctor reports it missing and source-dependent tools fail without it.
      '';
    };

    promptsDir = lib.mkOption {
      type = lib.types.nullOr pathLike;
      default = null;
      description = ''
        Directory with `goals.md`, `planner.md`, `worker.md`, `reverse.md` and
        `retester.md` (`LOOPHOLE_PROMPTS_DIR`). Defaults to the packaged
        `share/loophole/prompts/agent`; set this to use prompts from a checkout.
      '';
    };

    skillsDir = lib.mkOption {
      type = lib.types.nullOr pathLike;
      default = null;
      description = ''
        Skills directory (`LOOPHOLE_SKILLS_DIR`). Defaults to the packaged
        `share/loophole/skills`.
      '';
    };

    assetsDir = lib.mkOption {
      type = lib.types.nullOr pathLike;
      default = null;
      description = ''
        Contract fixtures/assets directory (`LOOPHOLE_ASSETS_DIR`). Defaults to
        the packaged `share/loophole/assets`.
      '';
    };

    extraPackages = lib.mkOption {
      type = lib.types.listOf lib.types.package;
      default = [ ];
      example = lib.literalExpression "[ pkgs.wasm-tools pkgs.binaryen ]";
      description = ''
        Additional packages added to the service `PATH` (e.g. `freenet`/`fdev`
        wrappers, `wasm-tools`, `binaryen`, `wabt` for attack vectors). The Nix
        FHS toolbox already provides its own in-sandbox toolset.
      '';
    };

    extraArgs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "--timeout" "120" ];
      description = ''
        Extra arguments appended verbatim to `freenet-loophole serve`. Do not
        repeat options already managed here (`--data-dir`, `--addr`, `--testnet`,
        `--gateways`, `--peers`).
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = lib.hasPrefix "/" cfg.dataDir;
        message = "services.loophole.dataDir must be an absolute path (got '${cfg.dataDir}').";
      }
      {
        assertion = cfg.gateways >= 1;
        message = "services.loophole.gateways must be at least 1.";
      }
      {
        assertion = (cfg.address != "" && !(lib.hasInfix " " cfg.address));
        message = "services.loophole.address must be a non-empty host/IP without spaces.";
      }
    ];

    warnings = lib.optional
      (cfg.openFirewall && lib.elem cfg.address [ "127.0.0.1" "::1" "localhost" ])
      "services.loophole.openFirewall is enabled but address is loopback; the firewall rule has no effect. The workbench HTTP API/MCP endpoint has no authentication; keep it on loopback unless you add an authenticating proxy.";

    # Auto-provision the default system user/group only; custom names are
    # expected to already exist.
    users.groups = lib.mkIf (cfg.group == "loophole") { loophole = { }; };
    users.users = lib.mkIf (cfg.user == "loophole") {
      loophole = {
        isSystemUser = true;
        group = cfg.group;
        home = cfg.dataDir;
        createHome = false;
        description = "Freenet Loophole service user";
      };
    };

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ cfg.port ];

    systemd.services.loophole = {
      description = "Freenet Loophole security workbench";
      wantedBy = [ "multi-user.target" ];
      after = [ "network.target" ];

      path = servicePath;
      environment = env;

      serviceConfig = {
        Type = "simple";
        ExecStart = "${cfg.package}/bin/freenet-loophole ${lib.escapeShellArgs serveArgs}";
        User = cfg.user;
        Group = cfg.group;
        WorkingDirectory = workDir;
        Restart = "on-failure";
        RestartSec = 3;
        # Testnets spawn many nodes/sockets and browser sessions add FDs.
        LimitNOFILE = 65536;
        # Hardening is intentionally omitted: bwrap --unshare-all needs
        # unprivileged user namespaces and (for agent nix) rw /nix + the daemon
        # socket. See docs/NIX.md "Sandbox / userns prerequisites".
      }
      // lib.optionalAttrs useStateDirectory { StateDirectory = stateDirRel; }
      // lib.optionalAttrs (cfg.envFile != null) { EnvironmentFile = toString cfg.envFile; }
      // lib.optionalAttrs (!useStateDirectory) {
        # Outside /var/lib systemd does not create the state dir; make sure the
        # working/data directory exists (fails early with a clear message if the
        # service user cannot create it).
        ExecStartPre = "${pkgs.coreutils}/bin/mkdir -p -- ${lib.escapeShellArg cfg.dataDir}";
      };
    };
  };
}
