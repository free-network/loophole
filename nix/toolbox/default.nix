# Nix FHS toolbox for agent tool sandboxes.
#
# Build: scripts/build-toolbox.sh   (or: nix-build nix/toolbox -o nix/toolbox/result)
# Output:
#   $out/rootfs         -> buildFHSEnv rootfs (passwd/group/usr/lib/etc + tool closures)
#   $out/manifest.json  -> paths/hashes/versions consumed by the workbench SandboxRunner
#
# The stock buildFHSEnv *wrapper* is NOT used as a sandbox: it auto-binds host root
# directories (/home, /etc, ...). The workbench mounts only $out/rootfs read-only under
# its own bwrap invocation. freenet/fdev are the pinned static-pie binaries; override
# them with `--arg freenetBin /path --arg fdevBin /path` on other machines.
{ pkgs ? import <nixpkgs> { }
, freenetBin ? /home/maciej/.local/bin/freenet
, fdevBin ? /home/maciej/.local/bin/fdev
}:

let
  inherit (pkgs) lib;

  freenet = pkgs.runCommand "freenet-1.0.0-pinned" { } ''
    mkdir -p $out/bin
    install -m 0755 ${freenetBin} $out/bin/freenet
    sha256sum $out/bin/freenet | cut -d' ' -f1 > $out/sha256
  '';
  fdev = pkgs.runCommand "fdev-pinned" { } ''
    mkdir -p $out/bin
    install -m 0755 ${fdevBin} $out/bin/fdev
    sha256sum $out/bin/fdev | cut -d' ' -f1 > $out/sha256
  '';

  # fdev is preconfigured for the testnet gateway through WS_API_PORT (set by the
  # SandboxRunner env). fdev-lab is the plain gateway wrapper; fdev-node <i> reads
  # the per-run /workspace/testnet.json to select a node. Never 7509.
  fdev-lab = pkgs.writeShellScriptBin "fdev-lab" ''
    set -euo pipefail
    if [ -z "''${WS_API_PORT:-}" ]; then
      echo "fdev-lab: WS_API_PORT is not set" >&2
      exit 2
    fi
    exec fdev "$@"
  '';
  fdev-node = pkgs.writeShellScriptBin "fdev-node" ''
    set -euo pipefail
    n="''${1:-0}"; shift || true
    port=$(jq -r ".nodes[$n].ws_port // empty" /workspace/testnet.json 2>/dev/null || true)
    if [ -z "$port" ]; then
      echo "fdev-node: no node $n in /workspace/testnet.json" >&2
      exit 2
    fi
    export WS_API_PORT="$port"
    exec fdev "$@"
  '';

  # sandbox-entry: started as the bwrap PID 1. Starts the testnet relay forwarders
  # (same ports on sandbox loopback -> Unix sockets -> host LabRelay) and the egress
  # proxy hop (local TCP -> Unix socket -> host WebEgressProxy), then execs the tool.
  sandbox-entry = pkgs.writeShellScriptBin "sandbox-entry" ''
    set -euo pipefail
    if [ -f /workspace/testnet.json ] && [ -d /run/loophole/relay ]; then
      # Do NOT use process substitution (`mapfile < <(...)`) here: non-nix sandboxes do
      # not mount /proc (Docker seccomp-only path), so /dev/fd -> /proc/self/fd is a
      # dangling symlink and bash cannot open /dev/fd/63. A here-string needs no
      # /dev/fd and works with or without /proc.
      ports=()
      while IFS= read -r p; do
        ports+=("$p")
      done <<< "$(jq -r '.nodes[].ws_port' /workspace/testnet.json 2>/dev/null || true)"
      i=0
      for p in "''${ports[@]:-}"; do
        [ -n "$p" ] || { i=$((i+1)); continue; }
        sock="/run/loophole/relay/node-$i.sock"
        if [ -S "$sock" ]; then
          socat "TCP-LISTEN:$p,bind=127.0.0.1,fork,reuseaddr" "UNIX-CONNECT:$sock" >/dev/null 2>&1 &
        fi
        i=$((i+1))
      done
    fi
    if [ -S /run/loophole/egress.sock ] && [ -n "''${LOOPHOLE_EGRESS_PORT:-}" ]; then
      socat "TCP-LISTEN:''${LOOPHOLE_EGRESS_PORT},bind=127.0.0.1,fork,reuseaddr" "UNIX-CONNECT:/run/loophole/egress.sock" >/dev/null 2>&1 &
    fi
    sleep 0.2
    exec "$@"
  '';

  toolboxPkgs = p: with p; [
    bashInteractive
    coreutils
    socat
    curl
    wget
    jq
    openssl
    cacert
    python3
    nodejs
    git
    ripgrep
    file
    binutils
    xxd
    wasm-tools
    wabt
    binaryen
    nix
    gnugrep
    gnused
    gawk
    findutils
    procps
    iproute2
    netcat-openbsd
    util-linux
    freenet
    fdev
    fdev-lab
    fdev-node
    sandbox-entry
  ];

  fhs = pkgs.buildFHSEnv {
    name = "loophole-toolbox";
    targetPkgs = toolboxPkgs;
    runScript = "bash";
  };

  manifest = pkgs.writeText "loophole-toolbox-manifest.json" (builtins.toJSON {
    name = "loophole-toolbox";
    version = "1";
    nixpkgs = "${pkgs.path}";
    freenet_sha256 = builtins.readFile "${freenet}/sha256";
    fdev_sha256 = builtins.readFile "${fdev}/sha256";
    freenet = "/usr/bin/freenet";
    fdev = "/usr/bin/fdev";
    nix = "/usr/bin/nix";
    socat = "/usr/bin/socat";
    entries = [ "bash" "coreutils" "socat" "curl" "wget" "jq" "openssl" "cacert" "python3" "nodejs" "git" "ripgrep" "file" "binutils" "xxd" "wasm-tools" "wabt" "binaryen" "nix" "gnugrep" "gnused" "gawk" "findutils" "procps" "iproute2" "netcat-openbsd" "util-linux" "freenet" "fdev" "fdev-lab" "fdev-node" "sandbox-entry" ];
  });
in
pkgs.runCommand "loophole-toolbox" { } ''
  mkdir -p $out
  ln -s ${fhs.passthru.fhsenv} $out/rootfs
  cp ${manifest} $out/manifest.json
''
