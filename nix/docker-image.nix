# Nix-built Docker image for the freenet-loophole workbench.
#
# Built entirely with nixpkgs' regular `dockerTools` (no Dockerfile): the image
# archive is a reproducible `buildLayeredImage` tarball that includes
#
#   * the `freenet-loophole` package (release binary + embedded web UI, assets,
#     skills and agent prompts),
#   * the vendored `subnet` sidecar (autonomous agent runs),
#   * the pinned Nix FHS toolbox (`LOOPHOLE_TOOLBOX`: bubblewrap rootfs with
#     freenet/fdev/nix/python/node/git/... for agent `sandbox_exec` calls),
#   * the pinned `freenet`/`fdev` binaries, Nix bubblewrap, Node.js/curl/git/
#     jq/socat and Chromium (on the package wrapper PATH) for the workbench.
#
# Build / load / run:
#   nix build .#dockerImage            # -> ./result (gzip Docker archive)
#   docker load -i result              # -> freenet-loophole:latest
#   docker run --rm -p 8787:8787 \
#     --security-opt seccomp=./seccomp/loophole-bwrap.json \
#     -v loophole-data:/data freenet-loophole:latest
#
# The sandbox needs `--security-opt seccomp=seccomp/loophole-bwrap.json`:
# nixpkgs bubblewrap is not setuid and creates unprivileged user namespaces
# (blocked by Docker's default seccomp profile). No --cap-add and no
# --privileged are needed. Normal sandboxes do not mount `/proc`, so no
# `--security-opt systempaths=unconfined` is required; Docker Swarm/CapRover
# can therefore run the sandbox via the seccomp Service Update Override (see
# seccomp/README.md §5). Agent `nix` self-serve is disabled in this image
# (`LOOPHOLE_ALLOW_AGENT_NIX=0`): the container has no Nix daemon/store DB and
# normal sandboxes have no `/proc` (nix needs /proc/self/exe). If you enable it
# (`LOOPHOLE_ALLOW_AGENT_NIX=1` + a Nix daemon mount), allow_nix sandboxes mount
# `/proc` again and you must add `--security-opt systempaths=unconfined` for
# `docker run` (not settable in Swarm). On AppArmor-enabled hosts (typical
# Ubuntu VPS / CapRover) also pass `--security-opt apparmor=unconfined` (Swarm:
# `Privileges.AppArmor.Mode=disabled`).
{ pkgs
, # `freenet-loophole` package (the default one includes Chromium).
  freenet-loophole
, # `subnet` sidecar package (bin/subnet).
  subnet
, # Nix FHS toolbox output (rootfs + manifest.json).
  toolbox
, # Pinned freenet/fdev binaries (nix/freenet.nix).
  freenet
, fdev
, # Entrypoint script installed as /bin/docker-entrypoint.sh.
  entrypointScript ? ../docker-entrypoint.sh
, # Image repo name/tag used inside the archive (`docker load -i result`).
  imageName ? "freenet-loophole"
, imageTag ? "latest"
}:
let
  inherit (pkgs) lib;

  tini = pkgs.tini;

  entrypoint = pkgs.runCommand "loophole-docker-entrypoint" { } ''
    mkdir -p $out/bin
    install -Dm755 ${entrypointScript} $out/bin/docker-entrypoint.sh
  '';

  # Pull the toolbox *closure* into the image without cluttering the image root
  # with its `rootfs` symlink and `manifest.json`; `LOOPHOLE_TOOLBOX` points at
  # the store path itself.
  toolboxRef = pkgs.runCommand "loophole-toolbox-ref" { } ''
    mkdir -p $out/share/loophole
    ln -s ${toolbox} $out/share/loophole/toolbox
  '';

  # The Freenet source reference is intentionally not baked into the image
  # (it is a live checkout, see scripts/fetch-freenet-source.sh). Install the
  # fetch helper at the same /app/scripts path the entrypoint documents.
  fetchFreenetSource = pkgs.runCommand "loophole-fetch-freenet-source" { } ''
    mkdir -p $out/app/scripts
    install -Dm755 ${../scripts/fetch-freenet-source.sh} $out/app/scripts/fetch-freenet-source.sh
  '';

  runtimePath = lib.makeBinPath [
    freenet-loophole
    subnet
    freenet
    fdev
    tini
    pkgs.bubblewrap
    pkgs.bashInteractive
    pkgs.coreutils
    pkgs.curl
    pkgs.git
    pkgs.gnugrep
    pkgs.gnused
    pkgs.jq
    pkgs.nodejs
    pkgs.openssl
    pkgs.socat
  ];

  contents = [
    freenet-loophole
    subnet
    freenet
    fdev
    tini
    entrypoint
    toolboxRef
    fetchFreenetSource
    pkgs.bubblewrap
    pkgs.bashInteractive
    pkgs.coreutils
    # /etc/protocols, /etc/services, CA bundle and minimal passwd/group so
    # curl/git/TLS/DNS and the workbench behave like on a normal host.
    pkgs.cacert
    pkgs.iana-etc
    pkgs.dockerTools.fakeNss
  ];

  # Runtime configuration (mirrors the values documented in CAPROVER.md and
  # docs/NIX.md). `LOOPHOLE_*_DIR` defaults from the package wrapper point into
  # the store; the state lives under the `/data` volume.
  env = {
    PATH = "${runtimePath}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    HOME = "/root";
    TMPDIR = "/tmp";
    SSL_CERT_FILE = "/etc/ssl/certs/ca-bundle.crt";
    CURL_CA_BUNDLE = "/etc/ssl/certs/ca-bundle.crt";
    GIT_SSL_CAINFO = "/etc/ssl/certs/ca-bundle.crt";
    NIX_SSL_CERT_FILE = "/etc/ssl/certs/ca-bundle.crt";

    PORT = "8787";
    LOOPHOLE_DATA_DIR = "/data";
    LOOPHOLE_ADDR = "0.0.0.0:8787";
    LOOPHOLE_SUBNET_DIR = "/data/subnet";
    LOOPHOLE_CRATE_CACHE = "/data/crate-cache";
    LOOPHOLE_FREENET_SRC = "/data/freenet-source";
    LOOPHOLE_REAL_NODE_URL = "ws://127.0.0.1:7509/v1/contract/command";
    FREENET_BIN = "${freenet}/bin/freenet";
    FDEV_BIN = "${fdev}/bin/fdev";
    SUBNET_BIN = "${subnet}/bin/subnet";
    BWRAP_BIN = "${pkgs.bubblewrap}/bin/bwrap";
    LOOPHOLE_TOOLBOX = "${toolbox}";
    # Docker/CapRover: no Nix daemon/store DB and normal sandboxes have no
    # /proc, so agent `nix` (allow_nix) is disabled; requests asking for it are
    # rejected. See seccomp/README.md and docs/NIX.md.
    LOOPHOLE_ALLOW_AGENT_NIX = "0";
    RUST_LOG = "info,freenet_loophole=info";
  };

  # `buildLayeredImage` requires a config attrset following the Docker image
  # spec; `Env` must be a list of `KEY=VALUE` strings.
  config = {
    Env = lib.mapAttrsToList (k: v: "${k}=${v}") env;
    Entrypoint = [ "${tini}/bin/tini" "--" "${entrypoint}/bin/docker-entrypoint.sh" ];
    Cmd = [ ];
    WorkingDir = "/app";
    ExposedPorts = {
      "8787/tcp" = { };
    };
    Volumes = {
      "/data" = { };
    };
    Healthcheck = {
      Test = [ "CMD" "${pkgs.curl}/bin/curl" "-fsS" "http://127.0.0.1:8787/api/health" ];
      Interval = 30000000000;
      Timeout = 5000000000;
      StartPeriod = 15000000000;
      Retries = 3;
    };
    Labels = {
      "org.opencontainers.image.source" = "https://github.com/free-network/loophole";
      "org.opencontainers.image.title" = "freenet-loophole";
      "org.opencontainers.image.description" = "Freenet Loophole security workbench";
    };
  };
in
pkgs.dockerTools.buildLayeredImage {
  name = imageName;
  tag = imageTag;
  inherit contents config;
  # The package store paths are laid out at the image root via the
  # customisation layer; create the writable runtime dirs there too.
  extraCommands = ''
    mkdir -p app data tmp root
    chmod 1777 tmp
  '';
}
