# `nix develop` shell for building and running freenet-loophole from a checkout.
#
# Provides the Rust toolchain, the native build deps for `freenet-test-network`
# (OpenSSL via pkg-config), the JS/Python runtimes used by the Radica vectors,
# the sandbox tooling (bubblewrap/socat), Chromium for the shared browser, and
# Nix (for scripts/build-toolbox.sh and the agent sandbox nix config).
#
# The `freenet`/`fdev` binaries are not in nixpkgs; if you have them under
# ~/.local/bin they are picked up automatically, otherwise set FREENET_BIN /
# FDEV_BIN yourself (see docs/NIX.md).
{ pkgs ? import <nixpkgs> { } }:
let
  inherit (pkgs) lib;
in
pkgs.mkShell {
  name = "freenet-loophole";

  packages = with pkgs; [
    # Rust toolchain + lints.
    rustc
    cargo
    rustfmt
    clippy

    # Native build inputs (libssh2/libz-sys/rusqlite bundled, openssl-sys).
    pkg-config
    openssl
    openssl.dev
    zlib
    zlib.dev

    # Runtime helpers used by vectors and the operator workflow.
    nodejs
    python3
    bubblewrap
    socat
    jq
    curl
    git
    cacert
    nix

    # Shared browser (LOOPHOLE_CHROMIUM_BIN is set in shellHook).
    chromium
  ];

  shellHook = ''
    # OpenSSL / pkg-config for `cargo build` (env values win over the gitignored
    # host .cargo/config.toml; the Nix toolchain provides the headers/libs).
    export OPENSSL_DIR="${pkgs.openssl.dev}"
    export OPENSSL_INCLUDE_DIR="${pkgs.openssl.dev}/include"
    export OPENSSL_LIB_DIR="${pkgs.openssl.out}/lib"
    export PKG_CONFIG_PATH="${pkgs.openssl.dev}/lib/pkgconfig:${pkgs.zlib.dev}/lib/pkgconfig''${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    export LD_LIBRARY_PATH="${pkgs.openssl.out}/lib:${pkgs.zlib}/lib''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

    # Shared Chromium browser (override by exporting LOOPHOLE_CHROMIUM_BIN first).
    : "''${LOOPHOLE_CHROMIUM_BIN:=${lib.getExe pkgs.chromium}}"
    export LOOPHOLE_CHROMIUM_BIN

    # Host-local pinned binaries, when present, mirror what the scripts expect.
    if [ -z "''${FREENET_BIN:-}" ] && [ -x "$HOME/.local/bin/freenet" ]; then
      export FREENET_BIN="$HOME/.local/bin/freenet"
    fi
    if [ -z "''${FDEV_BIN:-}" ] && [ -x "$HOME/.local/bin/fdev" ]; then
      export FDEV_BIN="$HOME/.local/bin/fdev"
    fi
    if [ -z "''${SUBNET_BIN:-}" ] && [ -x "$PWD/target/subnet-vendor/debug/subnet" ]; then
      export SUBNET_BIN="$PWD/target/subnet-vendor/debug/subnet"
    fi
    if [ -z "''${LOOPHOLE_TOOLBOX:-}" ] && [ -e "$PWD/nix/toolbox/result/rootfs" ]; then
      export LOOPHOLE_TOOLBOX="$PWD/nix/toolbox/result"
    fi
    if [ -z "''${LOOPHOLE_FREENET_SRC:-}" ]; then
      if [ -d "$PWD/data/freenet-source" ]; then
        export LOOPHOLE_FREENET_SRC="$PWD/data/freenet-source"
      elif [ -d "$PWD/../freenet-core" ]; then
        export LOOPHOLE_FREENET_SRC="$PWD/../freenet-core"
      fi
    fi

    cat <<'EOF'

    freenet-loophole devshell
      cargo build --release                       # -> ./target/release/freenet-loophole
      ./scripts/fetch-freenet-source.sh           # optional: Freenet source reference (data/freenet-source)
      ./scripts/build-toolbox.sh                  # Nix FHS toolbox -> nix/toolbox/result (needs nix + bwrap)
      ./scripts/build-subnet.sh                   # vendored subagent-net sidecar -> target/subnet-vendor/...
      ./target/release/freenet-loophole serve --testnet --peers 2
      ./target/release/freenet-loophole sandbox check
      nix run .# -- serve --testnet               # packaged binary (wrapper defaults)
      nix build .#default

    Env: LOOPHOLE_CHROMIUM_BIN set; FREENET_BIN/FDEV_BIN/SUBNET_BIN/LOOPHOLE_TOOLBOX/
    LOOPHOLE_FREENET_SRC exported when the corresponding local paths exist.
    See docs/NIX.md.

    EOF
  '';
}
