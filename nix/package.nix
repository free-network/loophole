# Release package for the `freenet-loophole` workbench binary.
#
# Build with `nix build .#default` (or `pkgs.callPackage ./nix/package.nix {}`).
# The web SPA is embedded at compile time; prompts/, skills/ and assets/ are
# installed under $out/share/loophole. A thin wrapper at $out/bin sets
# LOOPHOLE_* defaults (only when unset, so the NixOS module, .env files and
# explicit environment variables always win) and puts the practical runtime
# tools on PATH.
#
# External binaries that are not in nixpkgs (`freenet`, `fdev`, the Nix FHS
# toolbox, the Freenet source reference, the subagent-net sidecar) are
# intentionally not hard-wired here: see docs/NIX.md and nix/module.nix.
{
  lib,
  stdenv,
  rustPlatform,
  pkg-config,
  openssl,
  zlib,
  # `chromium` is a normal `callPackage` argument (auto-filled with nixpkgs'
  # Chromium for the default package). Pass `chromium = null` for builds that
  # must not pull in the Chromium closure (e.g. a Docker image that
  # ships without a browser); the wrapper then leaves `LOOPHOLE_CHROMIUM_BIN`
  # unset so the workbench falls back to its browser auto-detection/disabled
  # behaviour.
  chromium,
  coreutils,
  bash,
  bubblewrap,
  socat,
  jq,
  curl,
  git,
  nodejs,
  gnugrep,
  gnused,
  ...
}:
let
  pname = "freenet-loophole";
  version = (builtins.fromTOML (builtins.readFile ../Cargo.toml)).package.version;

  # Compile-time inputs only: the Cargo workspace, the embedded web UI and the
  # vendored `freenet-test-network` path patch. The gitignored host
  # `.cargo/config.toml` (hard-coded OpenSSL store paths) is deliberately not
  # part of the build source; Nix provides OpenSSL through pkg-config instead.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../src
      ../web
      ../vendor/freenet-test-network
      ../assets
      ../skills
      ../prompts
    ];
  };

  runtimePath = lib.makeBinPath [
    coreutils
    bash
    bubblewrap
    socat
    jq
    curl
    git
    nodejs
    gnugrep
    gnused
  ];

  wrapper = builtins.toFile "freenet-loophole-wrapper.sh" (
    ''
      #!/bin/sh
      # Nix wrapper: fill in default runtime paths for the packaged layout.
      # Variables explicitly set by the caller (systemd, shell, .env loader) win.
      : "''${LOOPHOLE_DATA_DIR:=''${XDG_DATA_HOME:-$HOME/.local/share}/loophole}"
      : "''${LOOPHOLE_ASSETS_DIR:=@assets@}"
      : "''${LOOPHOLE_SKILLS_DIR:=@skills@}"
      : "''${LOOPHOLE_PROMPTS_DIR:=@prompts@}"
      export LOOPHOLE_DATA_DIR LOOPHOLE_ASSETS_DIR LOOPHOLE_SKILLS_DIR LOOPHOLE_PROMPTS_DIR
    ''
    + lib.optionalString (chromium != null) ''
      : "''${LOOPHOLE_CHROMIUM_BIN:=@chromium@}"
      export LOOPHOLE_CHROMIUM_BIN
    ''
    + ''
      PATH="@runtimePath@''${PATH:+:$PATH}"
      export PATH
      exec "@bin@" "$@"
    ''
  );
in
rustPlatform.buildRustPackage {
  inherit pname version src;

  # Cargo.lock (including the path patch to vendor/freenet-test-network) is
  # vendored by importCargoLock; `nix flake update` + a lock change is enough.
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    openssl
    zlib
  ];

  # The library tests need the `freenet` binary, live loopback testnets and a
  # built Nix toolbox; CI runs them (`cargo test --lib --locked`). Build only
  # the release binary here.
  doCheck = false;
  cargoBuildFlags = [ "--locked" "--bin" "freenet-loophole" ];

  # nixpkgs' cargo hook forces system libraries (LIBSQLITE3_SYS_USE_PKG_CONFIG=1,
  # LIBSSH2_SYS_USE_PKG_CONFIG=1, ...). Cargo.toml requests rusqlite's `bundled`
  # feature (and libssh2-sys vendors its own source), so keep the upstream
  # feature resolution instead of linking against a system SQLite/libssh2 that
  # the package would otherwise have to add. OpenSSL/zlib still come from
  # pkg-config via buildInputs.
  dontCargoUseSystemLibs = true;

  env = {
    OPENSSL_DIR = "${openssl.dev}";
    OPENSSL_INCLUDE_DIR = "${openssl.dev}/include";
    OPENSSL_LIB_DIR = "${openssl.out}/lib";
    PKG_CONFIG_PATH = lib.makeSearchPathOutput "dev" "lib/pkgconfig" [ openssl zlib ];
  };

  postInstall = ''
    mkdir -p $out/libexec/freenet-loophole $out/share/loophole
    mv $out/bin/freenet-loophole $out/libexec/freenet-loophole/freenet-loophole

    cp -r ${src}/assets $out/share/loophole/assets
    cp -r ${src}/skills $out/share/loophole/skills
    mkdir -p $out/share/loophole/prompts
    cp -r ${src}/prompts/agent $out/share/loophole/prompts/agent
    install -Dm644 ${../LICENSE} $out/share/loophole/LICENSE
    install -Dm644 ${../NOTICE.md} $out/share/loophole/NOTICE.md

    install -Dm755 ${wrapper} $out/bin/freenet-loophole
    substituteInPlace $out/bin/freenet-loophole \
      --subst-var-by assets "$out/share/loophole/assets" \
      --subst-var-by skills "$out/share/loophole/skills" \
      --subst-var-by prompts "$out/share/loophole/prompts/agent" \
      --subst-var-by runtimePath "${runtimePath}" \
      --subst-var-by bin "$out/libexec/freenet-loophole/freenet-loophole"
    ${lib.optionalString (chromium != null) ''
      substituteInPlace $out/bin/freenet-loophole \
        --subst-var-by chromium "${lib.getExe chromium}"
    ''}
  '';

  meta = with lib; {
    description = "Offensive security pipeline and agent workbench for Freenet contracts";
    homepage = "https://github.com/free-network/loophole";
    license = licenses.mit;
    mainProgram = "freenet-loophole";
    platforms = platforms.linux;
    sourceProvenance = with sourceTypes; [ fromSource ];
  };
}
