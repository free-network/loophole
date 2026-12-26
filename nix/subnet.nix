# `subnet` — the subagent-net hub + node + CLI sidecar, built from the vendored
# snapshot (vendor/subagent-net) with default features disabled so the heavy web
# UI and fastembed tool router are not built. Mirrors scripts/build-subnet.sh.
#
# The workbench uses it for autonomous agent runs (`SUBNET_BIN`); basic serve and
# vector runs do not need it.
{ lib, rustPlatform, cmake, pkg-config, perl, openssl, zlib, ... }:
rustPlatform.buildRustPackage {
  pname = "subnet";
  version = "0.1.0";

  # The vendored workspace is self-contained (path crates live inside it).
  src = ../vendor/subagent-net;
  cargoLock.lockFile = ../vendor/subagent-net/Cargo.lock;

  nativeBuildInputs = [
    cmake
    pkg-config
    perl
  ];
  buildInputs = [
    openssl
    zlib
  ];

  # Same target as scripts/build-subnet.sh: the `subnet` package with default
  # features (webui, router/fastembed) off.
  cargoBuildFlags = [
    "--locked"
    "-p"
    "subnet"
    "--no-default-features"
  ];
  doCheck = false;

  # Build the vendored crypto/SQLite sources from the crates themselves instead
  # of nixpkgs' system-library probe (AWS_LC_SYS_USE_SYSTEM=1 fails without a
  # system AWS-LC; libsqlite3-sys is bundled).
  dontCargoUseSystemLibs = true;

  meta = with lib; {
    description = "subagent-net sidecar (hub + node + CLI) for the Loophole workbench";
    homepage = "https://github.com/free-network/loophole";
    license = licenses.mit;
    mainProgram = "subnet";
    platforms = platforms.linux;
    sourceProvenance = with sourceTypes; [ fromSource ];
  };
}
