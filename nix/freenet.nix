# Pinned Freenet release binaries (`freenet` and `fdev`) from the
# freenet/freenet-core GitHub release, used by the Nix toolbox, the package
# wrapper and the Docker image.
#
# The upstream release tarballs are static musl binaries for Linux
# (x86_64 / aarch64) and are hash-pinned here, so builds are reproducible and
# do not depend on the host's `~/.local/bin` layout. `scripts/build-toolbox.sh`
# (which uses `nix-build nix/toolbox` and the host default paths) keeps working
# unchanged; the flake passes these derivations to `nix/toolbox/default.nix`.
{ pkgs ? import <nixpkgs> { }
, version ? "v1.0.0"
}:
let
  inherit (pkgs) lib;

  # Release tarball hashes (SRI), per host system.
  artifacts = {
    x86_64-linux = {
      triple = "x86_64-unknown-linux-musl";
      freenet = "sha256-xLfRvaK1/Ab8AbvqmiR8cLv2SxPH6kTfgdVXN3B3r/w=";
      fdev = "sha256-Dmqw4Y9s6tXbSXAB+KrW9ROT9j4kHKzfhXQA7mZZiI8=";
    };
    aarch64-linux = {
      triple = "aarch64-unknown-linux-musl";
      freenet = "sha256-wlNUFVgTZozimirviEv6B4eDR9rk7646Gyy24fEu7c0=";
      fdev = "sha256-N15cSllz86XHMPOuQz2vbLxtwuCqd7/hd6qfxfHG5e0=";
    };
  };

  system = pkgs.stdenv.hostPlatform.system;
  artifact =
    artifacts.${system}
      or (throw "nix/freenet.nix: unsupported system '${system}' (supported: ${lib.concatStringsSep ", " (builtins.attrNames artifacts)})");

  download = name: hash:
    pkgs.fetchurl {
      name = "${name}-${version}-${artifact.triple}.tar.gz";
      url = "https://github.com/freenet/freenet-core/releases/download/${version}/${name}-${artifact.triple}.tar.gz";
      inherit hash;
    };

  pin = name: hash:
    pkgs.runCommand "${name}-${lib.removePrefix "v" version}-pinned" {
      nativeBuildInputs = [ pkgs.gnutar pkgs.gzip ];
    } ''
      mkdir -p $out/bin
      tar -xzf ${download name hash} -C $out/bin ${name}
      chmod 0755 $out/bin/${name}
    '';
in
{
  freenet = pin "freenet" artifact.freenet;
  fdev = pin "fdev" artifact.fdev;
}
