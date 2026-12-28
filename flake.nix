{
  description = "Freenet Loophole — offensive security workbench for Freenet contracts";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = pkgsFor system;
          # Hash-pinned freenet/fdev release binaries for the toolbox and image.
          freenetBins = import ./nix/freenet.nix { inherit pkgs; };
          # Nix FHS toolbox used as the read-only rootfs for agent tool
          # sandboxes (`LOOPHOLE_TOOLBOX`). Built with the pinned binaries so
          # it works on hosts/CI without a `~/.local/bin/freenet`.
          toolbox = import ./nix/toolbox {
            inherit pkgs;
            freenetBin = "${freenetBins.freenet}/bin/freenet";
            fdevBin = "${freenetBins.fdev}/bin/fdev";
          };
          subnet = pkgs.callPackage ./nix/subnet.nix { };
          # Nix-built Docker image (nixpkgs dockerTools, no Dockerfile). The
          # package includes Chromium so the shared browser and browser agent
          # tools work in the container.
          dockerImage = import ./nix/docker-image.nix {
            inherit pkgs subnet toolbox;
            freenet-loophole = pkgs.callPackage ./nix/package.nix { };
            inherit (freenetBins) freenet fdev;
          };
        in
        rec {
          # Wrapped release build: `$out/bin/freenet-loophole`, with the web UI
          # embedded and assets/skills/prompts installed under `share/loophole`.
          freenet-loophole = pkgs.callPackage ./nix/package.nix { };
          default = freenet-loophole;

          # Vendored subagent-net sidecar (hub + node + CLI) used by autonomous
          # agent runs (`SUBNET_BIN`). Optional: basic serve/vector runs do not
          # need it.
          inherit subnet;

          # Nix FHS toolbox (`rootfs` + `manifest.json`) and its pinned
          # freenet/fdev binaries.
          inherit toolbox;
          freenet = freenetBins.freenet;
          fdev = freenetBins.fdev;

          # Reproducible Docker archive (`docker load -i result`), image
          # `freenet-loophole:latest`; published to GHCR by
          # `.github/workflows/docker.yml`.
          inherit dockerImage;
          docker = dockerImage;
        });

      apps = forAllSystems (system: rec {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/freenet-loophole";
        };
        freenet-loophole = default;
      });

      devShells = forAllSystems (system: {
        default = import ./nix/devshell.nix { pkgs = pkgsFor system; };
      });

      nixosModules = rec {
        default = import ./nix/module.nix;
        freenet-loophole = default;
        loophole = default;
      };

      checks = forAllSystems (system: {
        freenet-loophole = self.packages.${system}.default;
        docker-image = self.packages.${system}.dockerImage;
        # NixOS VM: loads the Nix-built image, runs it with the bubblewrap
        # seccomp profile, and verifies a full autonomous run calls
        # tools.sandbox_exec under the scripted mock LLM.
        docker-sandbox = import ./nix/tests/docker-sandbox.nix {
          pkgs = pkgsFor system;
          image = self.packages.${system}.dockerImage;
        };
      });
    };
}
