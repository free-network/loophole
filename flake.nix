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
        in
        rec {
          # Wrapped release build: `$out/bin/freenet-loophole`, with the web UI
          # embedded and assets/skills/prompts installed under `share/loophole`.
          freenet-loophole = pkgs.callPackage ./nix/package.nix { };
          default = freenet-loophole;

          # Vendored subagent-net sidecar (hub + node + CLI) used by autonomous
          # agent runs (`SUBNET_BIN`). Optional: basic serve/vector runs do not
          # need it.
          subnet = pkgs.callPackage ./nix/subnet.nix { };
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
      });
    };
}
