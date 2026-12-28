# Running Loophole with Nix

`flake.nix` packages the workbench binary, provides a `nix develop` shell for building and running
from a checkout, ships a NixOS module (`services.loophole`) that runs `freenet-loophole serve`
as a systemd service, and builds the Docker image entirely with nixpkgs `dockerTools`
(`packages.dockerImage`, published to GHCR by `.github/workflows/docker.yml`).

`freenet`/`fdev` are not in nixpkgs, but the flake hash-pins the upstream 1.0.0 release tarballs
(`nix/freenet.nix`), builds `packages.freenet`/`packages.fdev`, and uses them for
`packages.toolbox` (the Nix FHS rootfs) and the Docker image, so agent sandboxes and autonomous
runs work without host-local `~/.local/bin` binaries. The Freenet source reference (a live
checkout) and the LLM key deliberately remain per-host/runtime inputs (module options / env /
`/data` volume).

See the plan/contract in [`docs/plans/browser-and-nix.md`](plans/browser-and-nix.md) §6.

## 1. What is and isn't included

| Piece | Where it comes from |
| --- | --- |
| `freenet-loophole` release binary + embedded web UI | `packages.freenet-loophole` (`nix/package.nix`, `rustPlatform.buildRustPackage`, `Cargo.lock` via `cargoLock.lockFile`) |
| `assets/`, `skills/`, `prompts/agent/` | installed under `$out/share/loophole/` and selected by the wrapper's default env (overridable with `LOOPHOLE_ASSETS_DIR` / `LOOPHOLE_SKILLS_DIR` / `LOOPHOLE_PROMPTS_DIR`) |
| Chromium for the shared browser | nixpkgs `chromium` (default `LOOPHOLE_CHROMIUM_BIN`; module option `chromiumBinary`; included in the Docker image) |
| `node` (Radica client-fold vectors, R-01 cross-check) | nixpkgs `nodejs` (on the package, devShell and service PATH) |
| Build/runtime helpers (`bwrap`, `socat`, `jq`, `curl`, `git`, `coreutils`, `gnugrep`, `gnused`) | nixpkgs; on the package wrapper PATH and service PATH |
| `subnet` sidecar (vendored `subagent-net`) | `packages.subnet` (`nix/subnet.nix`) **or** `scripts/build-subnet.sh`; set `SUBNET_BIN` / `subnetBin` |
| `freenet`, `fdev` binaries (pinned static 1.0.0 builds) | `packages.freenet` / `packages.fdev` (`nix/freenet.nix`, hash-pinned GitHub release tarballs for `x86_64-linux`/`aarch64-linux`). Host binaries are still supported via `FREENET_BIN`/`FDEV_BIN` (`freenetBinary`/`fdevBinary`) or `PATH`. |
| Nix FHS toolbox (`rootfs` + `manifest.json`) | `packages.toolbox` (`nix/toolbox` built with the pinned `freenet`/`fdev` above), **or** `scripts/build-toolbox.sh` / `nix-build nix/toolbox` with host binaries. Set `LOOPHOLE_TOOLBOX` / `toolboxDir` (the Docker image bakes it in). |
| Docker image (Chromium + toolbox + subnet + freenet/fdev; agent nix disabled) | `packages.dockerImage` (`nix/docker-image.nix`, nixpkgs `dockerTools.buildLayeredImage`; no Dockerfile). Published as `ghcr.io/free-network/loophole` by `.github/workflows/docker.yml`; see §4.1 and [`CAPROVER.md`](../CAPROVER.md). The seccomp profile and flags for bubblewrap are documented in [`seccomp/README.md`](../seccomp/README.md). |
| Freenet source reference (`/freenet-src` in tool sandboxes) | a checkout of `freenet/freenet-core` (`scripts/fetch-freenet-source.sh`), `LOOPHOLE_FREENET_SRC` / `freenetSrcDir` |
| LLM key | your own; `envFile` (systemd `EnvironmentFile=`) or `.env`, never the Nix store |
| Tests (`cargo test --lib`) | not run by the Nix build (`doCheck = false`: they need `freenet`, live loopback testnets and the toolbox). CI runs `cargo test --lib --locked`; `checks.docker-sandbox` is a NixOS VM test of the Docker image + seccomp + mock-LLM full run. |
| Other NixOS integration (Caddy/TLS auth, secrets management) | out of scope; keep the unauthenticated HTTP API on loopback or front it yourself |

The flake outputs:

- `packages.default` / `packages.freenet-loophole` — wrapped `freenet-loophole` (the package installs
  the real ELF at `$out/libexec/freenet-loophole/freenet-loophole` and a small `$out/bin` wrapper).
- `packages.subnet` — the vendored `subagent-net` sidecar (`subnet`), built from
  `vendor/subagent-net` with default features off (same as `scripts/build-subnet.sh`; no web UI /
  fastembed router; the web UI is a placeholder page). Verified in this session (`--version` →
  `subnet 0.1.0`); the first build takes ~7 minutes on 16 cores.
- `packages.freenet` / `packages.fdev` — pinned static 1.0.0 release binaries extracted from the
  hash-pinned upstream tarballs (`nix/freenet.nix`).
- `packages.toolbox` — the Nix FHS toolbox (`rootfs` + `manifest.json`) built with those pinned
  binaries; this is what the Docker image and NixOS module can point at.
- `packages.dockerImage` (alias `packages.docker`) — the **Nix-built Docker image** archive
  (`freenet-loophole.tar.gz`, `docker load -i result` → `freenet-loophole:latest`). Includes
  Chromium, the toolbox, subnet, freenet/fdev and the fetch-freenet-source helper.
- `apps.default` / `apps.freenet-loophole` — `nix run .# -- …`.
- `devShells.default` — build + run + browser + sandbox tooling (`nix/devshell.nix`).
- `nixosModules.default` (aliases `nixosModules.freenet-loophole`, `nixosModules.loophole`) —
  `services.loophole` (`nix/module.nix`). The singular `nixosModule` output is intentionally not
  provided because Nix deprecates it (`nix flake check` warns); use `nixosModules.default`.
- `checks.freenet-loophole` / `checks.docker-image` — build the package / Docker archive.
- `checks.docker-sandbox` — NixOS VM test: loads the Nix-built image into Docker, runs it with
  only `--security-opt seccomp=seccomp/loophole-bwrap.json`, serves a scripted mock
  OpenAI-compatible LLM, and verifies a full autonomous run completes after a successful
  `tools.sandbox_exec` (real bubblewrap + Nix toolbox inside the container; agent nix disabled).

## 2. Prerequisites

- Linux (`x86_64-linux`; `aarch64-linux` is evaluated but not built/tested here). Nix with flakes
  (`experimental-features = nix-command flakes`); verified with Nix 2.36 on NixOS.
- Network access for the first evaluation/build (flake input `nixos-unstable`, crates.io tarballs
  through Nix, binary cache for nixpkgs toolchain/Chromium). `flake.lock` pins the nixpkgs revision.
- For **agent tool sandboxes**: bubblewrap with unprivileged user namespaces, the Nix FHS toolbox,
  a `freenet` binary and the Freenet source reference (see §7).
- For the **shared browser**: Chromium (nixpkgs `chromium` by default). No setuid sandbox or
  user-namespace privilege is needed because the workbench launches it headless with
  `--no-sandbox --disable-dev-shm-usage --disable-gpu`.
- For **autonomous agent runs**: an OpenAI/DeepSeek-compatible LLM key, the `subnet` sidecar and a
  reachable Nix daemon if agents should use `nix` inside the sandbox.

## 3. Devshell (`nix develop`)

```bash
nix develop
```

The shell provides: `rustc`, `cargo`, `rustfmt`, `clippy`, `pkg-config`, OpenSSL + zlib headers,
`nodejs`, `python3`, `bubblewrap`, `socat`, `jq`, `curl`, `git`, `cacert`, `nix`, and `chromium`.
`shellHook` sets:

- `LOOPHOLE_CHROMIUM_BIN` → nixpkgs Chromium (unless already set),
- `OPENSSL_DIR`, `OPENSSL_INCLUDE_DIR`, `OPENSSL_LIB_DIR`, `PKG_CONFIG_PATH`, `LD_LIBRARY_PATH`
  for the Nix OpenSSL (so the gitignored host `.cargo/config.toml` is not required; existing
  environment values win over Cargo's `[env]`),
- `FREENET_BIN` / `FDEV_BIN` from `$HOME/.local/bin/{freenet,fdev}` when executable and not already
  set,
- `SUBNET_BIN`, `LOOPHOLE_TOOLBOX`, `LOOPHOLE_FREENET_SRC` from the checkout when the local
  artifacts exist (`target/subnet-vendor/debug/subnet`, `nix/toolbox/result`,
  `data/freenet-source`, or a sibling `../freenet-core`).

Typical flow (the binary built locally defaults prompts/skills/assets/toolbox/source to paths
relative to the checkout because `CARGO_MANIFEST_DIR` is the checkout):

```bash
cargo build --release
./target/release/freenet-loophole init
./target/release/freenet-loophole serve --testnet --peers 2      # http://127.0.0.1:8787

./scripts/fetch-freenet-source.sh        # optional: data/freenet-source (sibling ../freenet-core also works)
./scripts/build-toolbox.sh               # optional for agents: nix/toolbox/result (needs nix + bwrap)
./scripts/build-subnet.sh                # optional for agents: target/subnet-vendor/debug/subnet
./target/release/freenet-loophole sandbox check
```

`scripts/build-toolbox.sh` still builds the toolbox from host binaries; the flake's
`packages.toolbox` uses the hash-pinned release binaries (`nix/freenet.nix`) instead. If your
`freenet`/`fdev` binaries are not at `/home/maciej/.local/bin`, pass
`--arg freenetBin /path --arg fdevBin /path` to `scripts/build-toolbox.sh`.

The devshell does not provide `freenet`/`fdev` (not in nixpkgs); install the pinned static builds
and point `FREENET_BIN`/`FDEV_BIN` at them (the shell picks up `~/.local/bin` automatically).

## 4. Package: `nix build` / `nix run`

```bash
nix build .#default                       # -> ./result/bin/freenet-loophole
nix build .#subnet                        # -> ./result/bin/subnet (optional sidecar; ~7 min first build)
nix build .#toolbox                       # -> Nix FHS toolbox built with pinned freenet/fdev
nix build .#dockerImage                   # -> ./result (gzip Docker archive; includes Chromium + toolbox)
nix run .# -- init                        # one-off CLI (wrapper defaults apply)
nix run .# -- serve --testnet --peers 2   # serve from the store
nix flake check                           # builds checks.freenet-loophole + docker-image + docker-sandbox
nix build .#checks.x86_64-linux.docker-sandbox   # NixOS test of Docker image + seccomp + sandbox run
```

Installed layout of `packages.freenet-loophole`:

```
$out/bin/freenet-loophole                      wrapper (sets defaults, adds tools to PATH)
$out/libexec/freenet-loophole/freenet-loophole real release binary
$out/share/loophole/assets/                    contract fixtures (LOOPHOLE_ASSETS_DIR)
$out/share/loophole/skills/                    SKILL.md playbooks (LOOPHOLE_SKILLS_DIR)
$out/share/loophole/prompts/agent/             goals/planner/worker/reverse/retester prompts
$out/share/loophole/{LICENSE,NOTICE.md}
```

The wrapper (`$out/bin/freenet-loophole`) only fills values that are unset, then `exec`s the real
binary (so `std::env::current_exe()` for the `agent-mcp` MCP bridge resolves to the real ELF):

| Variable | Wrapper default | Override |
| --- | --- | --- |
| `LOOPHOLE_DATA_DIR` | `${XDG_DATA_HOME:-$HOME/.local/share}/loophole` | env / `--data-dir` / module `dataDir` |
| `LOOPHOLE_ASSETS_DIR` | `$out/share/loophole/assets` | env / module `assetsDir` |
| `LOOPHOLE_SKILLS_DIR` | `$out/share/loophole/skills` | env / module `skillsDir` |
| `LOOPHOLE_PROMPTS_DIR` | `$out/share/loophole/prompts/agent` | env / module `promptsDir` |
| `LOOPHOLE_CHROMIUM_BIN` | nixpkgs Chromium | env / module `chromiumBinary` |
| `PATH` | prepends coreutils, bash, bubblewrap, socat, jq, curl, git, nodejs, grep, sed | existing `PATH` is kept after the prefix |

`freenet`/`fdev`/`subnet`/toolbox/Freenet-source are **not** defaulted by the wrapper (except the
devshell's checkout-relative auto-detection): set `FREENET_BIN`, `FDEV_BIN`, `SUBNET_BIN`,
`LOOPHOLE_TOOLBOX`, `LOOPHOLE_FREENET_SRC` yourself, or use the NixOS module options.

`nix run .# -- serve` writes its state under `~/.local/share/loophole` by default; pass
`--data-dir /tmp/loophole-test` (or set `LOOPHOLE_DATA_DIR`) to keep it elsewhere. Note that the
binary loads `.env` from the current working directory (and from the repo root for locally built
binaries); run from a neutral directory or point at a specific file with `LOOPHOLE_ENV_FILE`.

### 4.1 Docker image (`dockerTools`) and GitHub publishing

The image is built **entirely by Nix** with nixpkgs `dockerTools.buildLayeredImage`
(`nix/docker-image.nix`); there is no `Dockerfile`. `packages.dockerImage` is a reproducible
`freenet-loophole.tar.gz` archive containing:

- the `freenet-loophole` package (release binary, embedded web UI, assets/skills/prompts);
- Chromium (nixpkgs `chromium`, so the shared browser and `browser_*` agent tools work);
- the pinned `freenet`/`fdev` binaries and the **Nix FHS toolbox** (`LOOPHOLE_TOOLBOX`);
- the `subnet` sidecar (`SUBNET_BIN`), Nix bubblewrap (`BWRAP_BIN`), `tini`, and runtime tools;
- `/app/scripts/fetch-freenet-source.sh`;
- baked env: `LOOPHOLE_DATA_DIR=/data`, `LOOPHOLE_ADDR=0.0.0.0:8787`, `LOOPHOLE_SUBNET_DIR=/data/subnet`,
  `LOOPHOLE_CRATE_CACHE=/data/crate-cache`, `LOOPHOLE_FREENET_SRC=/data/freenet-source`,
  `FREENET_BIN`, `FDEV_BIN`, `SUBNET_BIN`, `BWRAP_BIN`, `LOOPHOLE_TOOLBOX`, and a `PATH` with
  bash/coreutils/curl/git/jq/node/socat/openssl plus the package wrapper.

```bash
nix build .#dockerImage                  # -> ./result (freenet-loophole.tar.gz)
docker load -i result                    # -> freenet-loophole:latest
docker run -d --name loophole -p 8787:8787 -v loophole-data:/data \
  --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
  freenet-loophole:latest
```

**Sandbox flags.** Normal `sandbox_exec` sandboxes need only
`--security-opt seccomp=seccomp/loophole-bwrap.json`: nixpkgs bubblewrap is not setuid; it creates
unprivileged user namespaces, which Docker's default seccomp profile blocks. No
`--cap-add`/`--privileged` is needed. Normal sandboxes do **not** mount `/proc`; the fresh procfs
mount was what required `--security-opt systempaths=unconfined` (Docker's masked `/proc`+`/sys`
submounts make it fail with `EPERM`). `/proc` is mounted only for `allow_nix` sandboxes (nix reads
`/proc/self/exe`), and the Docker image disables agent nix
(`LOOPHOLE_ALLOW_AGENT_NIX=0`) at startup because it has no Nix daemon/store DB; requests with
`allow_nix: true` are rejected. See [`seccomp/README.md`](../seccomp/README.md) for the profile
contents, the failure matrix, and the Docker Swarm/CapRover Service Update Override (the profile
alone is enough now, so the sandbox works in Swarm/CapRover too). Without `/proc`, `/dev/fd` is a
dangling symlink, so Bash process substitution (`<(...)`) and `mapfile < <(...)` fail with
`/dev/fd/63: No such file or directory`; sandbox wrappers and agent commands must use pipes,
here-strings, command substitution or temp files instead (`sandbox-entry` uses a here-string). On AppArmor-enabled hosts
(typical Ubuntu VPS) also add `--security-opt apparmor=unconfined` (Swarm:
`Privileges.AppArmor.Mode=disabled`); NixOS does not enable AppArmor by default. Docker Compose
5.8.1 accepts `seccomp=...` under `security_opt`. If you enable `allow_nix` on a Docker host, add
`--security-opt systempaths=unconfined` and provide a Nix daemon/store DB (not possible in
Swarm).

**Publishing.** `.github/workflows/docker.yml` builds `dockerImage` natively on `ubuntu-24.04`
(amd64) and `ubuntu-24.04-arm` (arm64), loads/validates the image, pushes per-architecture
manifests, and assembles multi-arch tags on `ghcr.io/free-network/loophole` (`latest` and `main`
from `main`, `X.Y.Z` from `v*` tags, `sha-<short>` for every pushed commit; PRs build without
pushing). The first publish creates the package private; change its
visibility in GitHub package settings. Deployment: [`CAPROVER.md`](../CAPROVER.md).

The image does not include the live Freenet source checkout; fetch it into `/data` (or mount an
existing checkout) with `/app/scripts/fetch-freenet-source.sh`. Agent `nix` self-serve is disabled
in the image (`LOOPHOLE_ALLOW_AGENT_NIX=0`): the container has no `/nix/var/nix` (no daemon socket
or store DB) and normal sandboxes have no `/proc`, so `nix eval/build` cannot work; `allow_nix`
requests are rejected. Use the NixOS module/direct workbench with a host Nix daemon if you need
agent `nix`; plain sandbox runs and the NixOS test use `allow_nix: false`.

## 5. NixOS module (`services.loophole`)

### 5.1 Flake wiring

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # Use a git-flake URL so Nix snapshots only tracked files (a `path:` input
    # would copy the whole checkout, including gitignored `data/` and `target/`).
    freenet-loophole.url = "git+file:///home/maciej/freenet-rev/freenet-loophole"; # or git+https://…
  };

  outputs = { self, nixpkgs, freenet-loophole }: {
    nixosConfigurations.myhost = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        freenet-loophole.nixosModules.default
        ./configuration.nix
        {
          services.loophole = {
            enable = true;
            # dataDir defaults to /var/lib/loophole (systemd StateDirectory=loophole)
            address = "127.0.0.1";
            port = 8787;
            testnet = true;          # serve --testnet
            gateways = 1;
            peers = 2;
            envFile = "/run/secrets/loophole.env";   # LOOPHOLE_LLM_API_KEY=… etc.

            # Host-local tools (not in nixpkgs). Must be readable/executable by the service user.
            # On a workstation where /home/<you> is 0700, either set
            #   user = "maciej"; group = "users";
            # (reuses your account; no user/group is created) or move these artifacts to
            # a location readable by the default `loophole` system user (see §5.2).
            freenetBinary = "/home/maciej/.local/bin/freenet";
            fdevBinary = "/home/maciej/.local/bin/fdev";
            subnetBin = "/home/maciej/freenet-rev/freenet-loophole/target/subnet-vendor/debug/subnet";
            toolboxDir = "/home/maciej/freenet-rev/freenet-loophole/nix/toolbox/result";
            freenetSrcDir = "/home/maciej/freenet-rev/freenet-core";

            # Optional: extra tools for vectors (the toolbox already has most of these).
            extraPackages = with pkgs; [ wasm-tools binaryen wabt ];
          };
        }
      ];
    };
  };
}
```

Then `nixos-rebuild switch --flake .#myhost` (or `nixos-rebuild build --flake .#myhost` to stage it
without switching).

A non-flake configuration can use `imports = [ /path/to/freenet-loophole/nix/module.nix ];` (the
module's default `package` is `pkgs.callPackage ./package.nix { }`, i.e. built from the same
checkout).

### 5.2 Service user, state directory and permissions

- The module creates a system user/group `loophole` when `user`/`group` are left at their defaults
  and sets `User=`, `Group=`, `StateDirectory=` (for `dataDir` under `/var/lib/`),
  `WorkingDirectory=` (defaults to `dataDir`) and `Restart=on-failure`.
- `dataDir` defaults to `/var/lib/loophole` and maps to `LOOPHOLE_DATA_DIR` and `--data-dir`; all
  workbench state (SQLite DB, evidence, runs, crate cache, subnet hub DB/tokens, browser profile)
  lives there. The unit runs as an unprivileged user and owns that directory.
- If you set `dataDir` outside `/var/lib/`, systemd does not manage it: the unit runs
  `mkdir -p <dataDir>` as `user` first, and the directory (or a parent) must be writable by that
  user. You can create it with `systemd.tmpfiles.rules` or manually.
- **Paths under `/home` are a common trap:** on many workstations `/home/<user>` is mode `0700`, so
  a dedicated `loophole` user cannot read `freenetBinary`, `toolboxDir`, `freenetSrcDir` etc. under
  another user's home. Either run the service as the owning user
  (`services.loophole.user = "maciej"; services.loophole.group = "users";` — the module then does
  not create a user/group, and `StateDirectory` is chowned to that user), or place the binaries,
  toolbox output and source checkout somewhere readable by the service user (e.g. copy the pinned
  `freenet`/`fdev` into a root-owned directory, use a Nix store path for the toolbox rootfs, or a
  shared group with `0750`). The sandbox needs to read the toolbox rootfs (a `/nix/store` path,
  world-readable) and the source checkout.
- On the current workstation, a working configuration for this repo is the example above with
  `user = "maciej"; group = "users";` (the `loophole` user cannot traverse `/home/maciej`), or the
  same paths copied to a world-readable location. Because the service user then may collide with
  an interactive login, prefer a dedicated user once the tool paths are readable by it.

### 5.3 Environment and the LLM key

Use `envFile` (systemd `EnvironmentFile=`) for secrets and per-run configuration. It is read by
systemd as root; keep it `0600`/`0400`, outside the Nix store. Format is `KEY=value` lines
(systemd semantics — no `export`, comments with `#`):

```ini
# /run/secrets/loophole.env (chmod 600)
LOOPHOLE_LLM_BASE_URL=https://api.deepseek.com/v1
LOOPHOLE_LLM_API_KEY=sk-…
LOOPHOLE_LLM_MODEL=deepseek-chat
# RUST_LOG=info,freenet_loophole=debug
```

The same names as [`.env.example`](../.env.example) work: `LOOPHOLE_LLM_BASE_URL`,
`LOOPHOLE_LLM_API_KEY`, `LOOPHOLE_LLM_MODEL` (aliases `DEEPSEEK_*`, `OPENAI_API_KEY` are also
accepted). Process environment wins over `.env`; with the module the process environment comes from
`environment` + `envFile` + the computed `LOOPHOLE_*` values.

- `environment` is for non-secret variables (`RUST_LOG`, `LOOPHOLE_BROWSER_WIDTH`,
  `LOOPHOLE_BROWSER_HEIGHT`, `LOOPHOLE_BROWSER_DISABLED`, …). It is written into the unit file
  (world-readable) — **do not put API keys there**.
- `envFile` is the recommended place for `LOOPHOLE_LLM_*` and any tokens.
- The binary also auto-loads `.env` from its working directory (`/var/lib/loophole` by default) and
  honours `LOOPHOLE_ENV_FILE`. Prefer `envFile`; if you set `LOOPHOLE_ENV_FILE` to a missing file
  the process logs a warning, and the module's `workingDir` is a state dir you control.
- Tokens generated by the workbench (`LOOPHOLE_AGENT_MCP_TOKEN`, `LOOPHOLE_AGENT_HOOK_TOKEN`) are
  created under `<dataDir>/subnet/` with `0600`; you do not need to provision them.
- No LLM key: the UI and deterministic planner still work; autonomous/LLM planning needs a key.

### 5.4 Options

All options live under `services.loophole`:

| Option | Type | Default | Meaning |
| --- | --- | --- | --- |
| `enable` | bool | `false` | Enable the systemd service. |
| `package` | package | `pkgs.callPackage ./package.nix { }` | Package providing `bin/freenet-loophole`; override with the flake package if you prefer. |
| `user` / `group` | str | `"loophole"` / `"loophole"` | Service identity. Default names are created as a system user/group; custom names must already exist. |
| `dataDir` | str (absolute path) | `"/var/lib/loophole"` | `LOOPHOLE_DATA_DIR` / `--data-dir`; auto-created via `StateDirectory=` when under `/var/lib/`. |
| `workingDir` | null or str | `null` → `dataDir` | Service working directory. |
| `address` | str | `"127.0.0.1"` | Bind host (`LOOPHOLE_ADDR` / `--addr`). |
| `port` | port | `8787` | Bind port. |
| `openFirewall` | bool | `false` | Open `port` in `networking.firewall`; only useful for a non-loopback address (the API is unauthenticated). |
| `envFile` | null or path | `null` | systemd `EnvironmentFile=` for secrets/LLM settings. |
| `environment` | attrsOf str | `{ }` | Extra non-secret env vars; option-managed keys win. |
| `testnet` | bool | `false` | Pass `--testnet` (start embedded testnet on boot). |
| `gateways` | unsigned int | `1` | `--gateways` (with `testnet`). |
| `peers` | unsigned int | `2` | `--peers` (with `testnet`). |
| `chromiumBinary` | null or path/str | `lib.getExe pkgs.chromium` | `LOOPHOLE_CHROMIUM_BIN`; `null` → auto-detect on PATH. |
| `freenetBinary` | null or path/str | `null` | `FREENET_BIN`; `null` → `freenet` on service PATH (the binary treats `FREENET_BIN=stdio` as "look up `freenet`"). |
| `fdevBinary` | null or path/str | `null` | `FDEV_BIN`; `null` → `fdev` on PATH. |
| `subnetBin` | null or path/str | `null` | `SUBNET_BIN` for the subagent-net sidecar; needed for autonomous runs. |
| `toolboxDir` | null or path/str/package | `null` | `LOOPHOLE_TOOLBOX` (toolbox output dir with `rootfs` + `manifest.json`); needed for agent sandboxes. |
| `freenetSrcDir` | null or path/str/package | `null` | `LOOPHOLE_FREENET_SRC` (Freenet source reference, mounted ro at `/freenet-src`). |
| `promptsDir` | null or path/str/package | `null` → packaged | `LOOPHOLE_PROMPTS_DIR`. |
| `skillsDir` | null or path/str/package | `null` → packaged | `LOOPHOLE_SKILLS_DIR`. |
| `assetsDir` | null or path/str/package | `null` → packaged | `LOOPHOLE_ASSETS_DIR`. |
| `extraPackages` | listOf package | `[ ]` | Extra packages on the service `PATH`. |
| `extraArgs` | listOf str | `[ ]` | Extra args appended to `freenet-loophole serve`. |

The unit is (`systemd.services.loophole`):

```
ExecStart=${package}/bin/freenet-loophole serve --data-dir <dataDir> --addr <address>:<port> \
  [--testnet --gateways <N> --peers <N>] <extraArgs…>
User=<user>  Group=<group>  WorkingDirectory=<workingDir>
StateDirectory=<loophole | nested path>          (when dataDir is under /var/lib)
EnvironmentFile=<envFile>                        (when envFile is set)
Restart=on-failure  RestartSec=3  LimitNOFILE=65536
PATH=<package, bwrap, socat, jq, curl, git, nodejs, coreutils, bash, grep, sed, extraPackages, systemd default>
Environment=LOOPHOLE_DATA_DIR=… LOOPHOLE_ADDR=… BWRAP_BIN=… LOOPHOLE_CHROMIUM_BIN=… [FREENET_BIN/FDEV_BIN/SUBNET_BIN/LOOPHOLE_* if set]
```

`BWRAP_BIN` is pinned to nixpkgs `bubblewrap`; `PATH` includes `bubblewrap`, `socat`, `jq`,
`curl`, `git`, `nodejs`, `coreutils`, `bash`, `grep`, `sed` and your `extraPackages`.

**No hardening options are set** (no `PrivateUsers=`, `ProtectSystem=strict`, `RestrictNamespaces=`,
`ProtectHome=`, `NoNewPrivileges=`). Agent tool calls use `bwrap --unshare-all` (unprivileged user
namespaces) and bind-mount the real `/nix` plus the Nix daemon socket; those directives would break
the sandbox or agent `nix` use. If you add hardening yourself, do not set the namespace/user
options; keep `/nix` writable (for agent nix) or avoid `nix` inside agent tools, and keep any
`freenetBinary`/`freenetSrcDir`/`toolboxDir` paths readable. Also avoid `ProtectHome=true` if those
paths live under `/home`.

### 5.5 Firewall / exposure

The HTTP API, `/mcp` and SSE streams have **no authentication** by design (local workbench). The
default `127.0.0.1:8787` binding is the safe configuration. If you set `address = "0.0.0.0"` or a
LAN IP, put an authenticating reverse proxy/TLS in front and only then enable `openFirewall = true`.
`openFirewall` with a loopback address produces a warning and has no effect.

## 6. Feature requirements at a glance

| Feature | Needs |
| --- | --- |
| Web UI, REST/SSE, asset catalog, deterministic vector pipeline, reports | `packages.freenet-loophole` + writable `dataDir` (+ `nodejs` is on the package PATH for the Radica client-fold vectors) |
| Embedded testnet (`serve --testnet`, `testnet = true`; `POST /api/testnets`) | a `freenet` binary: `freenetBinary`/`FREENET_BIN`, or `freenet` on the service `PATH`. Testnets bind loopback ports (`127.x`) chosen at runtime; `LimitNOFILE=65536` is set by the module. |
| Contract import / attack vectors / retests | `freenet` binary + `node` (packaged) + the `assets/` fixtures (packaged); some vectors additionally use tools such as `wasm-tools`/`binaryen`/`wabt` from the Nix FHS toolbox in agent runs, or add them via `extraPackages` for the operator pipeline |
| Shared browser (UI Browser page + `browser_*` agent tools) | `chromiumBinary`/`LOOPHOLE_CHROMIUM_BIN` (defaults to nixpkgs Chromium; `nix run` includes it); writable `<dataDir>/browser/profile`; no extra privileges (`--no-sandbox` is passed by the workbench). Disable with `LOOPHOLE_BROWSER_DISABLED=1`. |
| Autonomous agent runs (`run start --mode autonomous`, UI New Run) | LLM key (`envFile`); `subnetBin` (`packages.subnet` or `scripts/build-subnet.sh`); `toolboxDir` (Nix FHS toolbox); `freenetSrcDir` (source reference); a `freenet` binary; usable bubblewrap/userns; Nix daemon if agents run `nix`; approval-policy web egress (built in) |
| Agent tool sandbox (`sandbox check`, `sandbox_exec`, tool calls) | `toolboxDir`, `freenetSrcDir`, `bwrap` (pinned in module PATH), readable `/nix/store` (always), and unprivileged user namespaces; `subnetBin` is only needed for the sidecar |

The `sandbox check` subcommand / `POST /api/sandbox/check` prints a structured doctor:
`toolbox`, `bwrap`, `freenet_source`, live probe (`host_loopback_blocked`, `env_scrubbed`,
`toolbox_tools`, `freenet_source_mount`, `crate_src_mount`, …).

## 7. Sandbox / bubblewrap / userns prerequisites

Agent tool calls run in a fresh bubblewrap sandbox with `--unshare-all` (new user, mount, PID, IPC,
UTS, cgroup and network namespaces), a read-only FHS rootfs from the toolbox, a read-write
per-run `/workspace`, read-only `/skills`, `/freenet-src`, `/crate-src`, and only Unix-socket
network hops to the host relay/egress proxies. The host `/home`, `/etc`, `/run`, `/var` and
loopback are not mounted.

On NixOS this requires:

1. **Unprivileged user namespaces.** The nixpkgs `bubblewrap` is not setuid; it creates a user
   namespace. NixOS default `security.allowUserNamespaces = true` is correct. Check at runtime:
   ```bash
   bwrap --unshare-all --ro-bind / / --dev /dev --proc /proc --die-with-parent /bin/true && echo ok
   ```
   If that fails with `No space left on device`/`Operation not permitted`, check `sysctl
   user.max_user_namespaces` (must be > 0) and that no hardening disabled user namespaces on the
   service (`PrivateUsers=`, `RestrictNamespaces=`), and that the kernel/sysctl allows them
   (NixOS: `security.allowUserNamespaces`; the old `security.unprivilegedUsernsClone` option was
   removed in favour of the `user.max_user_namespaces` sysctl). Containers/restricted kernels may
   refuse userns entirely; then agent sandboxing cannot work (browser and basic serve still do).
2. **A working Nix daemon** for `nix` inside the sandbox (the sandbox binds `/nix` rw and the daemon
   socket). NixOS `nix.settings.allowed-users` defaults to `*`; if you restricted it, add the
   service user. `nix-daemon.service` should be running.
3. **A readable toolbox and source checkout.** The toolbox output is normally a symlink to a
   `/nix/store` path (world-readable); the `freenetSrcDir` checkout and `toolboxDir` must be
   readable by the service user.
4. **No `ProtectSystem=strict`/`ProtectHome` etc.** as discussed in §5.4.

The browser does **not** use unprivileged user namespaces for its sandbox: the workbench passes
`--no-sandbox` and `--disable-dev-shm-usage`, so Chromium runs without setuid helpers.

## 8. Browser / Chromium notes

- Default `LOOPHOLE_CHROMIUM_BIN` for the flake package and NixOS module is nixpkgs `chromium`
  (`lib.getExe pkgs.chromium`); the devshell exports the same. Set it to a system Chrome/Chromium
  (e.g. `/run/current-system/sw/bin/google-chrome-stable`) if you prefer or to disable the nixpkgs
  closure, or `null` in the module to auto-detect `google-chrome-stable`, `google-chrome`,
  `chromium`, `chromium-browser`, `chrome` on the service PATH.
- The workbench launches one shared headless Chromium lazily (first Browser page/stream or agent
  browser tool call), with user data under `<dataDir>/browser/profile`, viewport
  `LOOPHOLE_BROWSER_WIDTH`×`LOOPHOLE_BROWSER_HEIGHT` (default 1440×900), and a local egress proxy
  (`--proxy-server=http://127.0.0.1:<ephemeral> --proxy-bypass-list=<-loopback>`). Loopback is
  allowed only for running lab testnet node ports; `:8787`, `:7509` and other host services are
  blocked. See `docs/plans/browser-and-nix.md` §2.
- Chromium writes to `<dataDir>/browser/profile` and may use `/tmp`; both are available to the
  unprivileged service user (`/tmp` on the host, state dir owned by the service). It needs no X/Wayland
  display (headless).
- The browser is independent of `testnet`/`freenet`: it starts on demand and works without a testnet
  (for public-web targets allowed by policy). Screenshots/streaming are served by the workbench
  itself.
- If you set `chromiumBinary = null` in the module, make sure a browser is on the service PATH
  (e.g. `extraPackages = [ pkgs.chromium ]` or `programs.chromium.enable`).

## 9. Environment variables

Resolved by `src/config.rs` (environment wins over `.env`). The module/wrapper set the ones marked
with their defaults above.

| Variable | Default / meaning |
| --- | --- |
| `LOOPHOLE_DATA_DIR` | Data directory (module: `dataDir`; wrapper: `~/.local/share/loophole`; local build: `<repo>/data`). |
| `LOOPHOLE_ADDR` | `host:port` to bind (default `127.0.0.1:8787`; module: `address`/`port`). |
| `LOOPHOLE_URL` | Base URL used by client subcommands (default `http://127.0.0.1:8787`). |
| `LOOPHOLE_ASSETS_DIR` | Fixtures/assets (default `<manifest>/assets`; wrapper/module: `share/loophole/assets`). |
| `LOOPHOLE_SKILLS_DIR` | Skills (default `<manifest>/skills`; wrapper/module: `share/loophole/skills`). |
| `LOOPHOLE_PROMPTS_DIR` | Agent prompts (default `<manifest>/prompts/agent`; wrapper/module: `share/loophole/prompts/agent`). |
| `LOOPHOLE_TOOLBOX` | Nix FHS toolbox output dir (default `<manifest>/nix/toolbox/result`; module: `toolboxDir`). |
| `LOOPHOLE_FREENET_SRC` | Freenet source reference (default `<repo>/data/freenet-source`, also sibling `../freenet-core`; module: `freenetSrcDir`). |
| `FREENET_BIN` | `freenet` binary; unset/`stdio` → look up `freenet` on PATH; module: `freenetBinary`. |
| `FDEV_BIN` | `fdev` binary (default `fdev`; module: `fdevBinary`). |
| `SUBNET_BIN` | `subnet` sidecar binary (default `<repo>/target/subnet-vendor/debug/subnet`; module: `subnetBin`). |
| `LOOPHOLE_CHROMIUM_BIN` | Chromium/Chrome executable (default: auto-detect; wrapper/module: nixpkgs Chromium). |
| `LOOPHOLE_BROWSER_DISABLED` | `1`/`true`/`yes`/`on` disables the shared browser feature. |
| `LOOPHOLE_ALLOW_AGENT_NIX` | Default enabled; `0`/`false`/`no`/`off` rejects `allow_nix: true` runs (needs a host Nix daemon + `/proc`). The Docker image sets `0`. |
| `LOOPHOLE_BROWSER_WIDTH` / `LOOPHOLE_BROWSER_HEIGHT` | Viewport, default `1440` / `900`. |
| `BWRAP_BIN` | `bwrap` binary; module pins nixpkgs `bubblewrap`. |
| `LOOPHOLE_LLM_BASE_URL` / `LOOPHOLE_LLM_API_KEY` / `LOOPHOLE_LLM_MODEL` | LLM endpoint/key/model (aliases `DEEPSEEK_*`, `OPENAI_API_KEY`; defaults DeepSeek). Put the key in `envFile`. |
| `LOOPHOLE_GATEWAYS` / `LOOPHOLE_PEERS` | Defaults for testnet start (module passes `--gateways`/`--peers`). |
| `LOOPHOLE_CRATE_CACHE` | Shared crates.io source cache (default `<dataDir>/crate-cache`, mounted ro at `/crate-src`). |
| `LOOPHOLE_SUBNET_DIR` | Sidecar state (default `<dataDir>/subnet`). |
| `LOOPHOLE_AGENT_MCP_TOKEN` / `LOOPHOLE_AGENT_HOOK_TOKEN` | Internal bearer tokens; generated under `<dataDir>/subnet/` (0600) unless set. |
| `LOOPHOLE_ENV_FILE` | Explicit `.env` path; a missing file produces a warning. |
| `RUST_LOG` | Tracing filter (default `info,freenet_loophole=info`). |

## 10. Troubleshooting

| Symptom | Cause / fix |
| --- | --- |
| `freenet binary not found at 'stdio' …` (or testnet fails to start) | Set `FREENET_BIN`/`freenetBinary`, or make `freenet` resolvable on the service/user `PATH` (e.g. `extraPackages`). The default `FREENET_BIN=stdio` is a sentinel meaning "look up `freenet` on PATH". |
| `subnet binary not found at …` / `subnet sidecar is not running` at boot | Build the sidecar (`nix build .#subnet` or `scripts/build-subnet.sh`) and set `SUBNET_BIN`/`subnetBin`. Basic serve and vector runs work without it; autonomous runs fail closed. |
| `toolbox directory … not found (run scripts/build-toolbox.sh or set LOOPHOLE_TOOLBOX)` | Build the toolbox (`scripts/build-toolbox.sh`) or set `toolboxDir`; ensure the path is readable by the service user (a `/home/...` symlink is not, for a different user). |
| `sandbox check` fails `freenet_source` / `get_freenet_source_path` error | `LOOPHOLE_FREENET_SRC`/`freenetSrcDir` not set or not a Freenet checkout (`Cargo.toml` + `crates/core`, `crates/fdev`). Run `scripts/fetch-freenet-source.sh` or point at a `freenet-core` checkout. |
| `bwrap` check fails / sandbox tool call cannot create namespace | Unprivileged user namespaces unavailable: see §7 (`security.allowUserNamespaces`, `user.max_user_namespaces`, no `PrivateUsers`/`RestrictNamespaces`, container restrictions). |
| Browser status: `no Chromium/Chrome executable found; set LOOPHOLE_CHROMIUM_BIN` | Set `chromiumBinary`/`LOOPHOLE_CHROMIUM_BIN` or put a browser on PATH; in the devshell/wrapper it defaults to nixpkgs Chromium. Check `nix run .# -- serve` was rebuilt after the browser feature. |
| Browser launches but page is blank / screenshots missing fonts | Ensure a font set is available to Chromium (NixOS system fonts perform this; a bare service is still headless). Check `<dataDir>/browser/profile` is writable by the service user. |
| `bind 127.0.0.1:8787: Address already in use` | Another Loophole instance (or service) owns the port. Change `port`/`address` (`--addr`), or stop the other instance. |
| Service can't read `/home/...` binaries/source/toolbox | `/home/<user>` is `0700`. Run as the owning user (`user = "maciej"; group = "users";`) or copy the artifacts to a readable location; see §5.2. |
| `.env` loading warning `LOOPHOLE_ENV_FILE points to a missing file` | The explicit env file path does not exist; fix the path or unset it. Note `.env` in the service `WorkingDirectory` is auto-loaded; prefer `envFile`. |
| Nix build fails in OpenSSL/pkg-config (`openssl-sys`, `libssh2-sys`) | The package uses `pkg-config` + `openssl` (3.5.x) and ignores the gitignored host `.cargo/config.toml`. In the devshell the OpenSSL env vars are exported; for a manual non-Nix build, install `pkg-config`/OpenSSL headers. |
| Nix build fails linking `-lsqlite3` / `-lssh2` (`cannot find -lsqlite3`) | nixpkgs' Cargo hook defaults to system libraries (`LIBSQLITE3_SYS_USE_PKG_CONFIG=1`, `LIBSSH2_SYS_USE_PKG_CONFIG=1`, …) while `Cargo.toml` asks for rusqlite's `bundled` feature and libssh2-sys vendors its source. `nix/package.nix` sets `dontCargoUseSystemLibs = true` so upstream feature resolution applies (OpenSSL/zlib still come from `buildInputs` + pkg-config). Do not remove it without also adding `sqlite`/`libssh2` build inputs. |
| Nix build says `Cargo.lock` / vendored crates mismatch | `cargoLock.lockFile = ../Cargo.lock`; after changing `Cargo.toml`/`Cargo.lock`, re-run `nix build` (or `nix flake update` for nixpkgs only). The `[patch.crates-io] freenet-test-network` path lives in `vendor/freenet-test-network` and is included in the build source. |
| `nix flake check` runs `cargo test` or needs `freenet` | It should not: `doCheck = false`. `checks.freenet-loophole` builds the package, `checks.docker-image` builds the Docker archive, and `checks.docker-sandbox` runs a NixOS VM test (Docker + seccomp + mock LLM; no host `freenet`/LLM key or network needed). Run library tests in the devshell (`cargo test --lib --locked`) or CI. |
| `bwrap: No permissions to create a new namespace` in Docker | Docker's default seccomp blocks unprivileged user namespaces. Run with `--security-opt seccomp=seccomp/loophole-bwrap.json`. |
| `bwrap: Can't mount proc on /proc: Operation not permitted` in Docker | Only `allow_nix` sandboxes mount `/proc`. Either run with `allow_nix: false` (default; Docker image disables it) or add `--security-opt systempaths=unconfined` (Docker CLI only; not settable on Swarm/CapRover — see [`seccomp/README.md`](../seccomp/README.md)). |
| `/dev/fd/63: No such file or directory` / Bash process substitution fails in a sandbox | Non-nix sandboxes do not mount `/proc`, so `/dev/fd` (a symlink to `/proc/self/fd`) is dangling. Use pipes, here-strings (`<<<`), command substitution (`$(...)`) or temp files instead. Rebuild the toolbox (`scripts/build-toolbox.sh`) if a bundled wrapper still uses process substitution (`<(...)`); only `allow_nix` runs have `/proc`. |
| `agent nix (allow_nix) is disabled on this server` | `LOOPHOLE_ALLOW_AGENT_NIX=0` (the Docker image default). Hosts with a Nix daemon can set it to `true`; Docker/CapRover cannot run agent nix (no daemon/store DB, no `/proc` in normal sandboxes). |
| `bwrap: mount_setattr() failed at "/newroot"` | The seccomp profile must allow `mount_setattr` for nixpkgs bubblewrap ≥ 0.13; use `seccomp/loophole-bwrap.json` from this repo. |
| `bwrap: Failed to mount tmpfs: No such file or directory` in a custom image | The image root must contain `/tmp`; the Nix `dockerImage` creates it. |
| `nix develop` picks up stale OpenSSL paths | The gitignored `.cargo/config.toml` may point at old store paths; the devshell exports `OPENSSL_DIR`/`OPENSSL_LIB_DIR`/`LD_LIBRARY_PATH` which win over Cargo's `[env]` defaults. Delete/regenerate `.cargo/config.toml` if it sets `rustflags` rpaths to paths that no longer exist. |
| `warning: Git tree … is dirty` / `Path 'flake.nix' is not tracked by Git` | Nix flakes in a git repo only see files tracked/staged in the index. `git add` new files (or `git add -N` while developing) before `nix build`/`nix flake check`. |

## 11. Verification notes

Verified on the NixOS workstation on 2026-12-26 (Nix 2.36, flakes enabled, nixpkgs `nixos-unstable`
pinned to `cdaea047fcab9e534ffff5011e32872ec500665d` in `flake.lock`, rustc/cargo 1.100.1, Node
v26.15.1, Chromium 159.0.8154.112):

- **`nix flake show`** — lists `apps.{default,freenet-loophole}`, `checks.freenet-loophole`,
  `devShells.default`, `nixosModules.{default,freenet-loophole,loophole}` and
  `packages.{default,freenet-loophole,subnet}` for `x86_64-linux` (and `aarch64-linux`; not built).
  The deprecated singular `nixosModule` output is intentionally omitted.
- **`nix build .#default`** — exit 0. Output
  `/nix/store/d4zcrlqzmysn4h3zzgsfchzsilzshjbk-freenet-loophole-0.1.0` (`result` symlink). Built
  from the current `Cargo.lock` (includes `chromiumoxide` 0.9.1), with
  `freenet-test-network v0.1.25 (/build/source/vendor/freenet-test-network)` compiled from the
  path patch. OpenSSL 3.5.10/zlib come from nixpkgs via `pkg-config`; SQLite is the bundled
  `rusqlite` build (`dontCargoUseSystemLibs = true`). `ldd` on the real ELF resolves
  `libssl`/`libcrypto`/`libz`/glibc from the store with no missing libraries. Wrapper,
  `share/loophole/{assets,skills,prompts/agent,LICENSE,NOTICE.md}` are installed; the wrapper
  `PATH` line contains the pinned tools.
- **`nix build .#subnet`** — exit 0. Output
  `/nix/store/d6gqcg8xslbz1xz8av976fz792736y8k-subnet-0.1.0` (`bin/subnet --version` → `subnet
  0.1.0`; `--help` lists `hub`, `node`, `dev`, `tail`, `watch`, `tui`, `apply`). Built with
  `-p subnet --no-default-features --locked` (web UI placeholder, no fastembed/onnx runtime) and
  `dontCargoUseSystemLibs = true` so AWS-LC and the bundled SQLite build from the crates; ~6m51s
  compile on 16 cores after the crate-fetch derivations.
- **`nix flake check`** — `all checks passed!` (evaluated the NixOS modules and
  `checks.x86_64-linux.freenet-loophole`; warns that `aarch64-linux` was omitted).
- **`nix develop`** — shell realizes and enters; observed `cargo 1.100.1`,
  `rustc 1.100.1`, `node v26.15.1`, `bwrap 0.13.1`, `OPENSSL_DIR=…openssl-3.5.10-dev`,
  `LOOPHOLE_CHROMIUM_BIN=…chromium-159.0.8154.112/bin/chromium`, and auto-detected
  `FREENET_BIN`/`FDEV_BIN`/`SUBNET_BIN`/`LOOPHOLE_TOOLBOX`/`LOOPHOLE_FREENET_SRC` from the host
  and checkout.
- **`nix eval .#nixosModules.default`** — prints the module lambda (`--apply 'm: builtins.typeOf m'`
  → `"lambda"`). A temporary flake (`/tmp/loophole-nixos-test`) importing
  `loophole.nixosModules.default` evaluated a NixOS configuration:
  `ExecStart=/nix/store/…/bin/freenet-loophole serve --data-dir /var/lib/loophole --addr 127.0.0.1:8787 --testnet --gateways 1 --peers 2 --goal audit`,
  `User=maciej`, `Group=users`, `WorkingDirectory=/var/lib/loophole`, `StateDirectory=loophole`,
  `Restart=on-failure`, `RestartSec=3`, `LimitNOFILE=65536`,
  `EnvironmentFile=/run/secrets/loophole.env`, and the computed `Environment` (`LOOPHOLE_DATA_DIR`,
  `LOOPHOLE_ADDR`, `BWRAP_BIN`, `LOOPHOLE_CHROMIUM_BIN`, `FREENET_BIN`, `FDEV_BIN`, `SUBNET_BIN`,
  `LOOPHOLE_TOOLBOX`, `LOOPHOLE_FREENET_SRC`, plus `RUST_LOG` from `environment`, and the service
  `PATH` including nodejs/wasm-tools). A default-user configuration created `users.users.loophole`
  (system user), `users.groups.loophole`, `StateDirectory=loophole`, opened the firewall when
  configured, and a custom `dataDir=/srv/loophole` produced `ExecStartPre=…mkdir -p -- /srv/loophole`
  with no `StateDirectory` and the loopback-`openFirewall` warning.
- **Packaged binary runtime** (temporary data dir `/tmp/lh-data`, temporary port `127.0.0.1:18787`;
  the live `:8787` instance was not touched): `--version` → `freenet-loophole 0.1.0`; `init` →
  `11 artifacts, 32 skills, 0 findings`; `serve` → `/api/health` ok, `/` HTTP 200,
  `/api/skills` 32, `/api/browser/status` `{"enabled":true,"executable":"…/chromium-159.0.8154.112/bin/chromium",…}`.
  With no `SUBNET_BIN` the boot log says `subnet sidecar unavailable at boot; autonomous runs will
  fail closed` (expected; see §6).
- **`sandbox check`** through the packaged binary with the host's toolbox/source/freenet
  (`LOOPHOLE_TOOLBOX=nix/toolbox/result`, `LOOPHOLE_FREENET_SRC=../freenet-core`,
  `FREENET_BIN=~/.local/bin/freenet`): `"ok": true` with all checks passing (`toolbox`, `bwrap`,
  `freenet_source`, `host_loopback_blocked`, `env_scrubbed`, `toolbox_tools`,
  `freenet_source_mount`, `crate_src_mount`, `probe`).
- **`nix run .# -- --version`** and **`nix run .# -- init`** (with `XDG_DATA_HOME=/tmp/lh-xdg`) work
  through the wrapper; `init` created `/tmp/lh-xdg/loophole` (the wrapper default data dir).
- **`nix/toolbox` reuse**: `pkgs.callPackage "${loophole}/nix/toolbox" { freenetBin = …; fdevBin = …; }`
  evaluates to a `loophole-toolbox` derivation (checked with placeholder binaries; not built here).

Not verified in this session:

- Activating the module with `nixos-rebuild switch` on this host (the unit and environment were
  evaluated in a NixOS configuration, not started by systemd; the live Loophole server was left
  untouched).
- `aarch64-linux` builds (evaluated only).
- A full Chromium launch/stream/screenshot from the Nix-packaged binary (browser E2E belongs to
  the browser workstream; the package resolves the nixpkgs Chromium path as shown above).
- An autonomous agent run through the Nix package (requires an LLM key plus `subnetBin`/toolbox/
  source/freenet; the sandbox doctor and the Nix-built `subnet` binary's `--version`/`--help` were
  checked separately, but not a live hub/node sidecar run).
- Building `nix/toolbox` via `pkgs.callPackage` (the script-built `nix/toolbox/result` was used;
  `nix/toolbox/default.nix` and `scripts/build-toolbox.sh` are unchanged and still work).

**Git-tree snapshot caveat.** The package `src` is a `lib.fileset` of git-tracked files
(`Cargo.toml`, `Cargo.lock`, `src/`, `web/`, `vendor/freenet-test-network/`, `assets/`, `skills/`,
`prompts/`). Untracked files are not part of a flake build; `git add` new files before building.
The build verified above was from the working tree before the browser/skills workstream's final
edits: it packaged the then-intent-to-add `skills/freehole-target-playbook` and did not include the
then-untracked `skills/web-app-pentesting`. After committing, rebuild `nix build .#default` so
`share/loophole/skills` reflects the committed tree; the output store path changes whenever
`Cargo.lock`, the source files or those packaged directories change (the verified output is
`/nix/store/d4zcrlqzmysn4h3zzgsfchzsilzshjbk-freenet-loophole-0.1.0`).

### Docker image, seccomp profile, agent nix and NixOS sandbox test verification (2026-12-28)

Verified on the NixOS workstation (Nix 2.36, Docker 29.10.1 / moby, Linux 6.18.67, flake nixpkgs
`cdaea047fcab9e534ffff5011e32872ec500665d`):

- **`nix build .#freenet .#fdev`** — fetched and hash-checked the pinned v1.0.0 release tarballs
  (`nix/freenet.nix`, x86_64 hashes match the host's `~/.local/bin` binaries: freenet
  `09d0cd66…`, fdev `d26a74a3…`).
- **`nix build .#toolbox`** — built `/nix/store/2csgnhm…-loophole-toolbox` from the pinned binaries
  (no host `~/.local/bin` needed); `scripts/build-toolbox.sh` still works separately.
- **`cargo test --lib --locked`** — `263 passed; 0 failed; 12 ignored` after the agent-nix/`/proc`
  change, including new tests for `LOOPHOLE_ALLOW_AGENT_NIX` parsing, rejection of
  `allow_nix: true` when disabled, and the bwrap argv mounting `/proc` only for `allow_nix` runs.
- **`nix build .#dockerImage`** — built the `dockerTools.buildLayeredImage` archive (~1.1 GiB
  compressed / 3.25 GB loaded) with Chromium (`chromium-159.0.8154.112` closure ~1.7 GiB NAR /
  ~1.2 GiB unique), the toolbox, `subnet`, `freenet`/`fdev`, tini entrypoint, `/app/scripts/
  fetch-freenet-source.sh`, `/etc` CA bundle + `fakeNss`, and the baked env (`LOOPHOLE_DATA_DIR`,
  `LOOPHOLE_ADDR`, `LOOPHOLE_TOOLBOX`, `LOOPHOLE_ALLOW_AGENT_NIX=0`, …). `docker load -i` prints
  `Loaded image: freenet-loophole:latest`; labels are flat strings and the image architecture is
  `amd64` on x86_64.
- **Real-image profile-only verification** — with **only** `--security-opt
  seccomp=seccomp/loophole-bwrap.json` (no `systempaths=unconfined`, no capabilities, no privileged
  mode): the bwrap probe exits 0; `freenet-loophole sandbox check` with a read-only Freenet source
  mount reports `"ok": true` with all 9 checks passing (toolbox 0.13.1, bwrap 0.13.1, freenet
  source, host loopback blocked, env scrubbed, toolbox tools, source/crate mounts, probe); the
  workbench serves `/api/health` with `"agent_nix_enabled":false`; and
  `POST /api/runs {"allow_nix":true,…}` is rejected with `agent nix (allow_nix) is disabled on
  this server (LOOPHOLE_ALLOW_AGENT_NIX=0); …`. Default Docker seccomp fails with `No permissions
  to create a new namespace`; an `allow_nix`-style `/proc` mount without `systempaths=unconfined`
  fails with `Can't mount proc on /proc: Operation not permitted` (expected).
- **`nix build .#checks.x86_64-linux.docker-sandbox`** — **passed** (`EXIT=0`): VM boot ~27 s;
  `docker load` of the 1.1 GiB archive ~246 s while the host was under load; container start +
  `/api/health` ~5 s; the full autonomous run ~6.1 s. The run reached `completed` with
  `FULL_RUN_OK run=run_0a649d4964cb status=completed goals_proven=1 goals_abandoned=1
  sandbox_ok=1 facts=1 marker=LOOPHOLE_SANDBOX_OK`: the container is started with only the seccomp
  profile (no `systempaths`, caps or privileged mode), `/api/health.agent_nix_enabled == false` is
  asserted, and the real `subnet` sidecar + real `agent-mcp` stdio bridge + `tools.sandbox_exec`
  (bubblewrap 0.13.1 + Nix toolbox, no `/proc`) ran inside the container with the sandbox
  command's `LOOPHOLE_SANDBOX_OK` stdout cited as evidence. No Freenet testnet, oracle vector, LLM
  key or external network is needed; the mock LLM runs in the VM and the oracle-worded operator
  root goal is closed with `control__goal_abandon` while the agent-created recon goal is proven
  with the sandbox evidence. The test node sets `documentation.enable = false` to avoid building
  unused doc outputs and uses `--network host` only so the container can reach the mock LLM on VM
  loopback.
- **`nix flake check --no-build --system x86_64-linux`** — `all checks passed!` (evaluates
  `checks.{freenet-loophole,docker-image,docker-sandbox}`, apps, devshell, NixOS modules and
  packages; `aarch64-linux` is omitted unless `--all-systems`).
- **GitHub Actions** — `.github/workflows/docker.yml` builds `linux/amd64` + `linux/arm64` images
  natively, loads/pushes per-architecture manifests and assembles the multi-arch tags on
  `ghcr.io/free-network/loophole` (`latest`/`main` from `main`, `v*` tags, `sha-<short>`; PRs build
  only). `.github/workflows/ci.yml` runs the cargo tests + release build on `main` pushes and PRs.
  Exercised on PR #1 (canonical push + pull_request runs: both architectures built; publish and
  manifest jobs succeeded; CI green). The local NixOS test above is the reference sandbox check.
