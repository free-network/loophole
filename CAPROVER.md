# Deploying Loophole with Docker / CapRover

The Loophole container image is built **entirely with Nix** using nixpkgs' regular
`dockerTools` (`nix/docker-image.nix`, a reproducible `buildLayeredImage` archive). There is no
`Dockerfile`. GitHub Actions (`.github/workflows/docker.yml`) builds the image for `linux/amd64`
and `linux/arm64` and publishes a multi-arch manifest list to GitHub Container Registry:

```
ghcr.io/free-network/loophole
```

Tags are derived from the pushed ref:

| Ref | Tags |
| --- | --- |
| push to `main` (default branch) | `latest`, `main`, `sha-<short>` |
| push to `caprover` | `caprover`, `sha-<short>` (no `latest`) |
| tag `vX.Y.Z` | `X.Y.Z`, `X.Y`, `X`, `sha-<short>` |
| other `v*` tags | sanitized version tag, `sha-<short>` |
| pull request | build + `docker load` only (nothing is pushed) |
| `workflow_dispatch` | same as a push of the selected ref (`push: false` builds only) |

The **first publish** creates the GHCR package; GitHub makes new packages private by default.
Change the package visibility under *GitHub → Packages → loophole → Settings* (or authenticate
`docker login ghcr.io` with a PAT that has `read:packages`).

Build it locally instead with:

```bash
nix build .#dockerImage          # -> ./result (gzip Docker archive)
docker load -i result            # -> freenet-loophole:latest
```

## What is in the image

- The `freenet-loophole` workbench (release binary, embedded web UI, `assets/`, `skills/`,
  `prompts/agent/`) and the vendored `subnet` sidecar for autonomous agent runs.
- **Chromium** (nixpkgs) for the shared browser / browser agent tools (`LOOPHOLE_CHROMIUM_BIN` is
  set by the package wrapper). It runs headless (`--no-sandbox --disable-dev-shm-usage`) with no
  setuid helper or user-namespace privilege.
- Pinned `freenet`/`fdev` 1.0.0 binaries for lab testnets and the **Nix FHS toolbox**
  (`LOOPHOLE_TOOLBOX`): bubblewrap rootfs with `freenet`, `fdev`, `nix`, `python3`, `node`, `git`,
  `curl`, `wget`, `jq`, `binutils`, `wasm-tools`/`wabt`/`binaryen`, etc. This is what
  `tools.sandbox_exec` runs inside.
- Nix `bubblewrap`, `git`, `jq`, `socat`, `node`, and `tini` as PID 1.
- `/app/scripts/fetch-freenet-source.sh` for installing the read-only Freenet source reference at
  `/data/freenet-source` (`LOOPHOLE_FREENET_SRC`).
- State lives under the `/data` volume (`LOOPHOLE_DATA_DIR=/data`). All build-time inputs are
  pinned by `flake.lock` and `nix/freenet.nix` (release tarball hashes); there are no Rust or
  download build args.

The server listens on `0.0.0.0:8787` inside the container (`LOOPHOLE_ADDR=0.0.0.0:8787`,
`PORT=8787`, exposed port `8787/tcp`), with an HTTP healthcheck on `/api/health`.

## 1. CapRover deployment

1. Create a new app (e.g. `loophole`) with **Has Persistent Data** enabled.
2. Under **Deployment**, use the **Docker image** method and point it at the published image, or
   keep the repository `captain-definition`, which deploys the prebuilt image:

   ```json
   {
     "schemaVersion": 2,
     "imageName": "ghcr.io/free-network/loophole:caprover"
   }
   ```

   Use `:latest` for images published from `main`, `:caprover` for the `caprover` deployment
   branch, or a version tag (`:X.Y.Z`) for a pinned release. CapRover does not build a Dockerfile
   for this app; the image is built and published by GitHub Actions. If the repository is private
   (or the GHCR package is still private), configure registry credentials for
   `ghcr.io` in CapRover first.
3. Under **HTTP Settings**:
   - **Container HTTP Port**: `8787`
   - **Enable HTTPS**: recommended (required for secure access)
   - **Websocket Support**: **ON**
   - **Enable HTTP Basic Auth**: **ON**

   > **Security warning:** Loophole has **no built-in authentication**. Always enable CapRover
   > HTTP Basic Auth (or place it behind a trusted VPN / reverse-proxy auth) before exposing it on
   > a public domain.
4. Under **App Configs → Persistent Directories**, mount a persistent path at `/data` (SQLite DB,
   evidence blobs, contract assets, subnet state, crate cache, browser profile, generated tokens).

### Sandbox caveat: bubblewrap does not work in Docker Swarm / CapRover

Full **`sandbox_exec` / autonomous agent tool sandbox** runs need Linux user namespaces and two
Docker options, as documented in [`seccomp/README.md`](seccomp/README.md):

```bash
--security-opt seccomp=/etc/loophole/seccomp.json
--security-opt systempaths=unconfined
```

`systempaths=unconfined` is parsed **only by the Docker CLI** (`docker run` / `docker create`); it
turns off Docker's masked/read-only `/proc` + `/sys` submounts that otherwise make bubblewrap's
fresh procfs mount fail with `Can't mount proc on /proc: Operation not permitted`. CapRover deploys
apps as Docker Swarm services, and the Swarm `TaskSpec.ContainerSpec` API has no
`MaskedPaths`/`ReadonlyPaths` fields and no `--security-opt` flag. Setting the seccomp profile
through a *Service Update Override* (see below) is possible, but the masked paths remain, so the
bubblewrap sandbox still fails on a stock CapRover/Swarm deployment as of Docker 29.

What **does** work in CapRover: the web UI, REST/SSE API, asset catalog, deterministic vector
pipeline, embedded lab testnets, live read-only contract capture, report exports, the shared
Chromium browser and browser tools. For autonomous runs that execute `sandbox_exec` (or any
bubblewrap-based custom vector), run the container with `docker run`/Docker Compose on a VPS
instead (§2), or wait until Docker exposes masked/read-only path control for Swarm services.

If you still want the seccomp profile applied to a CapRover service, set it in **App Configs →
Service Update Override** (Docker ≥ 25, CapRover ≥ 1.14.1; older CapRover versions may drop the
override — see [caprover/one-click-apps#1413](https://github.com/caprover/one-click-apps/pull/1413)):

```bash
# base64-encode the profile (Linux)
base64 -w0 seccomp/loophole-bwrap.json
```

```json
{
  "TaskTemplate": {
    "ContainerSpec": {
      "Privileges": {
        "Seccomp": { "Mode": "custom", "Profile": "<base64 output above>" },
        "AppArmor": { "Mode": "disabled" }
      }
    }
  }
}
```

`AppArmor: {"Mode": "disabled"}` maps to `--security-opt apparmor=unconfined` and is only needed on
AppArmor-enabled hosts (typical Ubuntu VPS); NixOS does not enable AppArmor by default.

## 2. Standalone Docker / VPS with full sandbox support

Use `docker run` (verified; no `--cap-add`, `--privileged` or `--device` needed):

```bash
docker run -d --name loophole --restart unless-stopped \
  -p 8787:8787 \
  -v loophole-data:/data \
  --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
  --security-opt systempaths=unconfined \
  -e LOOPHOLE_LLM_BASE_URL=https://api.deepseek.com/v1 \
  -e LOOPHOLE_LLM_API_KEY=sk-... \
  -e LOOPHOLE_LLM_MODEL=deepseek-chat \
  ghcr.io/free-network/loophole:latest
```

- On **AppArmor-enabled hosts** (typical Ubuntu/Debian VPS) add `--security-opt apparmor=unconfined`;
  Docker's `docker-default` AppArmor profile contains `deny mount,`. NixOS does not need it.
- Keep the container unprivileged: **do not** add `--cap-add SYS_ADMIN` or `--privileged`; they are
  not a substitute for either option and weaken isolation.
- `systempaths=unconfined` is a Docker-CLI option. Docker Compose 5.8.1 accepts both entries under
  `security_opt` (verified); older Compose releases that forward unknown options to the daemon may
  reject it — use `docker run` or test your Compose version.
- Optional Freenet source reference (mounted read-only at `/freenet-src` in agent sandboxes):

  ```bash
  docker exec loophole /app/scripts/fetch-freenet-source.sh
  docker exec loophole freenet-loophole sandbox check
  ```

  `sandbox check` should report `ok: true` (toolbox, bwrap, user namespaces, source mount).
- For agent `nix` inside the sandbox (`allow_nix: true`), a Nix daemon must be reachable in the
  container (mount the host `/nix` + `/nix/var/nix/daemon-socket` or run `nix-daemon` inside); the
  default sandbox runs (`allow_nix: false`) work without it.

## 3. Configuration (environment variables)

Set these under **App Configs → Environmental Variables** (CapRover) or `-e` / Compose
`environment:`. The image already bakes in the storage paths, binaries, toolbox, subnet and
Chromium, so only the LLM key/node URL/optional tuning need setting. Real environment variables
win over `.env`; the image sets `LOOPHOLE_DATA_DIR=/data`, `LOOPHOLE_ADDR=0.0.0.0:8787`,
`LOOPHOLE_SUBNET_DIR=/data/subnet`, `LOOPHOLE_CRATE_CACHE=/data/crate-cache`,
`LOOPHOLE_FREENET_SRC=/data/freenet-source`, `FREENET_BIN`, `FDEV_BIN`, `SUBNET_BIN`,
`BWRAP_BIN`, `LOOPHOLE_TOOLBOX`, and a safe `PATH`.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `LOOPHOLE_LLM_BASE_URL` | Yes (for LLM features) | `https://api.deepseek.com/v1` | OpenAI-compatible LLM API base URL |
| `LOOPHOLE_LLM_API_KEY` | Yes (for LLM features) | *(empty)* | LLM API key (`DEEPSEEK_API_KEY` / `OPENAI_API_KEY` also accepted) |
| `LOOPHOLE_LLM_MODEL` | Yes (for LLM features) | `deepseek-chat` | Model name |
| `LOOPHOLE_REAL_NODE_URL` | Recommended | `ws://127.0.0.1:7509/v1/contract/command` | WS command URL of your existing live Freenet node (used **read-only** for contract capture GETs) |
| `LOOPHOLE_START_TESTNET` | No | `false` | Set `true` to auto-start an embedded isolated lab testnet on container boot |
| `LOOPHOLE_GATEWAYS` | No | `1` | Default gateways for lab testnets |
| `LOOPHOLE_PEERS` | No | `2` | Default peers for lab testnets |
| `LOOPHOLE_AUTONOMY` | No | `full` | Default run autonomy mode |
| `LOOPHOLE_TESTNET_TIMEOUT` | No | `90` | Testnet startup timeout in seconds |
| `PORT` | No | `8787` | HTTP listen port (`LOOPHOLE_ADDR` defaults to `0.0.0.0:${PORT}`) |
| `LOOPHOLE_DATA_DIR` | No | `/data` | Persistent data directory |
| `LOOPHOLE_FREENET_SRC` | No | `/data/freenet-source` | Freenet source reference checkout (mounted ro at `/freenet-src`) |
| `LOOPHOLE_BROWSER_DISABLED` | No | `0` | Set `1` to disable the shared Chromium browser |
| `RUST_LOG` | No | `info,freenet_loophole=info` | Tracing log filter |
| `LOOPHOLE_AGENT_MCP_TOKEN` | No | auto-generated in `/data/subnet/` | Internal bearer token for agent MCP bridge |
| `LOOPHOLE_AGENT_HOOK_TOKEN` | No | auto-generated in `/data/subnet/` | Internal bearer token for subagent-net policy hook |

### Connecting to an existing Freenet node on the same VPS

Loophole distinguishes between two Freenet roles:

- **Your existing live node (`LOOPHOLE_REAL_NODE_URL`)**: used **strictly read-only**
  (`WS Get{return_contract_code:true}`) for contract capture. Loophole never sends PUT/UPDATE
  mutations to it.
  - **If Freenet runs as another CapRover app**:
    `LOOPHOLE_REAL_NODE_URL=ws://srv-captain--<freenet-app-name>:7509/v1/contract/command`
  - **If Freenet runs natively on the VPS host** (standalone Docker):
    `LOOPHOLE_REAL_NODE_URL=ws://172.17.0.1:7509/v1/contract/command` (or `--network host`,
    `ws://127.0.0.1:7509/...`). Make sure the host node accepts connections from the Docker bridge
    and keep port `7509` firewalled from the public internet.
  - **If behind TLS/reverse proxy**: `wss://<your-node-host>/v1/contract/command`.
- **Internal lab testnets**: isolated local loopback nodes spawned inside the Loophole container
  using the bundled `freenet`/`fdev` binaries (`v1.0.0`). All mutating attack vectors run
  exclusively against these throwaway lab testnets.

## 4. Publishing / building images with Nix and GitHub Actions

- Local: `nix build .#dockerImage`; `docker load -i result`; optionally `docker push` a retagged
  image.
- CI: `.github/workflows/docker.yml` builds on native `ubuntu-24.04` (amd64) and
  `ubuntu-24.04-arm` (arm64) runners, loads the Nix archive, pushes one immutable per-architecture
  manifest `sha-<short>-<arch>`, then assembles the multi-arch tags listed above. The workflow only
  pushes from `main`, `caprover` and `v*` tags; pull requests build/load without pushing.
- The image is reproducible (pinned nixpkgs, hash-pinned Freenet release tarballs, fixed
  timestamps). No Docker daemon is needed to *build* it—only to load/push the archive.
- Verify the sandbox wiring with the NixOS test:

  ```bash
  nix build .#checks.x86_64-linux.docker-sandbox
  ```

  It loads the Nix-built image into a NixOS VM with Docker, runs it with the seccomp profile and
  `systempaths=unconfined`, and drives a full autonomous run under a mock LLM that calls
  `tools.sandbox_exec` (bubblewrap + Nix toolbox) and asserts the sandbox marker.
  See [`docs/NIX.md`](docs/NIX.md) and [`seccomp/README.md`](seccomp/README.md).
