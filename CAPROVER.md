# CapRover Deployment Guide

Deploy `freenet-loophole` on CapRover from the `caprover` branch using the repository's `captain-definition` and multi-stage `Dockerfile`.

## 1. Create the App in CapRover

1. Create a new app (e.g. `loophole`) with **Has Persistent Data** enabled.
2. Under **Deployment -> Method 3: Deploy from Github/Bitbucket/Gitlab**:
   - Repository: `https://github.com/scobru/loophole`
   - Branch: `caprover`
3. Under **HTTP Settings**:
   - **Container HTTP Port**: `8787`
   - **Enable HTTPS**: recommended (required for secure access)
   - **Websocket Support**: **ON**
   - **Enable HTTP Basic Auth**: **ON**

> **Security warning:** Loophole has **no built-in authentication**. Always enable CapRover HTTP Basic Auth (or place it behind a trusted VPN / reverse-proxy auth) before exposing it on a public domain.

4. Under **App Configs -> Persistent Directories**:
   - **Path in App**: `/data` (stores SQLite DB, evidence blobs, contract assets, subnet state, and auto-generated tokens)

## 2. Environment Variables

Configure these under **App Configs -> Environmental Variables**:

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
| `RUST_LOG` | No | `info,freenet_loophole=info` | Tracing log filter |
| `LOOPHOLE_AGENT_MCP_TOKEN` | No | auto-generated in `/data/subnet/` | Internal bearer token for agent MCP bridge |
| `LOOPHOLE_AGENT_HOOK_TOKEN` | No | auto-generated in `/data/subnet/` | Internal bearer token for subagent-net policy hook |

### Connecting to an Existing Freenet Node on the Same VPS

Loophole distinguishes between two Freenet roles:

- **Your existing live node (`LOOPHOLE_REAL_NODE_URL`)**: used **strictly read-only** (`WS Get{return_contract_code:true}`) for contract capture. Loophole never sends PUT/UPDATE/mutations to it.
  - **If Freenet runs as another CapRover app**:
    ```env
    LOOPHOLE_REAL_NODE_URL=ws://srv-captain--<freenet-app-name>:7509/v1/contract/command
    ```
  - **If Freenet runs natively on the VPS host**:
    ```env
    LOOPHOLE_REAL_NODE_URL=ws://172.17.0.1:7509/v1/contract/command
    ```
    Make sure the host node accepts connections from the Docker bridge (not bound solely to `127.0.0.1`), and keep port `7509` firewalled from the public internet.
  - **If behind TLS/reverse proxy**: use `wss://<your-node-host>/v1/contract/command`.
- **Internal lab testnets**: isolated local loopback nodes spawned inside the Loophole container using the bundled `freenet` and `fdev` binaries (`v1.0.0`). All mutating attack vectors run exclusively against these throwaway lab testnets.

## 3. Low-RAM VPS Build Args

Compiling both `freenet-loophole` and the vendored `subnet` binary in Rust can be memory-intensive. If your VPS has limited RAM, pass Docker build args (via CapRover or custom build):

- `BUILD_SUBNET=false` — skips building the `subagent-net` sidecar binary (saves significant RAM and build time; vector runs, lab testnets, and UI are unaffected).
- `CARGO_BUILD_JOBS=2` — limits parallel Rust compiler jobs to reduce peak memory usage.
- `FREENET_VERSION=v1.0.0` — overrides the bundled `freenet`/`fdev` release tag downloaded from `freenet/freenet-core`.

## 4. Capabilities and Sandbox Notes

Out of the box in CapRover, the image includes:

- Web UI, REST API, SSE live events, and `/mcp` endpoint
- Bundled `freenet` and `fdev` binaries for isolated internal lab testnets
- Bundled Node.js 22 for Radica client-fold attack vectors (`FDA-R-07`, `FDA-R-08`, `FDA-R-09`)
- All Calliope/Radica attack vectors, vector-mode LLM runs, live read-only contract capture, and report exports

Full **autonomous `sandbox_exec` agent runs** additionally require Linux `bubblewrap` (`bwrap`) user namespaces and a built Nix FHS toolbox (`scripts/build-toolbox.sh` -> `LOOPHOLE_TOOLBOX`). Standard unprivileged CapRover Swarm containers do not enable nested user namespaces or ship the Nix toolbox, so those autonomous sandboxed runs are not supported in a default CapRover deployment.
