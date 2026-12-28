# Seccomp profile for bubblewrap in the Nix-built Docker image

`seccomp/loophole-bwrap.json` is a Docker seccomp profile that lets the non-setuid nixpkgs
`bubblewrap` create its sandbox inside the Nix-built Loophole container. Normal sandboxes need
**only the profile**:

```console
docker run --rm \
  --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
  -p 8787:8787 -v loophole-data:/data \
  freenet-loophole:latest
```

**No `--cap-add`, `--privileged`, `--device`, `--sysctl` or `--security-opt systempaths=unconfined`
is needed for normal sandboxes.** (`systempaths=unconfined` is only needed for `allow_nix`
sandboxes, which mount `/proc`; see §3. The image disables agent `nix` by default, so normal
sandboxes — including the Docker image — never mount `/proc`.)

This was verified on NixOS with Docker 29.10.1 (moby), Linux 6.18.67, using the nixpkgs
`bubblewrap` 0.13.1 shipped by this repo's Nix image and the repo toolbox
(`/nix/store/2csgnhm…-loophole-toolbox`). The full `dockerImage` + NixOS test wiring lives in
`nix/tests/docker-sandbox.nix`; this file documents the flags, the reasons and the evidence.

---

## 1. What fails with Docker's default seccomp

nixpkgs `bubblewrap` is **not setuid**. With the sandbox argv built by
`src/sandbox/exec.rs` (`--unshare-all`, bind mounts, `--dev`, …) it creates a user namespace and
gets `CAP_SYS_ADMIN` inside that new namespace for the mount setup.

Docker 29's default seccomp profile is **capability-aware** (the `includes.caps` /
`excludes.caps` rules in `moby/profiles`). A default container has no `CAP_SYS_ADMIN`, so the
effective profile:

- blocks `clone(2)` with namespace flags (the `clone` masked rule only allows
  `(flags & 0x7E020000) == 0`), and makes `clone3` return `ENOSYS`;
- drops the `CAP_SYS_ADMIN`-gated rules for `unshare`, `mount`, `umount`, `umount2`, `setns`,
  `mount_setattr`, `move_mount`, `open_tree`, …;
- never allows `pivot_root` (it is not in the allowlist at all, even with `CAP_SYS_ADMIN`).

So the first failure is `bwrap: No permissions to create a new namespace …`; adding
`--cap-add SYS_ADMIN` only moves the failure to `bwrap: pivot_root: Operation not permitted`.

`bubblewrap` 0.13.x (the version in this repo's nixpkgs/image) additionally applies recursive
bind-mount attributes with **`mount_setattr(2)`** instead of remounting via `mount(2)`. That syscall
is also in Docker's `CAP_SYS_ADMIN`-gated group, so the profile must allow it as well; without it
0.13.1 fails with `mount_setattr() failed at "/newroot": Operation not permitted`.

Because bwrap creates its own user namespace, kernel permission checks for mount/pivot_root are
satisfied there; **seccomp filters are checked independently of capabilities**, so the syscalls
must be explicitly allowlisted.

## 2. `/proc` and `--security-opt systempaths=unconfined`

Normal `sandbox_exec` sandboxes do **not** mount `/proc`: `build_bwrap_args` emits `--proc /proc`
only when the run enables agent `nix` (`allow_nix: true`), because the `nix` client reads
`/proc/self/exe`. Docker's default OCI spec creates masked/read-only child mounts under `/proc`
and `/sys`; mounting a **fresh procfs** from a non-initial user namespace is rejected by the
kernel's `mount_too_revealing()` check when those locked child mounts would be revealed. With
`--proc /proc` this produces:

```text
bwrap: Can't mount proc on /proc: Operation not permitted
```

That check is independent of seccomp/capabilities. `--security-opt systempaths=unconfined` (a
Docker **CLI** option that sets `HostConfig.MaskedPaths=[]`/`ReadonlyPaths=[]`) is required **only
when `/proc` is mounted**. Without `--proc /proc`, the seccomp profile alone is sufficient
(verified: profile-only passes; profile-only + `--proc` fails; profile + `systempaths=unconfined`
+ `--proc` passes). See §7 for the matrix.

Consequences:

- **Docker image / CapRover / Swarm:** the image sets `LOOPHOLE_ALLOW_AGENT_NIX=0`; normal
  sandboxes have no `/proc`, so the seccomp profile alone works — including via the Swarm Service
  Update Override (§5), where `systempaths=unconfined` is not available.
- **Hosts with a Nix daemon:** `allow_nix: true` sandboxes still mount `/proc` (needed by nix) and
  `--bind /nix /nix` + the daemon socket. When the workbench itself runs directly on the host (the
  NixOS module), Docker's masked paths do not exist, so this works with the profile alone. If you
  run such a workbench inside Docker, add `--security-opt systempaths=unconfined`.

Docker image details: the container has no `/nix/var/nix` (no daemon socket, no store DB), so
`nix eval/build` cannot work in the image even with `/proc`; `allow_nix: true` requests are rejected
with a clear error. `nix --version` works when `/proc` is mounted, but `nix store ping` fails with
`cannot connect to socket at '/nix/var/nix/daemon-socket/socket'`.

## 3. What the profile contains

`seccomp/loophole-bwrap.json` is an allowlist profile (default action `SCMP_ACT_ERRNO`, errno
`EPERM`), derived from Docker's default seccomp profile as shipped in **moby v27.5.1**
(`profiles/seccomp/default.json`), with `defaultAction`, `defaultErrnoRet`, `archMap`,
socket/personality rules and `includes`/`excludes` capability filtering preserved.

Added unconditional `SCMP_ACT_ALLOW` rules:

| Syscall(s) | Why |
| --- | --- |
| `clone` | bwrap creates its namespaces with `clone(CLONE_NEWUSER\|CLONE_NEWNS\|CLONE_NEWPID\|CLONE_NEWIPC\|CLONE_NEWUTS\|CLONE_NEWNET\|CLONE_NEWCGROUP\|SIGCHLD)`. Docker's default only allows non-namespace `clone` without `CAP_SYS_ADMIN`. |
| `mount`, `umount`, `umount2` | bwrap mounts the read-only rootfs, tmpfs, dev and (for `allow_nix`) proc inside its mount namespace and unmounts the old root. |
| `mount_setattr` | bwrap ≥ 0.13 (nixpkgs bubblewrap **0.13.1** in this repo's image) applies recursive read-only/nosuid/nodev bind-mount attributes with `mount_setattr(2)`. Not needed by 0.12.0; required by 0.13.1. |
| `pivot_root` | bwrap switches into the assembled sandbox root with `pivot_root(2)`. Never allowed by Docker's default profile. |
| `unshare` | bwrap has `unshare(CLONE_NEWUSER)` / `unshare(CLONE_NEWPID)` code paths; not exercised by the current `--unshare-all` argv. Included for robustness. |
| `setns` | bwrap uses `setns(2)` only with `--userns` / `--pidns`; not exercised by the current argv. Included for robustness. |

Empirically required by the current argv (removing any one fails):

| Rule removed | Failure |
| --- | --- |
| `clone` | `bwrap: No permissions to create a new namespace …` |
| `mount` | `bwrap: Failed to make / slave: Operation not permitted` |
| `umount2` | `bwrap: unmount old root: Operation not permitted` |
| `pivot_root` | `bwrap: pivot_root: Operation not permitted` |
| `mount_setattr` (0.13.1 only) | `bwrap: Can't bind mount / on /: mount_setattr() failed at "/newroot": Operation not permitted` |

`clone3` is intentionally left at Docker's default (`ENOSYS` without `CAP_SYS_ADMIN`); bwrap
0.12/0.13 uses `clone(2)`, and glibc falls back to `clone(2)` on `ENOSYS`. The profile does not add
Linux capabilities and does not make Docker's capability-gated rules unconditional.

## 4. Exact flags and host requirements

```console
docker run --rm \
  --security-opt seccomp=/etc/loophole/seccomp.json \
  -p 8787:8787 -v loophole-data:/data \
  freenet-loophole:latest
```

- **`--cap-add` / `--privileged` / `--device` / `--sysctl`: not needed.** bwrap gets
  `CAP_SYS_ADMIN` in its own user namespace. Adding `--cap-add SYS_ADMIN` is not a substitute for
  the profile (`pivot_root` still fails) and is not a substitute for `systempaths=unconfined` when
  `/proc` is mounted (`proc` mount still fails).
- **`--security-opt systempaths=unconfined`: only for `allow_nix` sandboxes that mount `/proc`.**
  Normal sandboxes (and the Docker image, which disables agent nix) do not need it. It is parsed
  by the Docker CLI (`docker run`/`docker create`) and cannot be set on Docker Swarm services.
- **AppArmor hosts (typical Ubuntu/Debian CapRover VPS):** Docker's `docker-default` AppArmor
  profile contains `deny mount,`, so bwrap cannot mount anything. Add
  `--security-opt apparmor=unconfined` there (Swarm: `Privileges.AppArmor.Mode=disabled`). On
  NixOS AppArmor is not enabled by default (`docker info` Security Options shows only `seccomp`
  and `cgroupns`), so neither the NixOS host nor the NixOS test VM needs it.
- **Verified on:** Docker 29.10.1 on NixOS (Linux 6.18.67), and the NixOS test VM (Docker 29.10.2,
  NixOS test kernel). The profile base (moby v27.5.1) is understood by Docker ≥ 20.10; the Swarm
  seccomp override needs Docker ≥ 25 / CapRover ≥ 1.14.1.
- **Profile path:** for `docker run`/`docker create` (and Compose), the Docker **CLI** reads the
  profile file from the path given to `seccomp=`, compacts the JSON and sends the content to the
  daemon. The path therefore has to exist where the CLI runs (in the NixOS test: inside the VM,
  where the test installs it at `/etc/loophole/seccomp.json`). For Swarm services see §5 (the
  profile is sent inline).
- **Docker Compose:** Compose 5.8.1 accepts `seccomp=...` under `security_opt` (verified):
  ```yaml
  security_opt:
    - seccomp=/etc/loophole/seccomp.json
  ```
- **Image requirement — `/tmp`:** bwrap mounts its staging tmpfs on `/tmp`, so the image root must
  contain `/tmp`. The repo's `dockerImage` creates it in `extraCommands`
  (`mkdir -p app data tmp root`). A bare `dockerTools` image without `/tmp` fails with
  `bwrap: Failed to mount tmpfs: No such file or directory` even when seccomp is correct.
- **No daemon configuration is required:** no `daemon.json` change, no `userns-remap`, no
  `--userns=host` change. The host kernel must permit unprivileged user namespaces (NixOS default
  `security.allowUserNamespaces = true`; on older Debian/Ubuntu ensure
  `kernel.unprivileged_userns_clone=1`; on Ubuntu 24.04+ check
  `kernel.apparmor_restrict_unprivileged_userns`).
- **Resource limits** do not interact with the profile: sandbox probes pass with
  `--memory 512m --pids-limit 128 --cpus 1`.

## 5. CapRover / Docker Swarm

CapRover deploys apps as **Docker Swarm services**. Swarm has no `--security-opt` CLI flag, but
it can set the seccomp profile inline through the service's
`TaskTemplate.ContainerSpec.Privileges.Seccomp` (Docker ≥ 25, CapRover ≥ 1.14.1; older CapRover
versions may drop the override — see
[caprover/one-click-apps#1413](https://github.com/caprover/one-click-apps/pull/1413)). The Swarm
API takes the profile **inline** (`Profile` is `[]byte`, i.e. base64 in the update JSON). Paste
this into **App Configs → Service Update Override**:

```console
# one-line base64 of the profile (Linux)
base64 -w0 seccomp/loophole-bwrap.json
```

```json
{
  "TaskTemplate": {
    "ContainerSpec": {
      "Privileges": {
        "Seccomp": {
          "Mode": "custom",
          "Profile": "<base64 output above>"
        },
        "AppArmor": { "Mode": "disabled" }
      }
    }
  }
}
```

`AppArmor: {"Mode": "disabled"}` maps to `apparmor=unconfined` and is required on AppArmor-enabled
hosts (typical Ubuntu VPS); NixOS does not need it.

**The bwrap sandbox works under this override** with the default image: normal sandboxes do not
mount `/proc`, so the profile alone is enough. `systempaths=unconfined` is not needed. The only
remaining Swarm limitation is agent `nix`: `allow_nix` sandboxes mount `/proc` and would need
`systempaths=unconfined`, which Swarm cannot set — and the image has no Nix daemon/store DB, so
agent `nix` is disabled there anyway (`LOOPHOLE_ALLOW_AGENT_NIX=0`, `allow_nix` requests
rejected).

Caveats:

- If the CapRover version silently drops the Service Update Override, bwrap fails with
  `No permissions to create a new namespace`; check `docker service inspect` / the service update
  response and upgrade CapRover/Docker.
- An advanced workaround for hosts that cannot set the seccomp override at all (not recommended):
  `TaskTemplate.ContainerSpec.CapabilityAdd: ["CAP_SYS_ADMIN"]` (or `docker run --cap-add
  SYS_ADMIN`) plus a wrapper that unmounts Docker's masked/read-only paths before bwrap runs. That
  grants `CAP_SYS_ADMIN` in the initial user namespace and substantially weakens container
  isolation; prefer the seccomp override.

## 6. NixOS test notes (`nix/tests/docker-sandbox.nix`)

- VM: `virtualisation.docker.enable = true` and `docker.storageDriver = "overlay2"` are enough.
  NixOS's kernel allows unprivileged user namespaces by default; no `--sysctl`, `--cap-add`,
  `--privileged` or AppArmor disable is needed. AppArmor is off in the VM.
- The test installs the profile at `/etc/loophole/seccomp.json` via
  `environment.etc."loophole/seccomp.json".source = seccompProfile;` and runs:

  ```console
  docker run --detach --name loophole-docker-sandbox --network host \
    --security-opt seccomp=/etc/loophole/seccomp.json \
    --volume /var/lib/loophole:/data \
    --env LOOPHOLE_ALLOW_AGENT_NIX=0 ... freenet-loophole:latest
  ```

  No `systempaths=unconfined` (the sandbox does not mount `/proc`), no capabilities and no
  privileged mode. `--network host` is only used so the container can reach the mock LLM on the
  VM's loopback; bwrap still creates its own network namespace due to `--unshare-all`.
- The test loads the image with `docker load --input <dockerImage tar>`, asserts
  `/api/health.agent_nix_enabled == false`, and exercises a real `tools.sandbox_exec` (bwrap + Nix
  FHS toolbox, nixpkgs bubblewrap 0.13.1) end-to-end, which also covers the `mount_setattr` rule.
- If the test fails with `No permissions to create a new namespace`, the seccomp profile was not
  applied/read (check the path on the VM). `Can't mount proc on /proc` means an `allow_nix`
  sandbox is mounted `/proc` without `systempaths=unconfined` — normal runs should not hit this.

## 7. Reproduction and observed results

Test setup: Docker 29.10.1 on NixOS (Linux 6.18.67); the Nix-built `freenet-loophole:latest`
image (nixpkgs bubblewrap 0.13.1, repo toolbox). `BWRAP` is `$BWRAP_BIN`
(`/nix/store/…-bubblewrap-0.13.1/bin/bwrap`).

```console
# 1. Docker default seccomp — FAILS (namespaces still blocked)
$ docker run --rm --entrypoint /bin/bash freenet-loophole:latest -c \
    'exec "$BWRAP_BIN" --unshare-all --ro-bind / / --dev /dev --die-with-parent /bin/true'
bwrap: No permissions to create a new namespace, ...
exit=1

# 2. Profile alone, NORMAL sandbox args — PASSES (no /proc, no systempaths, no caps)
$ docker run --rm --entrypoint /bin/bash \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    freenet-loophole:latest -c \
    'exec "$BWRAP_BIN" --die-with-parent --new-session --unshare-all --ro-bind / / --dev /dev -- /bin/true'
exit=0

# 3. Profile alone, WITH --proc — FAILS at the fresh procfs mount (expected)
$ docker run --rm --entrypoint /bin/bash \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    freenet-loophole:latest -c \
    'exec "$BWRAP_BIN" --die-with-parent --new-session --unshare-all --ro-bind / / --dev /dev --proc /proc -- /bin/true'
bwrap: Can't mount proc on /proc: Operation not permitted
exit=1

# 4. Profile + systempaths=unconfined, WITH --proc — PASSES (allow_nix path)
$ docker run --rm --entrypoint /bin/bash \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    --security-opt systempaths=unconfined \
    freenet-loophole:latest -c \
    'exec "$BWRAP_BIN" --die-with-parent --new-session --unshare-all --ro-bind / / --dev /dev --proc /proc -- /bin/true'
exit=0

# 5. Default seccomp + systempaths=unconfined — FAILS (namespaces still blocked)
bwrap: No permissions to create a new namespace, ...
exit=1

# 6. Profile + --cap-add SYS_ADMIN (no systempaths), WITH --proc — FAILS at proc
bwrap: Can't mount proc on /proc: Operation not permitted
exit=1

# 7. Profile + --cap-add SYS_ADMIN + systempaths=unconfined — PASSES (capability unnecessary)
exit=0
```

What works without `/proc` (profile only): a full toolbox-equivalent bwrap sandbox (toolbox
`usr`/`etc` ro, `/nix/store` ro, tmpfs `/tmp`, `--dev /dev`, `/workspace`, `/skills`,
`/freenet-src`, `/crate-src`, `-- /usr/bin/sandbox-entry …`) ran:

```text
freenet --version        Freenet version: 1.0.0 (7907b3fce619)          exit 0
fdev --version           Freenet Development Tool 0.3.344             exit 0
python3 --version        Python 3.14.11                               exit 0
node --version           v26.15.1                                     exit 0
git --version            git version 2.56.1                           exit 0
jq --version             jq-1.8.2                                     exit 0
socat -V                 socat version 1.8.1.3                        exit 0
nix --version            error: reading symbolic link "/proc/self/exe": No such file or directory  exit 1
ps aux                   Error, do this: mount -t proc proc /proc     exit 47
```

With `--proc /proc` + `systempaths=unconfined` (the `allow_nix` layout) the full toolbox works:
`freenet`, `fdev`, `python3`, `node`, `git`, `jq`, `socat`, `nix --version` (`Nix 2.35.6+1`), plus
`/workspace` writes, loopback relay, and env scrub; `nix store ping` still fails in the container
(`cannot connect to socket at '/nix/var/nix/daemon-socket/socket'`) because the image has no Nix
daemon/store DB — hence agent nix is disabled there. The earlier full probe under
`--security-opt seccomp=… --security-opt systempaths=unconfined` (no caps) covered the full
`build_bwrap_args` layout and resource limits (`--memory 512m --pids-limit 128 --cpus 1`).

### 7.1 Real `dockerImage` verification

The rebuilt image (`nix build .#dockerImage`, with `LOOPHOLE_ALLOW_AGENT_NIX=0` and no `/proc` in
normal sandboxes) was verified on the host and in the NixOS VM:

- **Host, profile only** (`docker run --rm --entrypoint /bin/bash --security-opt
  seccomp="$PWD/seccomp/loophole-bwrap.json" -v <freenet-core>:/data/freenet-source:ro …`):
  `freenet-loophole sandbox check` → `"ok": true`, all 9 checks pass (toolbox, bwrap 0.13.1,
  freenet source, host loopback blocked, env scrubbed, toolbox tools, freenet source mount,
  crate-src mount, probe). No `systempaths=unconfined`, no `--cap-add`, no `--privileged`.
- **Host, workbench under the profile only**: `/api/health` → `"ok":true,
  "agent_nix_enabled":false`; `POST /api/runs` with `"allow_nix":true` is rejected with
  `agent nix (allow_nix) is disabled on this server (LOOPHOLE_ALLOW_AGENT_NIX=0); …`.
- **NixOS test** (`nix build .#checks.x86_64-linux.docker-sandbox`): **passed** (`EXIT=0`);
  container started with only `--security-opt seccomp=/etc/loophole/seccomp.json`; image load
  ~246 s, container start + health ~5 s, full autonomous run 6.1 s:
  `FULL_RUN_OK run=run_0a649d4964cb status=completed goals_proven=1 goals_abandoned=1
  sandbox_ok=1 facts=1 marker=LOOPHOLE_SANDBOX_OK`. The test asserts
  `/api/health.agent_nix_enabled == false`.
- The image's own `docker inspect` env contains `LOOPHOLE_ALLOW_AGENT_NIX=0`; it has no
  `/nix/var/nix` (no daemon socket/store DB), which is why agent nix is disabled.

## 8. Files and versions

- `seccomp/loophole-bwrap.json` — the profile (37 `syscalls` rules, `archMap` for
  x86_64/x86/x32, aarch64/arm and others). SHA-256:
  `3a02a7ad240f351b875ce82872b750d64e45e75047c9ee7e4aaeb525f9a5db70`.
- `seccomp/README.md` — this file.
- `nix/tests/docker-sandbox.nix` — NixOS test using the profile alone;
  `nix build .#checks.x86_64-linux.docker-sandbox`.

Caveats / version notes:

- Kernel: the procfs userns mount restriction (`FS_USERNS_MOUNT_RESTRICTED`) is present in the
  tested 6.18.67 kernel. `systempaths=unconfined` is only required when `/proc` is mounted
  (`allow_nix`); normal sandboxes are unaffected.
- Docker: verified on 29.10.1/29.10.2. The profile base is moby v27.5.1's default profile; Docker
  ≥ 20.10 understands the `archMap`/`includes`/`excludes` format. Docker 29's own default profile
  additionally allows a few newer syscalls (none needed by bwrap or the tested toolbox).
- bubblewrap: 0.12.0 and 0.13.1 tested. 0.13.1 requires `mount_setattr`; older versions use
  `mount` only. The profile allows both.
- AppArmor: not enabled on the tested NixOS host; `apparmor=unconfined` (Swarm:
  `Privileges.AppArmor.Mode=disabled`) is documented for AppArmor-enabled hosts but was not
  exercised here.
- CapRover/Swarm: the seccomp Service Update Override requires Docker ≥ 25 / CapRover ≥ 1.14.1 and
  was not tested against a live Swarm cluster here; the NixOS test covers `docker run` with the
  same profile and sandbox argv. Agent `nix` is disabled in the image and rejected when
  `LOOPHOLE_ALLOW_AGENT_NIX=0`.
