# Seccomp profile for bubblewrap in the Nix-built Docker image

`seccomp/loophole-bwrap.json` is a Docker seccomp profile that lets the non-setuid
nixpkgs `bubblewrap` create its sandbox inside the Nix-built Loophole container.
Use it **together with `--security-opt systempaths=unconfined`**:

```console
docker run --rm \
  --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
  --security-opt systempaths=unconfined \
  -p 8787:8787 -v loophole-data:/data \
  freenet-loophole:latest
```

**Both options are required; neither works alone.** Do **not** add
`--cap-add SYS_ADMIN`, `--privileged`, `--device` or `--sysctl` — none are
needed, and `--cap-add SYS_ADMIN` does not fix the problem anyway (see the
matrix below).

This was verified on NixOS with Docker 29.10.1 (moby), Linux 6.18.67, using the
nixpkgs `bubblewrap` shipped by this repo's Nix image (0.13.1) and, for
comparison, the host's 0.12.0. The repo's `nix build .#dockerImage` archive was
loaded and tested as well: under the two flags above, the workbench's own
`freenet-loophole sandbox check` reports `{"ok": true}` with all nine checks
passing and the workbench starts and serves `/api/health` (§7.1). The full
`dockerImage` + NixOS test wiring lives in `nix/tests/docker-sandbox.nix`; this
file documents the flags, the reasons and the evidence.

---

## 1. What fails with Docker's default seccomp

nixpkgs `bubblewrap` is **not setuid**. With the sandbox argv built by
`src/sandbox/exec.rs` (`--unshare-all`, bind mounts, `--proc`, `--dev`, …) it
creates a user namespace and gets `CAP_SYS_ADMIN` inside that new namespace for
the mount setup.

Docker 29's default seccomp profile is **capability-aware** (the `includes.caps` /
`excludes.caps` rules in `moby/profiles`). A default container has no
`CAP_SYS_ADMIN`, so the effective profile:

- blocks `clone(2)` with namespace flags (the `clone` masked rule only allows
  `(flags & 0x7E020000) == 0`), and makes `clone3` return `ENOSYS`;
- drops the `CAP_SYS_ADMIN`-gated rules for `unshare`, `mount`, `umount`,
  `umount2`, `setns`, `mount_setattr`, `move_mount`, `open_tree`, …;
- never allows `pivot_root` (it is not in the allowlist at all, even with
  `CAP_SYS_ADMIN`).

So the first failure is `bwrap: No permissions to create a new namespace …`;
adding `--cap-add SYS_ADMIN` only moves the failure to
`bwrap: pivot_root: Operation not permitted`.

`bubblewrap` 0.13.x (the version in this repo's nixpkgs) additionally applies
recursive bind-mount attributes with **`mount_setattr(2)`** instead of remounting
via `mount(2)`. That syscall is also in Docker's `CAP_SYS_ADMIN`-gated group, so
the profile must allow it as well; without it 0.13.1 fails with
`mount_setattr() failed at "/newroot": Operation not permitted`.

Because bwrap creates its own user namespace, kernel permission checks for
mount/pivot_root are satisfied there; **seccomp filters are checked
independently of capabilities**, so the syscalls must be explicitly allowlisted.

## 2. Why `--security-opt systempaths=unconfined` is also required

Docker's default OCI spec creates **masked / read-only child mounts** under
`/proc` and `/sys`:

- masked (tmpfs): `/proc/acpi`, `/proc/asound`, `/proc/interrupts`,
  `/proc/kcore`, `/proc/keys`, `/proc/scsi`, `/proc/timer_list`,
  `/sys/firmware`, `/sys/devices/virtual/powercap` (plus `/proc/bus`,
  `/proc/fs`, `/proc/irq`, `/proc/sys`, `/proc/sysrq-trigger` are read-only
  bind mounts).

`bubblewrap` always recursively bind-mounts the parent `/proc` into its staging
root (`bubblewrap.c`: *"Bind-mount proc so /proc/self/fd/N paths work for
fd-based mount() calls"*) and then mounts a fresh procfs for `--proc /proc` in
its new user/mount/PID namespace.

Recent kernels (including the tested 6.18.67) mark procfs as
`FS_USERNS_MOUNT_RESTRICTED` (`fs/proc/root.c`). Mounting a fresh procfs from a
non-initial user namespace is
rejected with `EPERM` when the existing visible proc mount has child mounts that
would be revealed (`mount_too_revealing()` / `mnt_already_visible()` in
`fs/namespace.c`); the masked/read-only mounts inherited into bwrap's
less-privileged mount namespace are locked and cover non-empty directories. The
result is:

```text
bwrap: Can't mount proc on /proc: Operation not permitted
```

This is a kernel/mount-namespace check, **not** a seccomp or capability check.
It is independent of the profile:

- `--security-opt seccomp=unconfined --cap-add SYS_ADMIN --security-opt apparmor=unconfined`
  still fails at the proc mount;
- `--privileged` works only because it drops the masked/read-only paths (and
  everything else);
- `--security-opt systempaths=unconfined` removes the masked/read-only paths and
  makes the proc mount succeed.

`systempaths=unconfined` is a **client-side** Docker CLI option for
`docker run`/`docker create` (`parseSystemPaths` in `docker/cli`
`cli/command/container/opts.go`): it sets `HostConfig.MaskedPaths = []` and
`HostConfig.ReadonlyPaths = []`. It is not a seccomp feature and cannot be
expressed by the seccomp JSON. Hence the profile cannot replace it, and
`systempaths=unconfined` alone leaves the namespace/mount syscalls blocked.

## 3. What the profile contains

`seccomp/loophole-bwrap.json` is an allowlist profile (default action
`SCMP_ACT_ERRNO`, errno `EPERM`), derived from Docker's default seccomp profile
as shipped in **moby v27.5.1** (`profiles/seccomp/default.json`), with the
default `defaultAction`, `defaultErrnoRet`, `archMap`, socket/personality rules
and `includes`/`excludes` capability filtering preserved.

The v27.5.1 base is a subset of Docker 29.10.1's default base syscall list
(Docker 29 adds `getxattrat`, `listmount`, `listxattrat`, `mseal`,
`removexattrat`, `setxattrat`, `statmount`, `uretprobe` — none are needed by
bwrap or the toolbox), and the `archMap` + `includes`/`excludes` format has been
understood by Docker since at least 20.10, so the profile also loads on older
Docker versions used by CapRover hosts. It was verified with Docker 29.10.1.

Added unconditional `SCMP_ACT_ALLOW` rules:

| Syscall(s) | Why |
| --- | --- |
| `clone` | bwrap creates its namespaces with `clone(CLONE_NEWUSER\|CLONE_NEWNS\|CLONE_NEWPID\|CLONE_NEWIPC\|CLONE_NEWUTS\|CLONE_NEWNET\|CLONE_NEWCGROUP\|SIGCHLD)`. Docker's default only allows non-namespace `clone` without `CAP_SYS_ADMIN`. |
| `mount`, `umount`, `umount2` | bwrap mounts the read-only rootfs, tmpfs, proc and dev inside its mount namespace and unmounts the old root. |
| `mount_setattr` | bwrap ≥ 0.13 (nixpkgs bubblewrap **0.13.1** in this repo's image) applies recursive read-only/nosuid/nodev bind-mount attributes with `mount_setattr(2)`. Not needed by 0.12.0, required by 0.13.1. |
| `pivot_root` | bwrap switches into the assembled sandbox root with `pivot_root(2)`. Never allowed by Docker's default profile. |
| `unshare` | bwrap has `unshare(CLONE_NEWUSER)` / `unshare(CLONE_NEWPID)` code paths; not exercised by the current `--unshare-all` argv. Included for robustness. |
| `setns` | bwrap uses `setns(2)` only with `--userns` / `--pidns`; not exercised by the current argv. Included for robustness. |

Empirically required by the current sandbox argv (removing any one fails):

| Rule removed | Failure |
| --- | --- |
| `clone` | `bwrap: No permissions to create a new namespace …` |
| `mount` | `bwrap: Failed to make / slave: Operation not permitted` |
| `umount2` | `bwrap: unmount old root: Operation not permitted` |
| `pivot_root` | `bwrap: pivot_root: Operation not permitted` |
| `mount_setattr` (0.13.1 only) | `bwrap: Can't bind mount / on /: mount_setattr() failed at "/newroot": Operation not permitted` |

`clone3` is intentionally left at Docker's default (`ENOSYS` without
`CAP_SYS_ADMIN`); bwrap 0.12/0.13 uses `clone(2)`, and glibc falls back to
`clone(2)` on `ENOSYS`. The profile does not add any Linux capabilities and does
not make Docker's capability-gated rules unconditional (for example `bpf`,
`perf_event_open`, `kallsyms`-style syscalls stay gated; `chroot` stays gated on
`CAP_SYS_CHROOT`, which default Docker containers have).

## 4. Exact flags and host requirements

```console
docker run --rm \
  --security-opt seccomp=/etc/loophole/seccomp.json \
  --security-opt systempaths=unconfined \
  -p 8787:8787 -v loophole-data:/data \
  freenet-loophole:latest
```

- **`--cap-add` / `--privileged` / `--device`: not needed.** The default Docker
  capability set is sufficient; bwrap gets `CAP_SYS_ADMIN` in its own user
  namespace. Adding `--cap-add SYS_ADMIN` is not a substitute for the profile
  (`pivot_root` still fails) and is not a substitute for
  `systempaths=unconfined` (`proc` mount still fails).
- **`--sysctl`: not needed.** The `kernel.unprivileged_userns_clone` mentioned in
  bubblewrap's error text is a Debian/Ubuntu sysctl; it does not exist on
  current NixOS kernels. NixOS allows unprivileged user namespaces by default
  (`security.allowUserNamespaces = true`, `user.max_user_namespaces > 0`).
  On older Debian/Ubuntu hosts ensure `kernel.unprivileged_userns_clone=1`; on
  Ubuntu 24.04+ also check `kernel.apparmor_restrict_unprivileged_userns`.
- **AppArmor hosts (typical Ubuntu/Debian CapRover VPS):** Docker's
  `docker-default` AppArmor profile contains `deny mount,`, so bwrap cannot
  mount anything. Add `--security-opt apparmor=unconfined` there. On NixOS
  AppArmor is not enabled by default (`docker info` Security Options shows only
  `seccomp` and `cgroupns`), so neither the NixOS host nor the NixOS test VM
  needs it.
- **No daemon configuration is required:** no `daemon.json` change and no
  daemon-level userns-remap / `--userns` configuration. The host kernel must
  permit unprivileged user namespaces.
- **Profile path:** for `docker run`/`docker create` (and Compose), the Docker
  **CLI** reads the profile file from the path given to `seccomp=`, compacts the
  JSON and sends the content to the daemon. The path therefore has to exist
  where the CLI runs (in the NixOS test: inside the VM, where the test installs
  it at `/etc/loophole/seccomp.json`). For Swarm services see §5 (the profile is
  sent inline).
- **Docker Compose:** Compose 5.8.1 accepts both entries and applies them the
  same way (verified with the profile + bwrap 0.13.1):
  ```yaml
  security_opt:
    - seccomp=/etc/loophole/seccomp.json
    - systempaths=unconfined
  ```
  `systempaths=unconfined` is not a daemon option, so older Compose releases
  that forward `security_opt` verbatim to the daemon may reject it; test on
  your Compose version or use `docker run`.
- **Image requirement — `/tmp`:** bwrap mounts its staging tmpfs on `/tmp`, so
  the image root must contain `/tmp`. The repo's `dockerImage` creates it in
  `extraCommands` (`mkdir -p app data tmp root`). A bare `dockerTools` image
  without `/tmp` fails with `bwrap: Failed to mount tmpfs: No such file or
  directory` even when seccomp/systempaths are correct.
- Resource limits do not interact with the profile: the full sandbox test also
  passes with `--memory 512m --pids-limit 128 --cpus 1`.

## 5. CapRover / Docker Swarm caveat

CapRover deploys apps as **Docker Swarm services**, not `docker run` containers.
This matters for both options:

1. **Seccomp can be set in Swarm** via the service's
   `TaskTemplate.ContainerSpec.Privileges.Seccomp` (Docker ≥ 25, CapRover ≥
   1.14.1; older CapRover versions may drop the override silently — see
   [caprover/one-click-apps#1413](https://github.com/caprover/one-click-apps/pull/1413)).
   The Swarm API takes the profile **inline** (`Profile` is `[]byte`, i.e.
   base64 in the update JSON). Paste this into **App Configs → Service Update
   Override**:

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

   `AppArmor: {"Mode": "disabled"}` maps to `apparmor=unconfined` and is only
   needed on AppArmor-enabled hosts.

2. **`systempaths=unconfined` cannot be set in Swarm.** It is parsed only by the
   Docker CLI's `docker run`/`docker create` path (`parseSystemPaths` in
   `docker/cli`, `cli/command/container/opts.go`), which translates it into
   `HostConfig.MaskedPaths=[]` / `HostConfig.ReadonlyPaths=[]`. The Swarm API's
   `TaskSpec.ContainerSpec` has no `MaskedPaths`/`ReadonlyPaths`/`HostConfig`
   fields; `ContainerSpec.Privileges` only exposes `CredentialSpec`,
   `SELinuxContext`, `Seccomp`, `AppArmor` and `NoNewPrivileges`. In Docker
   29.10.1 `docker service create --help` has no `--security-opt`/`--seccomp`
   flag either.

**Consequence:** on a stock CapRover/Swarm deployment, even with the seccomp
override above, bwrap's `--proc /proc` mount fails with
`Can't mount proc on /proc: Operation not permitted` (the masked paths are still
applied). **Documentation for CapRover/Swarm must say that the bwrap sandbox is
not supported there with these flags until Docker exposes masked/read-only path
control for Swarm services (or CapRover adds a way to set it).** Standalone
`docker run` / `docker compose` on the VPS works with the two flags in §4.

Advanced workaround (verified only outside Swarm, **not recommended**): if the
service is given `CAP_SYS_ADMIN` via
`TaskTemplate.ContainerSpec.CapabilityAdd: ["CAP_SYS_ADMIN"]` (or `--cap-add
SYS_ADMIN` with `docker run`), the container can unmount Docker's masked /
read-only paths before bwrap runs (entrypoint or `BWRAP_BIN` wrapper), after
which the profile alone is enough even without `systempaths=unconfined`:

```console
docker run --rm --cap-add SYS_ADMIN \
  --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
  freenet-loophole:latest sh -c '
    for p in /proc/acpi /proc/asound /proc/interrupts /proc/kcore /proc/keys \
             /proc/scsi /proc/timer_list /proc/sys /proc/bus /proc/fs /proc/irq \
             /proc/sysrq-trigger /sys/firmware /sys/devices/virtual/powercap; do
      umount "$p" 2>/dev/null || true
    done
    exec ...   # start the workbench; bwrap then works
  '
```

This grants the container `CAP_SYS_ADMIN` in the initial user namespace, which
substantially weakens container isolation for an internet-facing workbench, and
requires an entrypoint/wrapper change. Prefer `systempaths=unconfined` with
`docker run` / Compose, or wait for Swarm support.

## 6. NixOS test notes (`nix/tests/docker-sandbox.nix`)

- VM: `virtualisation.docker.enable = true` and `docker.storageDriver =
  "overlay2"` are enough. NixOS's kernel allows unprivileged user namespaces by
  default; no `--sysctl`, `--cap-add`, `--privileged` or AppArmor disable is
  needed. AppArmor is off in the VM.
- The test installs the profile at `/etc/loophole/seccomp.json` via
  `environment.etc."loophole/seccomp.json".source = seccompProfile;` and runs:

  ```console
  docker run --detach --name loophole-docker-sandbox --network host \
    --security-opt seccomp=/etc/loophole/seccomp.json \
    --security-opt systempaths=unconfined \
    --volume /var/lib/loophole:/data ... freenet-loophole:latest
  ```

  `--network host` is only used so the container can reach the mock LLM on the
  VM's loopback; it is unrelated to bwrap/seccomp. bwrap still creates its own
  network namespace due to `--unshare-all`.
- The test loads the image with `docker load --input <dockerImage tar>` and
  exercises a real `tools.sandbox_exec` (bwrap + Nix FHS toolbox, nixpkgs
  bubblewrap 0.13.1) end-to-end, which also covers the `mount_setattr` rule.
- If the test fails with `Can't mount proc on /proc`, the `systempaths` option
  is missing; if it fails with `No permissions to create a new namespace`, the
  seccomp profile was not applied/read (check the path on the VM).

## 7. Reproduction and observed results

Test setup: Docker 29.10.1 on NixOS (Linux 6.18.67); a minimal Nix
`dockerTools.buildLayeredImage` containing nixpkgs `bubblewrap` 0.13.1 (+ busybox,
bash, coreutils, fakeNss) and, for the 0.12.0 checks, the host `/nix/store`
bind-mounted into `busybox:latest`. In the commands below `BWRAP` is the image's
`pkgs.bubblewrap/bin/bwrap` (`/nix/store/…-bubblewrap-0.13.1/bin/bwrap`); the
tiny image needs `mkdir -p /tmp` first (the repo image ships `/tmp`). The repo
image sets `BWRAP_BIN` to the same binary.

```console
# 1. Docker default seccomp (no security opts) — FAILS
$ docker run --rm loophole-bwrap-seccomp-test:latest \
    sh -c 'mkdir -p /tmp && $BWRAP --unshare-all --ro-bind / / --dev /dev \
           --proc /proc --die-with-parent /bin/true'
bwrap: No permissions to create a new namespace, likely because the kernel does not allow non-privileged user namespaces. ...
exit=1

# 2. Default seccomp + systempaths=unconfined — FAILS (namespaces still blocked)
$ docker run --rm --security-opt systempaths=unconfined loophole-bwrap-seccomp-test:latest ...
bwrap: No permissions to create a new namespace, ...
exit=1

# 3. Default seccomp + --cap-add SYS_ADMIN (no profile) — FAILS
$ docker run --rm --cap-add SYS_ADMIN -v /nix/store:/nix/store:ro busybox:latest \
    /nix/store/...-bubblewrap-0.12.0/bin/bwrap --unshare-all --ro-bind / / \
    --dev /dev --proc /proc --die-with-parent /bin/true
bwrap: pivot_root: Operation not permitted
exit=1

# 4. seccomp=unconfined + SYS_ADMIN + apparmor=unconfined (no systempaths) — FAILS
bwrap: Can't mount proc on /proc: Operation not permitted
exit=1

# 5. Profile alone (no systempaths) — FAILS at proc
$ docker run --rm --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    loophole-bwrap-seccomp-test:latest \
    sh -c 'mkdir -p /tmp && $BWRAP --unshare-all --ro-bind / / --dev /dev \
           --proc /proc --die-with-parent /bin/true'
bwrap: Can't mount proc on /proc: Operation not permitted
exit=1

# 6. Profile + systempaths=unconfined, NO caps — PASSES
$ docker run --rm --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    --security-opt systempaths=unconfined loophole-bwrap-seccomp-test:latest \
    sh -c 'mkdir -p /tmp && $BWRAP --unshare-all --ro-bind / / --dev /dev \
           --proc /proc --die-with-parent /bin/true'
exit=0

# 7. Same with --cap-add SYS_ADMIN — PASSES (capability unnecessary)
exit=0

# 8. Same with seccomp=unconfined (no caps) — PASSES (diagnostic only)
exit=0
```

Full sandbox-equivalent test with the real toolbox layout — the argv generated by
`src/sandbox/exec.rs::build_bwrap_args` (`--die-with-parent --new-session
--unshare-all`, toolbox `usr`/`etc` read-only, `/nix/store` read-only, tmpfs
`/tmp`, `--proc /proc`, `--dev /dev`, rw `/workspace`, ro `/skills`,
`/freenet-src`, `/crate-src`, `/run/loophole`, `-- /usr/bin/sandbox-entry …`)
under `--security-opt seccomp=… --security-opt systempaths=unconfined` (no caps):

```text
uid=0 gid=0 groups=0,65534
0          0          1              # /proc/self/uid_map
hello-from-sandbox                   # /workspace write
ro-binds-ok
Freenet version: 1.0.0 (7907b3fce619)
Freenet Development Tool 0.3.344
python-ok 3.14.10
v24.22.3
git version 2.56.1
jq-1.8.2
socat by Gerhard Rieger and contributors ...
nix (Nix) 2.35.6
NSpid:	38
Seccomp:	2
Seccomp_filters:	1
SANDBOX-TOOLBOX-OK
```

The same layout also passes with the repo-built toolbox (`nix build .#toolbox`)
and bwrap 0.13.1 (`REPO-TOOLBOX-0131-OK`; `node v26.15.1`, `nix 2.35.6+1`), and
the sandbox loopback works under the profile (`ip -o link show lo` shows
`LOOPBACK,UP,LOWER_UP`, `127.0.0.1/8`, python can bind a loopback port). It also
passes with bubblewrap 0.12.0 (host store + busybox) and under resource limits:

```console
$ docker run --rm --memory 512m --pids-limit 128 --cpus 1 \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    --security-opt systempaths=unconfined ...
```

```text
constrained-bwrap-ok
Seccomp:	2
Seccomp_filters:	1
128
```

The minimal Nix test image used for the 0.13.1 runs was built with
`dockerTools.buildLayeredImage` from the repo's nixpkgs, containing
`pkgs.bubblewrap` (0.13.1), `pkgs.busybox`, `pkgs.bashInteractive`,
`pkgs.coreutils`, `pkgs.cacert`, `pkgs.dockerTools.fakeNss` and
`config.Cmd = [ "/bin/sh" ]`; the repo's `nix build .#dockerImage` image contains
the same nixpkgs bubblewrap and toolbox and is the subject of the NixOS test in
§6.

### 7.1 Real `dockerImage` verification

The repo's Nix-built image (`nix build .#dockerImage`, `dockerTools.buildLayeredImage`,
3.25 GB loaded; `BWRAP_BIN` = nixpkgs bubblewrap 0.13.1,
`LOOPHOLE_TOOLBOX` = the repo toolbox) was loaded and tested on the host:

```console
$ docker load -i /nix/store/…-freenet-loophole.tar.gz
Loaded image: freenet-loophole:latest

# exact bwrap probe in the image, profile + systempaths, NO caps -> exit 0
$ docker run --rm --entrypoint /bin/bash \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    --security-opt systempaths=unconfined freenet-loophole:latest \
    -c 'exec "$BWRAP_BIN" --unshare-all --ro-bind / / --dev /dev --proc /proc \
        --die-with-parent /bin/true'
$ echo $?
0
```

The workbench's own sandbox doctor, run in the image with a Freenet source
checkout mounted read-only (the `sandbox check` JSON was elided to the check
names):

```console
$ docker run --rm --entrypoint /bin/bash \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    --security-opt systempaths=unconfined \
    -v /path/to/freenet-core:/data/freenet-source:ro \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory \
    -e GIT_CONFIG_VALUE_0='*' \
    freenet-loophole:latest -c 'freenet-loophole sandbox check'
{
  "ok": true,
  "checks": [
    {"name": "toolbox", "ok": true},
    {"name": "bwrap", "ok": true, "detail": "…-bubblewrap-0.13.1/bin/bwrap (bubblewrap 0.13.1)"},
    {"name": "freenet_source", "ok": true},
    {"name": "host_loopback_blocked", "ok": true},
    {"name": "env_scrubbed", "ok": true},
    {"name": "toolbox_tools", "ok": true},
    {"name": "freenet_source_mount", "ok": true},
    {"name": "crate_src_mount", "ok": true},
    {"name": "probe", "ok": true, "detail": "exit=Some(0) timed_out=false duration=…"}
  ]
}
```

Same image, same source mount, **profile only (no `systempaths=unconfined`)**:
exit 1 with `ok: false`; the bwrap probe fails (`host_loopback_blocked`,
`env_scrubbed`, `toolbox_tools`, `freenet_source_mount`, `crate_src_mount`,
`probe` all fail). **Docker default seccomp** (no flags): same failures; the
probe exits immediately (`No permissions to create a new namespace`). The
`git safe.directory` env in the command above is only needed because the test
bind-mounted a host checkout owned by another uid; a checkout cloned into the
data volume by `scripts/fetch-freenet-source.sh` does not need it. Without any
source checkout, only `freenet_source` / `freenet_source_mount` fail; all
seccomp-related checks still pass.

With the two flags, the workbench itself starts and serves under the profile:

```console
$ docker run -d --name loophole \
    --security-opt seccomp="$PWD/seccomp/loophole-bwrap.json" \
    --security-opt systempaths=unconfined \
    -p 18791:8787 -v loophole-data:/data freenet-loophole:latest
$ curl -fsS http://127.0.0.1:18791/api/health
{"ok":true,"version":"0.1.0","uptime_secs":1,"llm_configured":false,…,"data_dir":"/data",…}
```

Logs show `freenet-loophole listening on http://0.0.0.0:8787`, `UI`/`API`/`MCP`
URLs and the `subnet sidecar ready` line. No capabilities, privileged mode or
devices were used.

## 8. Files and versions

- `seccomp/loophole-bwrap.json` — the profile (37 `syscalls` rules, `archMap` for
  x86_64/x86/x32, aarch64/arm and others). SHA-256:
  `3a02a7ad240f351b875ce82872b750d64e45e75047c9ee7e4aaeb525f9a5db70`.
- `seccomp/README.md` — this file.
- `nix/tests/docker-sandbox.nix` — NixOS test using the profile +
  `systempaths=unconfined`; `nix build .#checks.x86_64-linux.docker-sandbox`.

Caveats / version notes:

- Kernel: the procfs userns mount restriction (`FS_USERNS_MOUNT_RESTRICTED`) is
  present in the tested 6.18.67 kernel. On kernels without it the
  `systempaths=unconfined` flag is still harmless (and still recommended for
  consistency); on kernels with it, it is required.
- Docker: verified on 29.10.1. The profile base is moby v27.5.1's default
  profile; Docker ≥ 20.10 understands the `archMap`/`includes`/`excludes`
  format. Docker 29's own default profile additionally allows a few newer
  syscalls (see §3) and narrows socket domains; none are needed by bwrap or the
  tested toolbox (`bash`, `freenet`, `fdev`, `python3`, `node`, `git`, `jq`,
  `socat`, `nix`).
- bubblewrap: 0.12.0 and 0.13.1 tested. 0.13.1 requires `mount_setattr`; older
  versions use `mount` only. The profile allows both.
- AppArmor: not enabled on the tested NixOS host; `apparmor=unconfined` is
  documented for AppArmor-enabled hosts but was not exercised here.
- CapRover/Swarm: Swarm seccomp override requires Docker ≥ 25 / CapRover ≥
  1.14.1; not tested against a live Swarm cluster here. `systempaths=unconfined`
  is not representable in the Swarm service API — see §5.
