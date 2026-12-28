# NixOS test: Nix-built Docker image + bubblewrap seccomp profile + full run.
#
# Boots a NixOS VM with Docker, loads the Nix-built Loophole image
# (`packages.<system>.dockerImage`, a `dockerTools.buildLayeredImage` tarball),
# starts the image as a container with the bubblewrap seccomp profile, serves a
# mock OpenAI-compatible LLM from the VM and drives a full autonomous run with
# `nix/tests/full_run.py`. The run must complete with a successful
# `tools.sandbox_exec` (real bubblewrap + Nix FHS toolbox) inside the
# container, evidenced by the `LOOPHOLE_SANDBOX_OK` marker.
#
# Wire from flake.nix (everything except `pkgs`/`image` has a sensible default):
#
#   checks = forAllSystems (system:
#     let pkgs = pkgsFor system; in {
#       freenet-loophole = self.packages.${system}.default;
#       docker-sandbox = import ./nix/tests/docker-sandbox.nix {
#         inherit pkgs;
#         image = self.packages.${system}.dockerImage;
#       };
#     });
#
# Defaults resolve the sibling files in this repo, so `seccompProfile`,
# `mockLlm` and `fullRun` only need overriding if they move:
#   seccompProfile = ../../seccomp/loophole-bwrap.json
#   mockLlm        = ./mock_llm.py
#   fullRun        = ./full_run.py
#
# Container networking: `--network host`. The container shares the VM network
# namespace, so the mock LLM on VM loopback is reachable from the workbench and
# `full_run.py` (running in the VM) reaches the workbench on 127.0.0.1:8787
# without port publishing or a bridge/host-gateway hop. The sandbox still gets
# its own network namespace from bwrap (`--unshare-all`), so `sandbox_exec`
# network isolation is unaffected.
{ pkgs
, image
, seccompProfile ? ../../seccomp/loophole-bwrap.json
, mockLlm ? ./mock_llm.py
, fullRun ? ./full_run.py
, imageName ? "freenet-loophole:latest"
, containerName ? "loophole-docker-sandbox"
, mockPort ? 18787
, workbenchPort ? 8787
, runTimeout ? 600
# Boot + load (~230s for the ~1.1 GiB image on the dev host) + run is ~4.5 min;
# the 40 min global limit leaves headroom for slow/loaded CI runners.
, globalTimeout ? 2400
, memorySize ? 4096
, diskSize ? 12288
, cores ? 4
# Extra `--security-opt` values (the seccomp profile itself is always added
# below). The default sandbox does not mount `/proc` and the image disables
# agent `nix` (`LOOPHOLE_ALLOW_AGENT_NIX=0`), so the seccomp profile alone is
# sufficient -- no `systempaths=unconfined`, capabilities or privileged mode.
# (`allow_nix` sandboxes mount `/proc`; on Docker they would additionally need
# `systempaths=unconfined`, which Swarm/CapRover cannot set.)
, extraSecurityOpts ? [ ]
, extraDockerArgs ? [ ]
, dataDir ? "/var/lib/loophole"
}:
let
  inherit (pkgs) lib;

  python = lib.getExe pkgs.python3;
  imageArg = lib.escapeShellArg "${image}";
  imageNameArg = lib.escapeShellArg imageName;
  fullRunArg = lib.escapeShellArg "${fullRun}";
  seccompVmPath = "/etc/loophole/seccomp.json";
  workbenchUrl = "http://127.0.0.1:${toString workbenchPort}";
  mockUrl = "http://127.0.0.1:${toString mockPort}";

  # Workbench env: the image bakes in LOOPHOLE_ADDR/LOOPHOLE_DATA_DIR and the
  # toolbox/subnet/freenet paths; repeat the two settings we rely on for
  # clarity. LLM settings point at the VM's mock server (host networking), and
  # the supervisor poll/grace intervals keep the run fast.
  envVars = [
    "LOOPHOLE_ADDR=0.0.0.0:${toString workbenchPort}"
    "LOOPHOLE_DATA_DIR=/data"
    "LOOPHOLE_LLM_BASE_URL=${mockUrl}/v1"
    "LOOPHOLE_LLM_API_KEY=test-key"
    "LOOPHOLE_LLM_MODEL=mock"
    "LOOPHOLE_SUPERVISOR_POLL_MS=200"
    "LOOPHOLE_WRAPUP_GRACE_MS=1000"
    "LOOPHOLE_ALLOW_AGENT_NIX=0"
  ];

  securityOpts =
    [ "--security-opt" "seccomp=${seccompVmPath}" ]
    ++ lib.concatMap (opt: [ "--security-opt" opt ]) extraSecurityOpts;

  dockerRun = lib.escapeShellArgs (
    [
      "docker"
      "run"
      "--detach"
      "--name"
      containerName
      "--network"
      "host"
    ]
    ++ securityOpts
    ++ [ "--volume" "${dataDir}:/data" ]
    ++ lib.concatMap (env: [ "--env" env ]) envVars
    ++ extraDockerArgs
    ++ [ imageName ]
  );

  fullRunCmd =
    "${python} ${fullRunArg} --base-url ${lib.escapeShellArg workbenchUrl} --timeout ${toString runTimeout}";
in
pkgs.testers.nixosTest {
  name = "loophole-docker-sandbox";
  inherit globalTimeout;

  nodes.machine =
    { pkgs, lib, ... }:
    {
      virtualisation = {
        inherit memorySize diskSize cores;
        docker.enable = true;
        # Explicit overlay2 on the VM's ext4 root disk (Docker would also pick
        # it automatically; pinning it keeps the test deterministic).
        docker.storageDriver = "overlay2";
      };

      # Doc/man/info outputs are not needed in the VM and pulling `doc` outputs
      # for every system package (e.g. python3-doc) only bloats the closure.
      documentation.enable = false;

      environment.systemPackages = with pkgs; [
        curl
        jq
        python3
      ];

      # Install the profile where the daemon/CLI expects it, mirroring the
      # documented deployment (`--security-opt seccomp=/etc/loophole/seccomp.json`).
      environment.etc."loophole/seccomp.json".source = seccompProfile;

      # Mock LLM reachable from the host-networked container on 127.0.0.1.
      systemd.services.mock-llm = {
        description = "Mock OpenAI-compatible LLM for the loophole NixOS test";
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        serviceConfig = {
          Type = "simple";
          ExecStart = "${python} ${mockLlm} --host 0.0.0.0 --port ${toString mockPort}";
          Restart = "on-failure";
          RestartSec = 1;
        };
      };
    };

  testScript = ''
    import datetime as dt

    CONTAINER = "${containerName}"
    WORKBENCH = "${workbenchUrl}"
    MOCK = "${mockUrl}"

    def print_cmd(label, cmd):
        status, output = machine.execute(cmd, check_return=False)
        print("=== " + label + " (exit " + str(status) + ") ===")
        print(output)

    def dump_diagnostics():
        print_cmd("docker ps -a", "docker ps -a 2>&1")
        print_cmd(
            "docker inspect " + CONTAINER,
            "docker inspect --format '{{json .State}}' " + CONTAINER + " 2>&1",
        )
        print_cmd("docker logs " + CONTAINER, "docker logs --tail 250 " + CONTAINER + " 2>&1")
        print_cmd("full-run log", "cat /tmp/full-run.log 2>&1")
        print_cmd("workbench runs", "curl -fsS " + WORKBENCH + "/api/runs 2>&1")
        print_cmd("data dir", "ls -la ${dataDir} ${dataDir}/subnet 2>&1")
        print_cmd("subnet log", "tail -n 120 ${dataDir}/subnet/subnet.log 2>&1")
        print_cmd("mock-llm journal", "journalctl -u mock-llm --no-pager -n 100 2>&1")

    start_all()

    machine.wait_for_unit("sockets.target")
    machine.wait_for_unit("docker.service", timeout=dt.timedelta(seconds=120))
    machine.wait_for_unit("mock-llm.service", timeout=dt.timedelta(seconds=60))

    with subtest("mock LLM is serving in the VM"):
        machine.wait_until_succeeds(
            "curl -fsS " + MOCK + "/health", timeout=dt.timedelta(seconds=60)
        )

    with subtest("load the Nix-built Docker image"):
        machine.succeed("docker load --input ${imageArg} 2>&1 | tee /tmp/docker-load.log")
        machine.succeed("docker image inspect ${imageNameArg} >/dev/null")

    with subtest("start workbench container with the seccomp profile"):
        try:
            machine.succeed("mkdir -p ${dataDir}")
            machine.succeed("docker rm --force " + CONTAINER + " >/dev/null 2>&1 || true")
            machine.succeed("${dockerRun}")
            machine.wait_until_succeeds(
                "curl -fsS " + WORKBENCH + "/api/health",
                timeout=dt.timedelta(seconds=180),
            )
        except Exception:
            dump_diagnostics()
            raise

    with subtest("workbench health reports the mock LLM and /data"):
        health = machine.succeed("curl -fsS " + WORKBENCH + "/api/health")
        print("workbench health: " + health)
        machine.succeed(
            "curl -fsS " + WORKBENCH + "/api/health | jq -e '.ok == true and .llm_configured == true and .agent_nix_enabled == false'"
        )
        assert '"llm_model":"mock"' in health, "unexpected llm_model in health: " + health
        assert '"data_dir":"/data"' in health, "unexpected data_dir in health: " + health
        assert '"agent_nix_enabled":false' in health, "agent nix must be disabled in the image: " + health

    with subtest("full autonomous run calls sandbox_exec inside the container"):
        try:
            output = machine.succeed(
                "${fullRunCmd} 2>&1 | tee /tmp/full-run.log",
                timeout=dt.timedelta(seconds=${toString (runTimeout + 120)}),
            )
        except Exception:
            dump_diagnostics()
            raise
        print("full_run output:\n" + output)
        assert "FULL_RUN_OK" in output, "full_run.py did not report FULL_RUN_OK"
        assert "LOOPHOLE_SANDBOX_OK" in output, "full_run.py did not observe the sandbox marker"

    with subtest("container is still running after the run"):
        machine.succeed(
            "docker inspect --format '{{.State.Running}}' " + CONTAINER + " | grep -qx true"
        )
        logs = machine.succeed("docker logs --tail 25 " + CONTAINER + " 2>&1")
        print("container log tail:\n" + logs)
  '';
}
