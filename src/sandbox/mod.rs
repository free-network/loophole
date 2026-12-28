//! Per-tool-call bubblewrap sandboxes + Nix FHS toolbox + controlled network hops.
//!
//! * [`exec`] builds/runs the bwrap invocation for one tool call (fresh namespaces,
//!   read-only FHS rootfs, per-run workspace, cleared env, allowlisted network).
//! * [`network`] owns the per-run testnet Unix-socket relay and the free allowlisted
//!   HTTP CONNECT web egress proxy (github.com etc.).
//! * [`toolbox`] discovers/verifies the Nix FHS toolbox (`scripts/build-toolbox.sh`).

pub mod exec;
pub mod network;
pub mod source;
pub mod toolbox;

pub use exec::{build_bwrap_args, normalize_cwd, run_sandbox, sandbox_env, NetworkProfile, SandboxResult, SandboxSpec, ToolboxSummary};
pub use network::{
    egress_decision, egress_log, egress_sock, forbidden_ip, host_allowed, net_dir, nix_etc_dir,
    relay_dir, run_dir, run_nodes_from, tool_logs_dir, web_allowlist, workspace_dir, RunNetwork,
    RunNode, DEFAULT_WEB_ALLOWLIST, EGRESS_PORT,
};
pub use source::{FreenetSourceInfo, SANDBOX_ENV as FREENET_SRC_ENV, SANDBOX_MOUNT as FREENET_SRC_MOUNT};
pub use toolbox::{sha256_hex, Toolbox, ToolboxCheck, ToolboxManifest};

use crate::state::AppState;
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Discover the toolbox configured for this workbench.
pub fn toolbox_for(state: &AppState) -> Result<Toolbox> {
    Toolbox::discover(&state.config.toolbox_dir)
}

/// Resolve the bwrap binary path (for diagnostics).
pub fn bwrap_bin() -> Result<String> {
    if let Ok(b) = std::env::var("BWRAP_BIN") {
        if !b.trim().is_empty() {
            return Ok(b);
        }
    }
    crate::config::which("bwrap")
        .or_else(|| {
            let p = "/nix/store/zri6pfys37ih88s5yckr47khz5zw1rzk-bubblewrap-0.12.0/bin/bwrap";
            std::path::Path::new(p).exists().then(|| p.to_string())
        })
        .ok_or_else(|| anyhow!("bwrap binary not found (set BWRAP_BIN)"))
}

/// Run the sandbox self-checks: toolbox, bwrap/userns, host-loopback denial, env scrub.
/// Used by `POST /api/sandbox/check` and the CLI. Never throws for a failed check;
/// returns structured `{ok, checks: [{name, ok, detail}], ...}`.
pub async fn sandbox_doctor(state: &Arc<AppState>) -> Value {
    let mut checks: Vec<Value> = Vec::new();
    let mut push = |name: &str, ok: bool, detail: String| {
        checks.push(json!({"name": name, "ok": ok, "detail": detail}));
    };

    let tb = match toolbox_for(state) {
        Ok(tb) => Some(tb),
        Err(e) => {
            push("toolbox", false, format!("{e:#}"));
            None
        }
    };
    if let Some(tb) = &tb {
        let c = tb.check();
        push(
            "toolbox",
            c.ok,
            if c.ok {
                format!(
                    "{} v{} at {} (manifest {})",
                    c.name,
                    c.version,
                    c.dir,
                    &c.manifest_hash[..12.min(c.manifest_hash.len())]
                )
            } else {
                c.problems.join("; ")
            },
        );
    }

    match bwrap_bin() {
        Ok(b) => {
            let ver = tokio::process::Command::new(&b)
                .arg("--version")
                .output()
                .await
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            push("bwrap", !ver.is_empty(), format!("{b} ({ver})"));
        }
        Err(e) => push("bwrap", false, format!("{e:#}")),
    }

    // Latest Freenet source reference checkout mounted read-only at /freenet-src.
    match source::resolve(&state.config) {
        Some(info) => {
            let ok = info.commit.is_some() && !info.dirty;
            let detail = format!(
                "{} @ {} ({} {})\nversion {}; installed freenet {} ({}); mount {}",
                info.host_path,
                info.commit.as_deref().unwrap_or("?"),
                info.commit_date.as_deref().unwrap_or("?"),
                if info.dirty { "dirty" } else { "clean" },
                info.version.as_deref().unwrap_or("?"),
                info.installed_version.as_deref().unwrap_or("?"),
                info.installed_commit.as_deref().unwrap_or("?"),
                info.path,
            );
            push("freenet_source", ok, detail);
        }
        None => push(
            "freenet_source",
            false,
            format!(
                "no Freenet source checkout at {} (or sibling ../freenet-core); run scripts/fetch-freenet-source.sh",
                state.config.freenet_src_dir.display()
            ),
        ),
    }

    // Live probe: run a tiny command in the same sandbox configuration as tools.
    if let Some(tb) = &tb {
        if tb.check().ok {
            let ws = state.config.data_dir.join("sandbox-doctor").join("workspace");
            let _ = std::fs::create_dir_all(&ws);
            let probe = "printf 'inside\\n'; id -u; if (exec 3<>/dev/tcp/127.0.0.1/8787) 2>/dev/null; then echo LOOPBACK_OPEN; else echo LOOPBACK_BLOCKED; fi; echo \"SECRET=${LOOPHOLE_LLM_API_KEY:-unset}\"; echo \"NET_LLM=${LOOPHOLE_LLM_MODEL:-unset}\"; command -v freenet fdev fdev-lab sandbox-entry nix | wc -l; if [ -r /freenet-src/Cargo.toml ]; then echo SRC_READABLE; else echo SRC_MISSING; fi; if touch /freenet-src/.write-probe 2>/dev/null; then echo SRC_WRITABLE; else echo SRC_RO; fi; echo \"FREENET_SRC=${FREENET_SRC:-unset}\"; if [ -d /crate-src ]; then echo CRATE_DIR_OK; else echo CRATE_DIR_MISSING; fi; if touch /crate-src/.write-probe 2>/dev/null; then echo CRATE_WRITABLE; else echo CRATE_RO; fi; echo \"CRATE_SRC=${CRATE_SRC:-unset}\"";
            let mut spec = SandboxSpec::new("doctor", &ws, &state.config.skills_dir);
            spec.freenet_src = source::source_dir(&state.config);
            spec.crate_src = Some(state.config.crate_cache_dir.clone());
            spec.network = NetworkProfile::None;
            spec.shell = true;
            spec.argv = vec![probe.to_string()];
            spec.timeout_secs = 30;
            let res = run_sandbox(tb, &spec).await;
            match res {
                Ok(r) => {
                    let out = r.stdout.clone();
                    let loopback_blocked = out.contains("LOOPBACK_BLOCKED") && !out.contains("LOOPBACK_OPEN");
                    push(
                        "host_loopback_blocked",
                        loopback_blocked,
                        if loopback_blocked {
                            "127.0.0.1:8787 unreachable from the sandbox namespace".into()
                        } else {
                            format!("unexpected probe output: {}", out.lines().take(8).collect::<Vec<_>>().join(" | "))
                        },
                    );
                    let scrubbed = out.contains("SECRET=unset") && out.contains("NET_LLM=unset");
                    push(
                        "env_scrubbed",
                        scrubbed,
                        if scrubbed {
                            "LLM key/model are not visible in the sandbox env".into()
                        } else {
                            "sandbox env contains LLM variables".into()
                        },
                    );
                    let tools_ok = out.lines().any(|l| l.trim() == "5");
                    push(
                        "toolbox_tools",
                        tools_ok,
                        if tools_ok {
                            "freenet, fdev, fdev-lab, sandbox-entry and nix resolve".into()
                        } else {
                            format!("tool presence probe output: {}", out.lines().collect::<Vec<_>>().join(" | "))
                        },
                    );
                    let src_ok = out.contains("SRC_READABLE")
                        && out.contains("SRC_RO")
                        && !out.contains("SRC_WRITABLE")
                        && out.contains("FREENET_SRC=/freenet-src");
                    push(
                        "freenet_source_mount",
                        src_ok,
                        if src_ok {
                            "/freenet-src readable and read-only; FREENET_SRC=/freenet-src".into()
                        } else {
                            format!("source mount probe output: {}", out.lines().collect::<Vec<_>>().join(" | "))
                        },
                    );
                    let crate_ok = out.contains("CRATE_DIR_OK")
                        && out.contains("CRATE_RO")
                        && !out.contains("CRATE_WRITABLE")
                        && out.contains("CRATE_SRC=/crate-src");
                    push(
                        "crate_src_mount",
                        crate_ok,
                        if crate_ok {
                            "/crate-src readable and read-only; CRATE_SRC=/crate-src".into()
                        } else {
                            format!("crate mount probe output: {}", out.lines().collect::<Vec<_>>().join(" | "))
                        },
                    );
                    push(
                        "probe",
                        r.exit_code == Some(0) && !r.timed_out,
                        format!("exit={:?} timed_out={} duration={}ms", r.exit_code, r.timed_out, r.duration_ms),
                    );
                }
                Err(e) => push("probe", false, format!("{e:#}")),
            }
        }
    }
    let ok = checks.iter().all(|c| c["ok"] == json!(true));
    json!({
        "ok": ok,
        "checks": checks,
        "network": {
            "default": NetworkProfile::default().as_str(),
            "allowlist": DEFAULT_WEB_ALLOWLIST,
            "egress_port": EGRESS_PORT,
        },
    })
}

/// Convenience: start the per-run network (relay + egress) for a run record.
pub async fn start_run_network(state: &Arc<AppState>, run: &crate::model::Run) -> Result<Arc<RunNetwork>> {
    RunNetwork::start(state, run).await
}

/// Default web-profile tool network timeout hint used by tools/tests.
pub fn default_tool_timeout() -> Duration {
    Duration::from_secs(120)
}

/// Write the per-run nix config directory bound at `/run/loophole/nix`:
/// `nix.conf` (experimental features + pinned substituters) and
/// `xdg/nix/registry.json` mapping `nixpkgs` to the pinned store path.
pub fn write_nix_etc(dir: &std::path::Path, nixpkgs_store_path: &str) -> Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(dir.join("xdg/nix"))?;
    let mut f = std::fs::File::create(dir.join("nix.conf"))?;
    writeln!(f, "experimental-features = nix-command flakes")?;
    writeln!(f, "flake-registry = /run/loophole/nix/registry.json")?;
    writeln!(f, "substituters = https://cache.nixos.org/")?;
    writeln!(f, "trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")?;
    let reg = serde_json::json!({
        "version": 2,
        "flakes": [{"from": {"type": "indirect", "id": "nixpkgs"}, "to": {"type": "path", "path": nixpkgs_store_path}}]
    });
    let text = serde_json::to_string_pretty(&reg)?;
    std::fs::write(dir.join("registry.json"), &text)?;
    std::fs::write(dir.join("xdg/nix/registry.json"), &text)?;
    Ok(())
}

/// Resolve the run workspace directory (created on demand).
pub fn ensure_workspace(state: &AppState, run_id: &str) -> Result<PathBuf> {
    let ws = workspace_dir(&state.config, run_id);
    std::fs::create_dir_all(&ws)?;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn temp_state(tag: &str) -> (Arc<AppState>, std::path::PathBuf) {
        // Keep the path short: Unix sockets live under this directory (SUN_LEN ~108).
        let dir = std::path::PathBuf::from(format!(
            "/tmp/lp-sbx-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() % 1_000_000_000)
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = Config::from_env();
        cfg.data_dir = dir.clone();
        cfg.crate_cache_dir = dir.join("crate-cache");
        let state = AppState::new(cfg).unwrap();
        (state, dir)
    }

    /// Real bwrap + Nix toolbox self-check (ignored; requires `scripts/build-toolbox.sh` + bwrap).
    /// `LOOPHOLE_SANDBOX_TESTS=1 cargo test --lib sandbox::tests::doctor -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn doctor_real_bwrap_toolbox() {
        let (state, dir) = temp_state("doctor");
        let report = sandbox_doctor(&state).await;
        eprintln!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
        assert_eq!(report["ok"], serde_json::json!(true), "doctor failed: {report}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real relay + free web egress test (ignored; needs bwrap/toolbox and host internet for github).
    /// `LOOPHOLE_SANDBOX_TESTS=1 cargo test --lib sandbox::tests::relay_and_egress -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn relay_and_egress_real() {
        use crate::model::{NodeInfo, Run, RunStatus, Testnet, TestnetStatus};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (state, dir) = temp_state("net");
        let tb = toolbox_for(&state).expect("toolbox");
        tb.require_ok().expect("toolbox ok");

        // Fake "testnet node": a TCP HTTP server that answers relay-ok.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf).await;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nrelay-ok").await;
                    });
                }
            }
        });
        let tn = Testnet {
            id: "tn_fake".into(),
            name: "fake".into(),
            status: TestnetStatus::Running,
            gateways: 1,
            peers: 0,
            binary: "freenet".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            nodes: vec![NodeInfo { index: 0, role: "gateway".into(), id: "gw0".into(), ws_url: format!("ws://127.0.0.1:{port}/v1/contract/command"), network_port: 0, data_dir: dir.join("gw").display().to_string(), log_path: dir.join("gw/peer.log").display().to_string(), alive: true, hosted: vec![] }],
            ..Default::default()
        };
        state.db.save_testnet(&tn).unwrap();
        let run = Run { id: "run_net_it".into(), goal: "relay/egress test".into(), status: RunStatus::Running, target_testnet_id: Some("tn_fake".into()), ..Default::default() };
        let net = RunNetwork::start(&state, &run).await.expect("network");
        assert_eq!(net.gateway_ws_port, Some(port));
        assert!(net.testnet_json_path().is_file());

        let mut s = SandboxSpec::new(&run.id, &net.workspace, &state.config.skills_dir);
        s.network = NetworkProfile::LabWeb;
        s.relay_dir = Some(net.relay_dir.clone());
        s.egress_sock = Some(net.egress_sock.clone());
        s.testnet_id = Some("tn_fake".into());
        s.gateway_ws_port = Some(port);
        s.shell = true;
        s.timeout_secs = 60;
        s.argv = vec![format!(
            r#"set +e; echo "--- relay ---"; curl --noproxy '*' -sS -m 8 -o - -w ' [%{{http_code}}]\n' http://127.0.0.1:{port}/; echo "--- direct github (no proxy, should fail) ---"; curl --noproxy '*' -sS -m 8 -o /dev/null -w 'direct=%{{http_code}}\n' https://github.com 2>/dev/null || echo direct=failed; echo "--- proxy github ---"; curl -sS -m 20 -x http://127.0.0.1:18080 -o /dev/null -w 'proxy_github=%{{http_code}}\n' https://github.com; echo "--- proxy github plain http ---"; curl -sS -m 20 -x http://127.0.0.1:18080 -o /dev/null -w 'proxy_http_github=%{{http_code}}\n' http://github.com/; echo "--- proxy non-allowlisted (should fail) ---"; curl -sS -m 10 -x http://127.0.0.1:18080 -o /dev/null -w 'proxy_example=%{{http_code}}\n' https://example.com 2>/dev/null || echo proxy_example=blocked; echo "--- host 8787 (should fail) ---"; curl --noproxy '*' -s -m 2 -o /dev/null -w 'direct8787=%{{http_code}}\n' http://127.0.0.1:8787/api/health 2>/dev/null || echo direct8787=blocked"#
        )];
        let r = run_sandbox(&tb, &s).await.unwrap();
        eprintln!("--- stdout ---\n{}\n--- stderr ---\n{}", r.stdout, r.stderr);
        assert!(r.stdout.contains("relay-ok"), "relay failed: {}", r.stdout);
        assert!(r.stdout.contains("proxy_github=200"), "github egress failed: {}", r.stdout);
        assert!(r.stdout.contains("proxy_http_github=200") || r.stdout.contains("proxy_http_github=301") || r.stdout.contains("proxy_http_github=302"), "plain HTTP proxy failed: {}", r.stdout);
        assert!(!r.stdout.contains("proxy_example=200"), "example.com should be blocked: {}", r.stdout);
        assert!(r.stdout.contains("direct=000") || r.stdout.contains("direct=failed"), "direct github reachable: {}", r.stdout);
        assert!(r.stdout.contains("direct8787=blocked") || r.stdout.contains("direct8787=000"), "host 8787 reachable: {}", r.stdout);
        let log = std::fs::read_to_string(&net.egress_log).unwrap_or_default();
        assert!(log.contains("\"host\":\"github.com\"") && log.contains("\"decision\":\"allow\""), "egress log: {log}");
        assert!(log.contains("\"decision\":\"deny\""), "expected a deny in egress log: {log}");
        net.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Non-nix (default) lab sandbox: `sandbox-entry` must start the testnet relay without
    /// `/proc` mounted. Regression test for the `/dev/fd/63` process-substitution failure that
    /// broke every custom-vector oracle run (and any non-nix lab `sandbox_exec`) after normal
    /// sandboxes stopped mounting `/proc`.
    ///
    /// `LOOPHOLE_SANDBOX_TESTS=1 cargo test --lib sandbox::tests::non_nix_lab_relay -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn non_nix_lab_relay_starts_without_proc() {
        use crate::model::{NodeInfo, Run, RunStatus, Testnet, TestnetStatus};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (state, dir) = temp_state("lab-noproc");
        let tb = toolbox_for(&state).expect("toolbox");
        tb.require_ok().expect("toolbox ok");

        // Fake testnet node: answers through the sandbox relay.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if let Ok((mut s, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf).await;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nrelay-ok").await;
                    });
                }
            }
        });
        let tn = Testnet {
            id: "tn_fake_proc".into(),
            name: "fake-proc".into(),
            status: TestnetStatus::Running,
            gateways: 1,
            peers: 0,
            binary: "freenet".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            nodes: vec![NodeInfo {
                index: 0,
                role: "gateway".into(),
                id: "gw0".into(),
                ws_url: format!("ws://127.0.0.1:{port}/v1/contract/command"),
                network_port: 0,
                data_dir: dir.join("gw").display().to_string(),
                log_path: dir.join("gw/peer.log").display().to_string(),
                alive: true,
                hosted: vec![],
            }],
            ..Default::default()
        };
        state.db.save_testnet(&tn).unwrap();
        let run = Run {
            id: "run_lab_noproc".into(),
            goal: "non-nix lab relay test".into(),
            status: RunStatus::Running,
            target_testnet_id: Some("tn_fake_proc".into()),
            ..Default::default()
        };
        let net = RunNetwork::start(&state, &run).await.expect("network");
        assert!(net.testnet_json_path().is_file());

        let mut s = SandboxSpec::new(&run.id, &net.workspace, &state.config.skills_dir);
        s.network = NetworkProfile::Lab; // no egress, no internet needed
        s.relay_dir = Some(net.relay_dir.clone());
        s.testnet_id = Some("tn_fake_proc".into());
        s.gateway_ws_port = Some(port);
        s.shell = true;
        s.timeout_secs = 60;
        s.argv = vec![format!(
            r#"set -e; test ! -e /proc/1 && echo "proc-missing"; curl --noproxy '*' -sS -m 10 http://127.0.0.1:{port}/"#
        )];
        let r = run_sandbox(&tb, &s).await.unwrap();
        eprintln!("--- stdout ---\n{}\n--- stderr ---\n{}", r.stdout, r.stderr);
        assert_eq!(r.exit_code, Some(0), "stderr: {}", r.stderr);
        assert!(r.stdout.contains("proc-missing"), "expected no /proc: {}", r.stdout);
        assert!(r.stdout.contains("relay-ok"), "relay failed: {}", r.stdout);
        net.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cheap regression guard for the oracle-run outage: non-nix sandboxes have no `/proc`,
    /// so `/dev/fd` is dangling and bash process substitution (`<(...)`, e.g.
    /// `mapfile < <(...)`) fails with `/dev/fd/63: No such file or directory`. The entry
    /// wrapper must not use it (the real-bwrap test above verifies the behavior).
    #[test]
    fn sandbox_entry_avoids_proc_dependent_process_substitution() {
        // Read the template at runtime: the Nix package source fileset excludes `nix/`,
        // so a compile-time include would break `nix build`/packaged test sources.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("nix/toolbox/default.nix");
        let Ok(nix) = std::fs::read_to_string(&path) else {
            return;
        };
        let start = nix.find("sandbox-entry = ").expect("sandbox-entry block in nix/toolbox/default.nix");
        let end = nix[start..]
            .find("toolboxPkgs")
            .map(|i| start + i)
            .unwrap_or(nix.len());
        let block = &nix[start..end];
        let offending: Vec<&str> = block
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains("< <("))
            .collect();
        assert!(
            offending.is_empty(),
            "sandbox-entry must not use process substitution (no /dev/fd without /proc): {offending:?}"
        );
        assert!(block.contains("<<<"), "sandbox-entry should read testnet ports via here-string");
    }

    /// Real sandbox checks for timeout, output caps, env scrub, workspace persistence and network denial.
    /// Requires the toolbox + a running testnet for the relay check; this test covers offline pieces.
    #[tokio::test]
    #[ignore]
    async fn exec_real_sandbox_limits_and_isolation() {
        let (state, dir) = temp_state("exec");
        let tb = toolbox_for(&state).expect("toolbox");
        tb.require_ok().expect("toolbox ok");
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let cache = state.config.crate_cache_dir.clone();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("probe.txt"), "crate-source-ok").unwrap();

        // 1) env scrub + workspace rw + host path absent + loopback blocked.
        let mut s = SandboxSpec::new("run_it", &ws, &state.config.skills_dir);
        s.network = NetworkProfile::None;
        s.shell = true;
        s.freenet_src = source::source_dir(&state.config);
        s.crate_src = Some(cache.clone());
        s.argv = vec![r#"set -e; echo "SECRET=${LOOPHOLE_LLM_API_KEY:-unset}"; echo hi > /workspace/note.txt; test ! -e /home/maciej; if (exec 3<>/dev/tcp/127.0.0.1/8787) 2>/dev/null; then echo LOOPBACK_OPEN; else echo LOOPBACK_BLOCKED; fi; echo "FREENET_SRC=${FREENET_SRC:-unset}"; grep -q 'name = "freenet"' /freenet-src/crates/core/Cargo.toml && echo SRC_READABLE; if touch /freenet-src/.write-probe 2>/dev/null; then echo SRC_WRITABLE; else echo SRC_RO; fi; echo "CRATE_SRC=${CRATE_SRC:-unset}"; cat /crate-src/probe.txt; echo; if touch /crate-src/.write-probe 2>/dev/null; then echo CRATE_WRITABLE; else echo CRATE_RO; fi"#.into()];
        let r = run_sandbox(&tb, &s).await.unwrap();
        assert_eq!(r.exit_code, Some(0), "stderr: {}", r.stderr);
        assert!(r.stdout.contains("SECRET=unset"), "{}", r.stdout);
        assert!(r.stdout.contains("LOOPBACK_BLOCKED"), "{}", r.stdout);
        assert!(r.stdout.contains("SRC_READABLE") && r.stdout.contains("SRC_RO"), "{}", r.stdout);
        assert!(!r.stdout.contains("SRC_WRITABLE"), "freenet source must be read-only: {}", r.stdout);
        assert!(r.stdout.contains("FREENET_SRC=/freenet-src"), "{}", r.stdout);
        assert!(r.stdout.contains("CRATE_SRC=/crate-src"), "{}", r.stdout);
        assert!(r.stdout.contains("crate-source-ok"), "{}", r.stdout);
        assert!(r.stdout.contains("CRATE_RO") && !r.stdout.contains("CRATE_WRITABLE"), "{}", r.stdout);
        assert_eq!(std::fs::read_to_string(ws.join("note.txt")).unwrap().trim(), "hi");

        // 2) output cap + timeout kill.
        let mut s2 = SandboxSpec::new("run_it", &ws, &state.config.skills_dir);
        s2.network = NetworkProfile::None;
        s2.shell = true;
        s2.argv = vec!["yes x | head -c 2097152".into()];
        s2.max_output_bytes = 64 * 1024;
        let r2 = run_sandbox(&tb, &s2).await.unwrap();
        assert!(r2.stdout_truncated, "expected truncation, len={} ", r2.stdout_len);
        assert!(r2.stdout.len() <= 64 * 1024 + 8, "cap not enforced: {}", r2.stdout.len());

        let mut s3 = SandboxSpec::new("run_it", &ws, &state.config.skills_dir);
        s3.network = NetworkProfile::None;
        s3.shell = true;
        s3.argv = vec!["sleep 30".into()];
        s3.timeout_secs = 1;
        let r3 = run_sandbox(&tb, &s3).await.unwrap();
        assert!(r3.timed_out, "expected timeout");
        assert!(r3.duration_ms < 10_000, "timeout took {}ms", r3.duration_ms);

        // 3) nix profile: pinned nixpkgs + daemon work offline from the sandbox netns.
        let np = tb.manifest.nixpkgs.clone();
        let etc = nix_etc_dir(&state.config, "run_it");
        std::fs::create_dir_all(&etc).unwrap();
        write_nix_etc(&etc, &np).unwrap();
        let mut s4 = SandboxSpec::new("run_it", &ws, &state.config.skills_dir);
        s4.network = NetworkProfile::None;
        s4.nix_enabled = true;
        s4.nix_etc_dir = Some(etc);
        s4.shell = true;
        s4.argv = vec!["nix eval --raw nixpkgs#hello.name".into()];
        s4.timeout_secs = 90;
        let r4 = run_sandbox(&tb, &s4).await.unwrap();
        assert_eq!(r4.exit_code, Some(0), "nix failed: stdout={} stderr={}", r4.stdout, r4.stderr);
        assert!(r4.stdout.contains("hello-"), "{}", r4.stdout);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
