//! `freenet-loophole` CLI: serve the workbench, run a full demo, or drive a running
//! server over HTTP.

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use freenet_loophole::config::Config;
use freenet_loophole::model::*;
use freenet_loophole::state::AppState;
use freenet_loophole::{demo, pipeline, presets, server, skills, vectors};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "freenet-loophole", version, about = "Offensive security workbench for Freenet contracts")]
struct Cli {
    /// Data directory (SQLite, evidence blobs, imported artifacts, reports).
    #[arg(long, global = true, env = "LOOPHOLE_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Address to bind when serving.
    #[arg(long, global = true, env = "LOOPHOLE_ADDR", default_value = "127.0.0.1:8787")]
    addr: String,
    /// Base URL of a running server for client subcommands.
    #[arg(long, global = true, env = "LOOPHOLE_URL", default_value = "http://127.0.0.1:8787")]
    server: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Internal: stdio MCP bridge spawned by the subagent-net node (not for humans).
    AgentMcp {
        /// Tool role: control | tools
        #[arg(long, default_value = "tools")]
        role: String,
    },
    /// Initialize the data directory and built-in contract artifacts (no findings are imported).
    Init,
    /// Serve the web UI, REST API, SSE and MCP endpoint.
    Serve {
        /// Start an embedded multi-node Freenet testnet on boot.
        #[arg(long)]
        testnet: bool,
        #[arg(long, default_value_t = 1)]
        gateways: usize,
        #[arg(long, default_value_t = 2)]
        peers: usize,
        /// Start a full sweep run over all implemented vectors once the testnet is ready.
        #[arg(long)]
        demo_run: bool,
        /// Goal used when --demo-run is set.
        #[arg(long)]
        goal: Option<String>,
        /// Restrict a demo run to these comma-separated vector ids.
        #[arg(long)]
        vectors: Option<String>,
    },
    /// Start a testnet, run all implemented vectors, print findings and write a report.
    Demo {
        #[arg(long, default_value_t = 1)]
        gateways: usize,
        #[arg(long, default_value_t = 2)]
        peers: usize,
        #[arg(long)]
        goal: Option<String>,
        #[arg(long)]
        vectors: Option<String>,
        /// Keep the server (and testnet) running after the demo instead of exiting.
        #[arg(long)]
        serve: bool,
        #[arg(long)]
        no_report: bool,
    },
    /// Import or inspect the optional point-in-time audit archive (historical research findings).
    Archive {
        #[command(subcommand)]
        cmd: ArchiveCmd,
    },
    /// Testnet lifecycle against a running server.
    Testnet {
        #[command(subcommand)]
        cmd: TestnetCmd,
    },
    /// Attack vectors.
    Vector {
        #[command(subcommand)]
        cmd: VectorCmd,
    },
    /// Agentic runs.
    Run {
        #[command(subcommand)]
        cmd: RunCmd,
    },
    /// Findings.
    Findings {
        #[arg(long)]
        severity: Option<String>,
    },
    /// Reports.
    Report {
        #[command(subcommand)]
        cmd: ReportCmd,
    },
    /// Installed skills.
    Skills {
        #[command(subcommand)]
        cmd: SkillsCmd,
    },
    /// Contract artifacts known to the server.
    Contracts,
    /// Agent sandbox diagnostics (bwrap, Nix toolbox, relay/egress policy, Freenet source).
    Sandbox {
        #[command(subcommand)]
        cmd: SandboxCmd,
    },
    /// List agent tool definitions per role (control/tools) and the MCP transport.
    Tools,
    /// Workbench settings (budgets, LLM, defaults) over HTTP.
    Settings {
        #[command(subcommand)]
        cmd: SettingsCmd,
    },
    /// subagent-net sidecar status / restart (apply changed settings & budgets).
    Subnet {
        #[command(subcommand)]
        cmd: SubnetCmd,
    },
}

#[derive(Subcommand, Debug)]
enum SettingsCmd {
    /// Show resolved + persisted settings (secrets masked).
    Show,
    /// Set one setting, e.g. `settings set agent_planner_token_budget unlimited`
    /// or `settings set agent_default_max_tool_calls 300`.
    Set {
        key: String,
        value: String,
    },
}

#[derive(Subcommand, Debug)]
enum SubnetCmd {
    /// Show the managed subnet sidecar status (cluster hash, agents, active runs).
    Status,
    /// Restart the sidecar so regenerated cluster HCL (LLM/budget settings) applies.
    Restart {
        /// Restart even if autonomous runs are active (they will be marked failed).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
enum SandboxCmd {
    /// Run the full sandbox doctor (prints JSON; exits non-zero when a check fails).
    Check,
}

#[derive(Subcommand, Debug)]
enum ArchiveCmd {
    /// Import historical audit findings explicitly (not loaded on normal startup).
    Import {
        /// Archive JSON file (default: assets/audit-archive-findings.json or $LOOPHOLE_ARCHIVE_FINDINGS).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Import missing entries even if the archive marker is already set.
        #[arg(long)]
        force: bool,
    },
    /// Show whether the audit archive has been imported.
    Status,
}

#[derive(Subcommand, Debug)]
enum TestnetCmd {
    Start {
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = 1)]
        gateways: usize,
        #[arg(long, default_value_t = 2)]
        peers: usize,
        #[arg(long)]
        binary: Option<String>,
    },
    /// Change the size of a running testnet (re-provisions nodes, re-materializes instances).
    Resize {
        id: String,
        #[arg(long)]
        gateways: Option<usize>,
        #[arg(long)]
        peers: Option<usize>,
    },
    List,
    Get {
        id: String,
    },
    Stop {
        id: String,
    },
    Smoke {
        id: String,
    },
    Logs {
        id: String,
        #[arg(long, default_value_t = 0)]
        node: usize,
        #[arg(long, default_value_t = 120)]
        lines: usize,
    },
}

#[derive(Subcommand, Debug)]
enum VectorCmd {
    List,
    Show {
        id: String,
    },
    Run {
        id: String,
        #[arg(long)]
        testnet: Option<String>,
        #[arg(long)]
        instance: Option<String>,
        #[arg(long)]
        node: Option<usize>,
    },
}

#[derive(Subcommand, Debug)]
enum RunCmd {
    Start {
        goal: String,
        #[arg(long)]
        testnet: Option<String>,
        #[arg(long)]
        instance: Option<String>,
        #[arg(long)]
        vectors: Option<String>,
        #[arg(long)]
        planner: Option<String>,
        /// Worker agents (0 = unlimited for autonomous runs; 1–16 for vector runs).
        #[arg(long)]
        workers: Option<u32>,
        #[arg(long)]
        max_steps: Option<u32>,
        /// Run mode: vector (default) or autonomous (subagent-net agents).
        #[arg(long)]
        mode: Option<String>,
        /// Autonomous goal handling: decompose (default) | operator | autonomous.
        #[arg(long)]
        goal_mode: Option<String>,
        /// Allow nix inside agent sandboxes (pinned nixpkgs via host daemon).
        #[arg(long)]
        allow_nix: bool,
        /// Default agent sandbox network profile: lab+web (default) | lab | web | none.
        #[arg(long)]
        network: Option<String>,
        /// Run token budget (0 = unlimited; autonomous default from Settings).
        #[arg(long)]
        token_budget: Option<u32>,
        /// Max executed tool calls for the run (0 = unlimited).
        #[arg(long)]
        max_tool_calls: Option<u32>,
        /// Max wall-clock seconds for the run (0 = unlimited).
        #[arg(long)]
        max_wall_secs: Option<u64>,
        /// Max supervisor planner re-prompts (0 = unlimited).
        #[arg(long)]
        max_rounds: Option<u32>,
        /// Max total agents incl. goals+planner (0 = unlimited).
        #[arg(long)]
        max_agents: Option<u32>,
    },
    List,
    Get {
        id: String,
    },
    Pause {
        id: String,
        /// Autonomous pause mode: safe (default) | quick | hard.
        #[arg(long)]
        mode: Option<String>,
    },
    Resume {
        id: String,
    },
    Cancel {
        id: String,
    },
    Fork {
        id: String,
    },
    /// Send an operator steering message to an autonomous run's planner (or a worker).
    Steer {
        id: String,
        message: String,
        #[arg(long)]
        agent: Option<String>,
    },
    /// List goals and constraints of a run.
    Goals {
        id: String,
    },
    /// List approval requests of an autonomous run.
    Approvals {
        id: String,
    },
    /// Approve or deny a pending approval request of an autonomous run.
    Approve {
        id: String,
        approval: String,
        #[arg(long)]
        deny: bool,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum ReportCmd {
    Generate {
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        title: Option<String>,
        #[arg(long, default_value = "md")]
        format: String,
    },
    List,
}

#[derive(Subcommand, Debug)]
enum SkillsCmd {
    List,
    Show {
        id: String,
    },
}

fn build_config(data_dir: Option<PathBuf>) -> Config {
    let mut cfg = Config::from_env();
    if let Some(d) = data_dir {
        cfg.data_dir = d;
    }
    cfg
}

fn build_state(cfg: Config) -> Result<Arc<AppState>> {
    let state = AppState::new(cfg)?;
    presets::seed(&state)?;
    // Findings/evidence are never auto-imported: a fresh data directory starts empty and
    // findings are produced only by executable vectors. The historical audit snapshot is
    // opt-in via `freenet-loophole archive import`.
    match pipeline::recover_interrupted(&state) {
        Ok(0) => {}
        Ok(n) => tracing::warn!(runs = n, "marked interrupted runs as failed"),
        Err(e) => tracing::warn!("recover_interrupted failed: {e:#}"),
    }
    // Child `freenet` processes do not survive the server, so any testnet still marked
    // starting/running in the DB is stale. Reconcile it before a new one is started.
    if let Ok(testnets) = state.db.list_testnets() {
        for mut t in testnets {
            if matches!(t.status, TestnetStatus::Starting | TestnetStatus::Running) {
                t.status = TestnetStatus::Stopped;
                t.stopped_at = Some(now_iso());
                t.error = Some("server restarted; node processes are no longer live".into());
                let _ = state.db.save_testnet(&t);
            }
        }
    }
    state.sync_asset_graph().ok();
    Ok(state)
}

fn parse_csv(s: &Option<String>) -> Option<Vec<String>> {
    s.as_ref().map(|v| {
        v.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    })
}

fn default_goal() -> String {
    "Audit Calliope and Radica Freenet contracts for backdating, stale-state, signature-spoofing and order-execution exploits on an isolated multi-node testnet; prove each vector with reproducible evidence.".to_string()
}

fn implemented_vector_ids() -> Vec<String> {
    // Include the negative controls in a full demo sweep: they are part of the proof.
    vectors::catalog()
        .into_iter()
        .filter(|v| v.implemented)
        .map(|v| v.id)
        .collect()
}

#[tokio::main]
async fn main() -> Result<()> {
    // Load `.env` before clap reads env-backed options and before Config::from_env(). Variables
    // already set in the environment win; values are never logged. RUST_LOG from `.env` takes
    // effect because this runs before the tracing subscriber is initialized.
    let dotenv = freenet_loophole::config::load_dotenv();
    // Logs go to stderr: `agent-mcp` is a stdio MCP bridge whose stdout must stay
    // pure newline-delimited JSON-RPC (the subagent-net node parses it).
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,freenet_loophole=info")),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    match dotenv {
        Ok(Some(loaded)) => tracing::info!(
            path = %loaded.path.display(),
            applied = loaded.applied,
            total = loaded.total,
            "loaded .env (existing environment variables win)"
        ),
        Ok(None) => {}
        Err(e) => tracing::warn!("could not load .env: {e:#}"),
    }

    let cli = Cli::parse();
    // The MCP stdio bridge must not touch workbench state; it only forwards to the
    // running workbench over loopback with LOOPHOLE_AGENT_MCP_TOKEN.
    if let Cmd::AgentMcp { role } = &cli.cmd {
        return freenet_loophole::agent_mcp::bridge::run_cli(role);
    }
    let cfg = build_config(cli.data_dir.clone());

    match cli.cmd {
        Cmd::AgentMcp { .. } => unreachable!(),
        Cmd::Init => {
            let state = build_state(cfg)?;
            let stats = state.db.list_artifacts()?.len();
            println!(
                "initialized {} ({} artifacts, {} skills, {} findings, db={})",
                state.config.data_dir.display(),
                stats,
                skills::load_skills(&state.config.skills_dir).len(),
                state.db.list_findings()?.len(),
                state.config.db_path().display()
            );
            Ok(())
        }
        Cmd::Serve {
            testnet,
            gateways,
            peers,
            demo_run,
            goal,
            vectors,
        } => {
            let state = build_state(cfg)?;
            if testnet || demo_run {
                println!("starting embedded testnet (1 gateway + {peers} peers)…");
                let req = StartTestnetRequest {
                    name: Some("primary".into()),
                    gateways: Some(gateways),
                    peers: Some(peers),
                    binary: None,
                };
                let t = freenet_loophole::freenet::start_testnet_blocking(&state, req).await?;
                println!("testnet {} ready at {}", t.id, t.run_root.clone().unwrap_or_default());
                if demo_run {
                    let ids = parse_csv(&vectors).unwrap_or_else(implemented_vector_ids);
                    let run = pipeline::create_run(
                        &state,
                        CreateRunRequest {
                            goal: goal.unwrap_or_else(default_goal),
                            target_testnet_id: Some(t.id.clone()),
                            target_instance_id: None,
                            vector_ids: ids,
                            planner: Some("deterministic".into()),
                            autonomy: Some(Autonomy::Full),
                            max_steps: None,
                            worker_count: Some(3),
                            token_budget: None,
                            model: None,
                            ..Default::default()
                        },
                    )?;
                    pipeline::start_run(state.clone(), run.id.clone()).await?;
                    println!("demo run {} started; open the UI to watch it live", run.id);
                }
            }
            server::serve(state, &cli.addr).await
        }
        Cmd::Archive { cmd } => {
            let state = build_state(cfg)?;
            match cmd {
                ArchiveCmd::Import { file, force } => {
                    let res = demo::import_audit_archive(&state, file.as_deref(), force)?;
                    if res.already_imported && res.imported == 0 {
                        println!(
                            "audit archive already imported ({}); use --force to import missing entries",
                            res.path.display()
                        );
                    } else {
                        println!(
                            "audit archive: imported {} finding(s), skipped {} from {}",
                            res.imported,
                            res.skipped,
                            res.path.display()
                        );
                    }
                }
                ArchiveCmd::Status => {
                    let marker = state.db.get_meta(demo::ARCHIVE_META_KEY)?;
                    let legacy = state.db.get_meta(demo::LEGACY_SEED_META_KEY)?;
                    let at = state.db.get_meta("audit_archive_at")?;
                    let count = state.db.get_meta("audit_archive_count")?;
                    println!(
                        "audit archive imported: {} (legacy marker: {}); imported at: {}; last import count: {}; findings in db: {}",
                        marker.is_some(),
                        legacy.is_some(),
                        at.as_deref().unwrap_or("-"),
                        count.as_deref().unwrap_or("-"),
                        state.db.list_findings()?.len()
                    );
                }
            }
            Ok(())
        }
        Cmd::Demo {
            gateways,
            peers,
            goal,
            vectors,
            serve,
            no_report,
        } => {
            let state = build_state(cfg)?;
            let req = StartTestnetRequest {
                name: Some("demo".into()),
                gateways: Some(gateways),
                peers: Some(peers),
                binary: None,
            };
            println!("starting embedded testnet (1 gateway + {peers} peers)…");
            let t = freenet_loophole::freenet::start_testnet_blocking(&state, req).await?;
            println!("testnet {} ready at {}", t.id, t.run_root.clone().unwrap_or_default());
            let ids = parse_csv(&vectors).unwrap_or_else(implemented_vector_ids);
            println!("running {} vectors through the agent pipeline…", ids.len());
            let run = pipeline::create_run(
                &state,
                CreateRunRequest {
                    goal: goal.unwrap_or_else(default_goal),
                    target_testnet_id: Some(t.id.clone()),
                    target_instance_id: None,
                    vector_ids: ids,
                    planner: Some("deterministic".into()),
                    autonomy: Some(Autonomy::Full),
                    max_steps: None,
                    worker_count: Some(3),
                    token_budget: None,
                    model: None,
                    ..Default::default()
                },
            )?;
            let run = pipeline::run_to_completion(state.clone(), &run.id).await?;
            let findings = state.db.list_findings_for_run(&run.id)?;
            println!("\n=== run {}: {} ({}) ===", run.id, run.status, run.steps_used);
            println!("findings: {}", findings.len());
            for f in &findings {
                println!(
                    "  [{}] {}  {}  ({})  evidence={}",
                    f.severity,
                    f.code,
                    f.title,
                    f.confidence,
                    f.evidence_ids.len()
                );
            }
            if !no_report {
                let rep = freenet_loophole::report::generate_report(&state, Some(&run.id), None, "md")?;
                println!("\nreport: {} ({} bytes)", rep.path, rep.size);
            }
            if serve {
                server::serve(state, &cli.addr).await
            } else {
                println!("\nstate persisted at {}", state.config.data_dir.display());
                Ok(())
            }
        }
        Cmd::Testnet { cmd } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            match cmd {
                TestnetCmd::Start { name, gateways, peers, binary } => {
                    let v = post_json(&client, &format!("{base}/api/testnets"), &json!({"name":name,"gateways":gateways,"peers":peers,"binary":binary})).await?;
                    print_json(&v);
                }
                TestnetCmd::List => print_json(&get_json(&client, &format!("{base}/api/testnets")).await?),
                TestnetCmd::Get { id } => print_json(&get_json(&client, &format!("{base}/api/testnets/{id}")).await?),
                TestnetCmd::Resize { id, gateways, peers } => {
                    let mut body = serde_json::Map::new();
                    if let Some(g) = gateways {
                        body.insert("gateways".into(), json!(g));
                    }
                    if let Some(p) = peers {
                        body.insert("peers".into(), json!(p));
                    }
                    let v = post_json(
                        &client,
                        &format!("{base}/api/testnets/{id}/resize"),
                        &Value::Object(body),
                    )
                    .await?;
                    print_json(&v);
                }
                TestnetCmd::Stop { id } => print_json(&delete_json(&client, &format!("{base}/api/testnets/{id}")).await?),
                TestnetCmd::Smoke { id } => print_json(&post_json(&client, &format!("{base}/api/testnets/{id}/smoke"), &json!({})).await?),
                TestnetCmd::Logs { id, node, lines } => print_json(&get_json(&client, &format!("{base}/api/testnets/{id}/logs?node={node}&lines={lines}")).await?),
            }
            Ok(())
        }
        Cmd::Vector { cmd } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            match cmd {
                VectorCmd::List => print_json(&get_json(&client, &format!("{base}/api/vectors")).await?),
                VectorCmd::Show { id } => print_json(&get_json(&client, &format!("{base}/api/vectors/{id}")).await?),
                VectorCmd::Run { id, testnet, instance, node } => {
                    let v = post_json(&client, &format!("{base}/api/vectors/{id}/run"), &json!({"testnet_id":testnet,"instance_id":instance,"node_index":node})).await?;
                    print_json(&v);
                }
            }
            Ok(())
        }
        Cmd::Run { cmd } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            match cmd {
                RunCmd::Start {
                    goal,
                    testnet,
                    instance,
                    vectors,
                    planner,
                    workers,
                    max_steps,
                    mode,
                    goal_mode,
                    allow_nix,
                    network,
                    token_budget,
                    max_tool_calls,
                    max_wall_secs,
                    max_rounds,
                    max_agents,
                } => {
                    let mut body = json!({
                        "goal": goal, "target_testnet_id": testnet, "target_instance_id": instance,
                        "vector_ids": parse_csv(&vectors).unwrap_or_default(), "planner": planner,
                        "worker_count": workers, "max_steps": max_steps
                    });
                    if let Some(m) = mode { body["mode"] = json!(m); }
                    if let Some(g) = goal_mode { body["goal_mode"] = json!(g); }
                    if allow_nix { body["allow_nix"] = json!(true); }
                    if let Some(n) = network { body["network_default"] = json!(n); }
                    if let Some(v) = token_budget { body["token_budget"] = json!(v); }
                    if let Some(v) = max_tool_calls { body["max_tool_calls"] = json!(v); }
                    if let Some(v) = max_wall_secs { body["max_wall_secs"] = json!(v); }
                    if let Some(v) = max_rounds { body["max_rounds"] = json!(v); }
                    if let Some(v) = max_agents { body["max_agents"] = json!(v); }
                    let v = post_json(&client, &format!("{base}/api/runs"), &body).await?;
                    print_json(&v);
                }
                RunCmd::List => print_json(&get_json(&client, &format!("{base}/api/runs")).await?),
                RunCmd::Get { id } => print_json(&get_json(&client, &format!("{base}/api/runs/{id}")).await?),
                RunCmd::Pause { id, mode } => {
                    let path = match mode {
                        Some(m) => format!("{base}/api/runs/{id}/pause?mode={m}"),
                        None => format!("{base}/api/runs/{id}/pause"),
                    };
                    print_json(&post_json(&client, &path, &json!({})).await?);
                }
                RunCmd::Resume { id } => print_json(&post_json(&client, &format!("{base}/api/runs/{id}/resume"), &json!({})).await?),
                RunCmd::Cancel { id } => print_json(&post_json(&client, &format!("{base}/api/runs/{id}/cancel"), &json!({})).await?),
                RunCmd::Fork { id } => print_json(&post_json(&client, &format!("{base}/api/runs/{id}/fork"), &json!({})).await?),
                RunCmd::Steer { id, message, agent } => {
                    print_json(&post_json(&client, &format!("{base}/api/runs/{id}/steer"), &json!({"message": message, "agent_id": agent})).await?);
                }
                RunCmd::Goals { id } => print_json(&get_json(&client, &format!("{base}/api/runs/{id}/goals")).await?),
                RunCmd::Approvals { id } => print_json(&get_json(&client, &format!("{base}/api/runs/{id}/approvals")).await?),
                RunCmd::Approve { id, approval, deny, note } => {
                    print_json(&post_json(&client, &format!("{base}/api/runs/{id}/approvals/{approval}"), &json!({"approved": !deny, "note": note})).await?);
                }
            }
            Ok(())
        }
        Cmd::Sandbox { cmd } => {
            let state = build_state(cfg)?;
            match cmd {
                SandboxCmd::Check => {
                    let report = freenet_loophole::sandbox::sandbox_doctor(&state).await;
                    print_json(&report);
                    if report.get("ok") != Some(&json!(true)) {
                        return Err(anyhow!("sandbox doctor reported failing checks"));
                    }
                }
            }
            Ok(())
        }
        Cmd::Tools => {
            let mut roles = serde_json::Map::new();
            for role in ["control", "tools"] {
                roles.insert(
                    role.to_string(),
                    json!({
                        "role": role,
                        "tools": freenet_loophole::agent_mcp::tools::tool_defs(role),
                    }),
                );
            }
            print_json(&json!({
                "transport": "stdio MCP bridge (freenet-loophole agent-mcp --role control|tools)",
                "roles": roles,
            }));
            Ok(())
        }
        Cmd::Settings { cmd } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            match cmd {
                SettingsCmd::Show => print_json(&get_json(&client, &format!("{base}/api/settings")).await?),
                SettingsCmd::Set { key, value } => {
                    print_json(&put_json(&client, &format!("{base}/api/settings"), &json!({"key": key, "value": value})).await?);
                }
            }
            Ok(())
        }
        Cmd::Subnet { cmd } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            match cmd {
                SubnetCmd::Status => print_json(&get_json(&client, &format!("{base}/api/subnet/status")).await?),
                SubnetCmd::Restart { force } => {
                    let path = if force {
                        format!("{base}/api/subnet/restart?force=1")
                    } else {
                        format!("{base}/api/subnet/restart")
                    };
                    print_json(&post_json(&client, &path, &json!({})).await?);
                }
            }
            Ok(())
        }
        Cmd::Findings { severity } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            let path = match severity {
                Some(s) => format!("{base}/api/findings?severity={s}"),
                None => format!("{base}/api/findings"),
            };
            print_json(&get_json(&client, &path).await?);
            Ok(())
        }
        Cmd::Report { cmd } => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            match cmd {
                ReportCmd::Generate { run, title, format } => {
                    let v = post_json(&client, &format!("{base}/api/reports"), &json!({"run_id":run,"title":title,"format":format})).await?;
                    print_json(&v);
                }
                ReportCmd::List => print_json(&get_json(&client, &format!("{base}/api/reports")).await?),
            }
            Ok(())
        }
        Cmd::Skills { cmd } => {
            let state = build_state(cfg)?;
            match cmd {
                SkillsCmd::List => {
                    for s in skills::list_skills(&state) {
                        println!("{:<40} {:<18} {}", s.id, s.category, s.title);
                    }
                }
                SkillsCmd::Show { id } => {
                    let s = skills::get_skill(&state, &id).ok_or_else(|| anyhow!("unknown skill {id}"))?;
                    println!("{}\n", s.title);
                    println!("{}", s.body);
                }
            }
            Ok(())
        }
        Cmd::Contracts => {
            let client = http_client()?;
            let base = cli.server.trim_end_matches('/').to_string();
            print_json(&get_json(&client, &format!("{base}/api/contracts")).await?);
            Ok(())
        }
    }
}

fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(600))
        .build()
        .context("build http client")
}

async fn get_json(client: &reqwest::Client, url: &str) -> Result<Value> {
    let resp = client.get(url).send().await.with_context(|| format!("GET {url}"))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(anyhow!("GET {url} -> {status}: {text}"));
    }
    Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

async fn put_json(client: &reqwest::Client, url: &str, body: &Value) -> Result<Value> {
    let resp = client
        .put(url)
        .json(body)
        .send()
        .await
        .with_context(|| format!("PUT {url}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!("PUT {url} -> HTTP {status}: {text}"));
    }
    Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

async fn post_json(client: &reqwest::Client, url: &str, body: &Value) -> Result<Value> {
    let resp = client.post(url).json(body).send().await.with_context(|| format!("POST {url}"))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(anyhow!("POST {url} -> {status}: {text}"));
    }
    Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

async fn delete_json(client: &reqwest::Client, url: &str) -> Result<Value> {
    let resp = client.delete(url).send().await.with_context(|| format!("DELETE {url}"))?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(anyhow!("DELETE {url} -> {status}: {text}"));
    }
    Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string()));
}
