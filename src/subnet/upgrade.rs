//! Upgrade outdated subagent-net agent trees onto the current cluster version.
//!
//! subagent-net never resumes an agent whose type (prompt/budget) or MCP tool set differs from
//! the cluster running now: a node only offers the current type ids, so an `outdated` agent
//! stays unplaced until it is upgraded. `POST /v1/agents/{id}/upgrade {tree:true}` copies the
//! root's and its descendants' event history into new agents built from the current cluster
//! (new ids; same budgets, tenant and parent links), supersedes/cancels the old agents, and
//! returns the new root id. This module wires that into the workbench:
//!
//! * [`upgrade_run_agents`] — operator action (`POST /api/runs/:id/upgrade`), active runs only;
//! * [`upgrade_outdated_for_run`] — used automatically by restart recovery, token/wall grants
//!   and resume when the run's current tree contains outdated agents;
//! * after an upgrade the workbench rows that refer to the old agent ids are remapped to the
//!   new ones (run planner id, mirrored agents, intents, tool calls, facts, approvals, events,
//!   code artifacts, ...), so the run continues seamlessly on the upgraded tree.
//!
//! Only the run's **current** trees are considered (its active planner tree and a live goals
//! agent); old planners/workers from earlier attempts are history and are never upgraded.
//! A tree cancelled by a failed/stopped run cannot be revived by an upgrade (its copied history
//! ends cancelled); those agents stay as history and a resumed failed run starts a fresh
//! planner, as before. The hub only upgrades roots (children move with `tree`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};

use crate::model::{Run, RunKind};
use crate::state::AppState;

use super::client::{AgentSummary, HubClient};
use super::sidecar;

/// Safety bound for walking a tree's copied event logs.
const MAX_TREE_AGENTS: usize = 512;

/// All hub agents belonging to a run's trees (tenant match, expanded through parent links like
/// the supervisor's discovery so children that only inherit the tenant are included).
fn run_agents(all: &[AgentSummary], run_id: &str) -> Vec<AgentSummary> {
    let mut known: HashSet<String> = all
        .iter()
        .filter(|a| a.tenant.as_deref() == Some(run_id))
        .map(|a| a.id.clone())
        .collect();
    let mut changed = true;
    while changed {
        changed = false;
        for a in all {
            if known.contains(&a.id) {
                continue;
            }
            if a.parent.as_deref().is_some_and(|p| known.contains(p)) {
                known.insert(a.id.clone());
                changed = true;
            }
        }
    }
    all.iter().filter(|a| known.contains(&a.id)).cloned().collect()
}

/// The subtree rooted at `root` (root first, then descendants in BFS order).
fn subtree_of(root: &AgentSummary, agents: &[AgentSummary]) -> Vec<AgentSummary> {
    let mut out = vec![root.clone()];
    let mut seen: HashSet<String> = HashSet::from([root.id.clone()]);
    let mut i = 0;
    while i < out.len() && out.len() <= MAX_TREE_AGENTS {
        let pid = out[i].id.clone();
        for a in agents {
            if a.parent.as_deref() == Some(pid.as_str()) && seen.insert(a.id.clone()) {
                out.push(a.clone());
            }
        }
        i += 1;
    }
    out
}

/// Pick the run's current root among candidates of one role: prefer a current-cluster copy over
/// an outdated one, then a failed root over a cancelled one, then the longest log.
fn pick_current_root<'a>(candidates: Vec<&'a AgentSummary>) -> Option<&'a AgentSummary> {
    let current: Vec<&AgentSummary> = candidates.iter().copied().filter(|a| !a.outdated).collect();
    let pool = if current.is_empty() { candidates } else { current };
    if let Some(a) = pool
        .iter()
        .copied()
        .filter(|a| a.phase == "failed")
        .max_by_key(|a| a.seq)
    {
        return Some(a);
    }
    pool.into_iter().max_by_key(|a| a.seq)
}

/// The run's current roots that may need upgrading:
/// * its planner (run.subnet_planner_id, the latest live planner root, or — while frozen — the
///   terminal planner root the supervisor adopted), and
/// * a live goals root (decomposition phase / still attached), or — when there is no planner
///   tree — the current terminal goals root (a frozen goals-phase run whose goals agent failed
///   on its own token budget).
/// Historic roots from earlier attempts are excluded.
fn current_roots(run: &Run, agents: &[AgentSummary]) -> Vec<AgentSummary> {
    let mut roots: Vec<AgentSummary> = Vec::new();
    let mut push = |a: &AgentSummary| {
        if !roots.iter().any(|r| r.id == a.id) {
            roots.push(a.clone());
        }
    };
    let planner = run
        .subnet_planner_id
        .as_deref()
        .and_then(|id| {
            agents
                .iter()
                .find(|a| a.id == id && a.parent.is_none() && a.superseded_by.is_none())
        })
        .or_else(|| {
            agents
                .iter()
                .filter(|a| {
                    a.parent.is_none()
                        && a.role() == "planner"
                        && a.superseded_by.is_none()
                        && !a.is_terminal()
                })
                .max_by_key(|a| a.seq)
        });
    let has_planner = planner.is_some();
    let planner = planner.or_else(|| {
        if run.frozen {
            pick_current_root(
                agents
                .iter()
                .filter(|a| {
                    a.parent.is_none()
                        && a.role() == "planner"
                        && a.superseded_by.is_none()
                })
                .collect(),
            )
        } else {
            None
        }
    });
    if let Some(p) = planner {
        push(p);
    }
    let live_goals = agents
        .iter()
        .filter(|a| {
            a.parent.is_none()
                && a.role() == "goals"
                && a.superseded_by.is_none()
                && !a.is_terminal()
        })
        .max_by_key(|a| a.seq);
    if let Some(g) = live_goals {
        push(g);
    } else if !has_planner && run.frozen {
        // Frozen goals-phase run: the goals root failed on its own token budget and is terminal;
        // it is still the current root and must be upgraded so the grant can resume it. A
        // non-frozen run never adopts a terminal goals root (a legacy dead tree stays history).
        if let Some(g) = pick_current_root(
            agents
                .iter()
                .filter(|a| {
                    a.parent.is_none()
                        && a.role() == "goals"
                        && a.superseded_by.is_none()
                })
                .collect(),
        ) {
            push(g);
        }
    }
    roots
}

/// `child_spawned` ids from an agent's raw event log, in event order. The hub's upgrade copies
/// a tree in exactly this order, so old and new child lists pair up positionally.
async fn child_spawned_ids(hub: &HubClient, id: &str) -> Result<Vec<String>> {
    let log = hub
        .events(id, 1, true)
        .await
        .with_context(|| format!("read event log of agent {id}"))?;
    Ok(log
        .events
        .iter()
        .filter_map(|e| {
            let ev = &e.event;
            if ev.get("type").and_then(Value::as_str) == Some("child_spawned") {
                ev.get("id").and_then(Value::as_str).map(ToString::to_string)
            } else {
                None
            }
        })
        .collect())
}

/// Map old→new agent ids across an upgraded tree by pairing each agent's `child_spawned`
/// events (old root's log vs the copied new root's log), breadth-first.
async fn map_upgraded_tree(
    hub: &HubClient,
    old_root: &str,
    new_root: &str,
    warnings: &mut Vec<String>,
) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    map.insert(old_root.to_string(), new_root.to_string());
    let mut queue: VecDeque<(String, String)> = VecDeque::from([(old_root.to_string(), new_root.to_string())]);
    while let Some((old, new)) = queue.pop_front() {
        let old_children = match child_spawned_ids(hub, &old).await {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("could not read old agent {old}'s children: {e:#}"));
                continue;
            }
        };
        let new_children = match child_spawned_ids(hub, &new).await {
            Ok(v) => v,
            Err(e) => {
                warnings.push(format!("could not read upgraded agent {new}'s children: {e:#}"));
                continue;
            }
        };
        if old_children.len() != new_children.len() {
            warnings.push(format!(
                "agent tree mismatch while mapping {old} → {new}: {} old child(ren) vs {} upgraded; unmatched agents keep their old ids",
                old_children.len(),
                new_children.len()
            ));
        }
        for (o, n) in old_children.iter().zip(new_children.iter()) {
            if map.len() >= MAX_TREE_AGENTS {
                warnings.push("agent tree too large to map completely; unmatched agents keep their old ids".into());
                break;
            }
            if !map.contains_key(o) {
                map.insert(o.clone(), n.clone());
                queue.push_back((o.clone(), n.clone()));
            }
        }
    }
    map
}

/// Upgrade the run's current outdated trees. Returns the report described in
/// [`upgrade_run_agents`]. Never errors just because there is nothing to upgrade.
async fn upgrade_core(
    state: &Arc<AppState>,
    hub: &HubClient,
    run: &Run,
    agents: &[AgentSummary],
) -> Result<Value> {
    let run_id = run.id.clone();
    let cluster_version = hub.cluster_version().await.ok().flatten();
    let mut upgraded: Vec<Value> = Vec::new();
    let mut skipped: Vec<Value> = Vec::new();
    let mut mapping: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut pairs: Vec<(String, String)> = Vec::new();

    for root in current_roots(run, agents) {
        let subtree = subtree_of(&root, agents);
        let has_outdated = root.outdated || subtree.iter().any(|a| a.outdated);
        if !has_outdated {
            continue;
        }
        if root.phase == "cancelled" {
            skipped.push(json!({
                "root": root.id,
                "role": root.role(),
                "reason": "tree root is cancelled; a failed/stopped run's tree cannot be revived by an upgrade (resume starts a fresh planner)",
            }));
            continue;
        }
        let old_root = root.id.clone();
        let spawned = match hub.upgrade(&old_root, true).await {
            Ok(sp) => sp,
            Err(e) => {
                skipped.push(json!({
                    "root": old_root,
                    "role": root.role(),
                    "reason": format!("hub upgrade failed: {e:#}"),
                }));
                continue;
            }
        };
        let new_root = spawned.id.clone();
        let mut tree_warnings = Vec::new();
        let map = map_upgraded_tree(hub, &old_root, &new_root, &mut tree_warnings).await;
        // Every old subtree member should have a copy; report any that could not be mapped.
        for a in &subtree {
            if !map.contains_key(&a.id) {
                tree_warnings.push(format!(
                    "old {} agent {} has no mapped upgraded copy; its rows keep the old id",
                    a.role(),
                    a.id
                ));
            }
        }
        let old_agents: Vec<String> = subtree.iter().map(|a| a.id.clone()).collect();
        let new_agents: Vec<String> = old_agents
            .iter()
            .filter_map(|o| map.get(o).cloned())
            .collect();
        let count = new_agents.len();
        for (o, n) in &map {
            if o != n {
                mapping.insert(o.clone(), json!(n));
                pairs.push((o.clone(), n.clone()));
            }
        }
        // If the planner root moved, the run's planner id follows the copy (the DB remap below
        // also rewrites it; set it explicitly in case the old planner was a fallback discovery).
        if root.role() == "planner" {
            let new_root_value = new_root.clone();
            let _ = state.update_run(&run_id, |r| {
                r.subnet_planner_id = Some(new_root_value.clone());
            });
        }
        upgraded.push(json!({
            "old_root": old_root,
            "new_root": new_root,
            "role": root.role(),
            "old_agents": old_agents,
            "new_agents": new_agents,
            "count": count,
            "warnings": tree_warnings,
        }));
    }

    // Remap every workbench row that refers to the old agents (run-scoped + shared library).
    let changed_rows = if pairs.is_empty() {
        0
    } else {
        state
            .db
            .remap_subnet_agent_ids(&pairs)
            .context("remap workbench rows to the upgraded agents")?
    };

    if !upgraded.is_empty() {
        state.emit(
            "run",
            Some(&run_id),
            None,
            json!({
                "action": "agents_upgraded",
                "run_id": run_id,
                "upgraded": upgraded,
                "mapping": mapping,
                "cluster_version": cluster_version,
                "changed_rows": changed_rows,
            }),
        );
        for entry in &upgraded {
            let new_root = entry["new_root"].as_str().unwrap_or("");
            let old_root = entry["old_root"].as_str().unwrap_or("");
            let count = entry["count"].as_u64().unwrap_or(0);
            let msg = format!(
                "agents upgraded to the current cluster version: {} agent(s) moved from planner/tree {} → {} (history preserved; old agents superseded)",
                count,
                &old_root[..old_root.len().min(8)],
                &new_root[..new_root.len().min(8)]
            );
            let _ = state.agent_event(
                new_root,
                &run_id,
                "note",
                &msg,
                json!({"old_root": old_root, "new_root": new_root, "mapping": mapping, "cluster_version": cluster_version}),
            );
        }
    }

    let mut message = if upgraded.is_empty() {
        if skipped.is_empty() {
            "all agents already run the current cluster version; nothing to upgrade".to_string()
        } else {
            "no live outdated agent tree could be upgraded".to_string()
        }
    } else {
        let trees = upgraded.len();
        let moved: u64 = upgraded.iter().map(|u| u["count"].as_u64().unwrap_or(0)).sum();
        format!(
            "upgraded {} agent tree{} ({} agent{}) to the current cluster version; history preserved",
            trees,
            if trees == 1 { "" } else { "s" },
            moved,
            if moved == 1 { "" } else { "s" },
        )
    };
    if !skipped.is_empty() {
        message.push_str(&format!("; {} tree(s) skipped", skipped.len()));
    }
    Ok(json!({
        "ok": true,
        "run_id": run_id,
        "cluster_version": cluster_version,
        "upgraded": upgraded,
        "skipped": skipped,
        "mapping": mapping,
        "changed_rows": changed_rows,
        "message": message,
    }))
}

/// Upgrade the run's current outdated agent trees if there are any. Returns `None` when every
/// current tree already runs the current cluster version (nothing to do), `Some(report)`
/// otherwise (including when outdated trees had to be skipped). Used by the automatic paths:
/// restart recovery, token/wall grants on active runs, resume.
pub async fn upgrade_outdated_for_run(
    state: &Arc<AppState>,
    hub: &HubClient,
    run_id: &str,
) -> Result<Option<Value>> {
    let Some(run) = state.db.get_run(run_id)? else {
        return Ok(None);
    };
    let all = hub.list_agents().await?;
    let agents = run_agents(&all, run_id);
    let any_outdated = current_roots(&run, &agents)
        .iter()
        .any(|root| root.outdated || subtree_of(root, &agents).iter().any(|a| a.outdated));
    if !any_outdated {
        return Ok(None);
    }
    let report = upgrade_core(state, hub, &run, &agents).await?;
    Ok(Some(report))
}

/// Operator action (`POST /api/runs/:id/upgrade`): upgrade the run's current outdated agent
/// trees onto the current cluster version. Only active runs can be upgraded — a failed or
/// finished run has no live tree to move (resuming a failed run starts a fresh planner).
pub async fn upgrade_run_agents(state: &Arc<AppState>, run_id: &str) -> Result<Value> {
    let run = state
        .db
        .get_run(run_id)?
        .ok_or_else(|| anyhow!("unknown run {run_id}"))?;
    if run.kind != RunKind::Autonomous {
        return Err(anyhow!(
            "run {run_id} is not an autonomous run; only autonomous runs have an agent tree to upgrade"
        ));
    }
    if run.status.is_terminal() {
        return Err(anyhow!(
            "run {run_id} has finished (status={}); outdated agents are only upgraded for active runs (resuming a failed run starts a fresh planner)",
            run.status.as_str()
        ));
    }
    sidecar::start(state).await?;
    let hub = sidecar::client(state).await?;
    let all = hub.list_agents().await?;
    let agents = run_agents(&all, run_id);
    let run = state.db.get_run(run_id)?.unwrap_or(run);
    upgrade_core(state, &hub, &run, &agents).await
}

/// True when the run has a current (live, non-superseded) tree with outdated agents. Handy for
/// callers that already hold the agent list; mirrors [`upgrade_outdated_for_run`].
pub fn has_outdated_tree(run: &Run, agents: &[AgentSummary]) -> bool {
    current_roots(run, agents)
        .iter()
        .any(|root| root.outdated || subtree_of(root, agents).iter().any(|a| a.outdated))
}
