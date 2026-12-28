//! SQLite persistence. JSON documents keep the schema small and let the domain
//! model evolve without migrations; a few indexed columns exist for filtering.

use crate::model::*;
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

fn json<T: serde::Serialize>(v: &T) -> Result<String> {
    Ok(serde_json::to_string(v)?)
}

fn from_row<T: for<'a> serde::Deserialize<'a>>(s: String) -> Result<T> {
    Ok(serde_json::from_str(&s)?)
}

/// Role label used as the base of auto-assigned agent display names.
pub fn agent_role_label(role: &str) -> &'static str {
    match role {
        "planner" => "Planner",
        "goals" => "Goals",
        "worker" => "Worker",
        "reverse" => "Reverse",
        "retester" => "Retester",
        _ => "Agent",
    }
}

/// The index of an auto-assigned name (`Planner` → 1, `Worker 3` → 3); `None` when `name` is
/// not an auto name for `role`.
pub fn auto_agent_number(name: &str, role: &str) -> Option<usize> {
    let base = agent_role_label(role);
    if name == base {
        return Some(1);
    }
    let rest = name.strip_prefix(base)?.strip_prefix(' ')?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// True when `name` looks auto-assigned for `role` (so a role correction can rename it).
fn is_auto_agent_name(name: &str, role: &str) -> bool {
    auto_agent_number(name, role).is_some()
}

/// Next free display name for an agent of `role` in `run_id` (rows are scoped by run id —
/// retester rows use the retest id as their run id).
///
/// `Planner` and `Goals` are unnumbered while they are the only agent of that role in the run
/// (`Planner`, `Planner 2`, `Planner 3`, … once a resume/upgrade spawns another); every other
/// role is always numbered (`Worker 1`, `Worker 2`, …). Names are never reused and never
/// depend on the agent id, so they stay stable across workbench restarts.
fn next_agent_name(conn: &Connection, run_id: &str, role: &str, agent_id: &str) -> Result<String> {
    let base = agent_role_label(role);
    let mut stmt = conn.prepare("SELECT data FROM subnet_agents WHERE run_id = ?1 AND agent_id != ?2")?;
    let rows = stmt.query_map(params![run_id, agent_id], |r| r.get::<_, String>(0))?;
    let mut same_role = 0usize;
    let mut max_n = 0usize;
    for r in rows {
        let row: SubnetAgent = from_row(r?)?;
        // Rows that do not have a name yet (pre-name rows awaiting backfill) are not counted;
        // the backfill walks them in creation order and names them one by one.
        if row.role != role || row.name.is_empty() {
            continue;
        }
        same_role += 1;
        if let Some(n) = auto_agent_number(&row.name, role) {
            max_n = max_n.max(n);
        }
    }
    let always_number = !matches!(role, "planner" | "goals");
    if same_role == 0 && !always_number {
        Ok(base.to_string())
    } else {
        Ok(format!("{base} {}", max_n.max(same_role) + 1))
    }
}

/// Give rows created before display names existed their names, in creation order.
fn backfill_agent_names(conn: &Connection) -> Result<()> {
    let mut stmt = conn.prepare("SELECT agent_id, data FROM subnet_agents ORDER BY created_at ASC, rowid ASC")?;
    let rows: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    drop(stmt);
    for (agent_id, data) in rows {
        let mut row: SubnetAgent = match from_row(data) {
            Ok(r) => r,
            Err(_) => continue,
        };
        if !row.name.is_empty() {
            continue;
        }
        row.name = next_agent_name(conn, &row.run_id, &row.role, &row.agent_id)?;
        conn.execute(
            "UPDATE subnet_agents SET data = ?2 WHERE agent_id = ?1",
            params![agent_id, json(&row)?],
        )?;
    }
    Ok(())
}

/// Error stored by the pre-persistence startup recovery: running/starting
/// testnets were marked stopped because their child processes died with the
/// previous server. The migration of legacy rows clears it (the records are
/// restartable now) and marks their nodes dead.
const LEGACY_TESTNET_RESTART_ERROR: &str = "server restarted; node processes are no longer live";

fn testnet_name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

/// Give a testnet record a non-empty name derived from its id (legacy/imported rows).
fn fallback_testnet_name(id: &str) -> String {
    format!("testnet-{}", id.trim_start_matches("tn_"))
}

/// Bring the `testnets` table to the unique-name schema, including existing databases:
///
/// * add the indexed `name` column and backfill it from the JSON document;
/// * trim/normalize names and deduplicate legacy rows (testnet names are unique
///   case-insensitively). When several records share a name, the one kept is the
///   running/starting record first, then the newest; the others are renamed to
///   `<name>-<id suffix>` (deterministic and still recognizable);
/// * clear the old "server restarted" recovery error and mark non-running nodes
///   dead so stopped/failed records reflect reality;
/// * create the case-insensitive unique index `idx_testnets_name`;
/// * update corresponding `testnet:<id>` graph labels to match the migrated names
///   (renamed duplicates, trimmed names and blank names backfilled from the id) and
///   repair stale labels left by an interrupted earlier run.
///
/// Runs in a single transaction so a failure cannot leave renamed rows with stale
/// graph labels; running it on every open is idempotent.
fn migrate_testnet_names(conn: &Connection) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    let has_name = {
        let mut stmt = tx.prepare("PRAGMA table_info(testnets)")?;
        let mut cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
        let mut found = false;
        for c in cols.by_ref() {
            if c? == "name" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_name {
        tx.execute("ALTER TABLE testnets ADD COLUMN name TEXT", [])?;
    }

    struct Row {
        id: String,
        created_at: String,
        value: Value,
        name: String,
        db_name: Option<String>,
        status: String,
        changed: bool,
    }

    let mut rows: Vec<Row> = {
        let mut stmt = tx.prepare(
            "SELECT id, data, created_at, name FROM testnets ORDER BY created_at ASC, rowid ASC",
        )?;
        let mapped = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in mapped {
            let (id, data, created_at, db_name) = item?;
            let mut value: Value = serde_json::from_str(&data)
                .with_context(|| format!("parse testnet {id} data during migration"))?;
            let old_name = value
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let mut name = old_name.clone();
            if name.is_empty() {
                name = fallback_testnet_name(&id);
            }
            let status = value
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut changed = false;
            if name != old_name || value.get("name").and_then(Value::as_str) != Some(name.as_str()) {
                value["name"] = serde_json::json!(name);
                changed = true;
            }
            // Legacy recovery cleanup: stopped records are not failed starts and
            // their old node processes are no longer managed/live.
            if status == "stopped"
                && value.get("error").and_then(Value::as_str) == Some(LEGACY_TESTNET_RESTART_ERROR)
            {
                if let Some(obj) = value.as_object_mut() {
                    obj.remove("error");
                }
                changed = true;
            }
            if status != "running" && status != "starting" {
                if let Some(nodes) = value.get_mut("nodes").and_then(Value::as_array_mut) {
                    for node in nodes {
                        if node.get("alive").and_then(Value::as_bool) == Some(true) {
                            node["alive"] = serde_json::json!(false);
                            changed = true;
                        }
                    }
                }
            }
            out.push(Row {
                id,
                created_at,
                value,
                name,
                db_name,
                status,
                changed,
            });
        }
        out
    };

    // Deduplicate case-insensitively. Keep the running/starting record (then the
    // newest) under the original name; rename the others deterministically.
    let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, row) in rows.iter().enumerate() {
        groups.entry(testnet_name_key(&row.name)).or_default().push(idx);
    }
    let mut used: HashSet<String> = rows
        .iter()
        .map(|r| testnet_name_key(&r.name))
        .collect();
    let mut renames: Vec<(String, String, String)> = Vec::new();
    let mut duplicate_groups: Vec<Vec<usize>> = groups.into_values().filter(|g| g.len() > 1).collect();
    duplicate_groups.sort_by_key(|g| g[0]);
    for mut group in duplicate_groups {
        group.sort_by(|&a, &b| {
            let rank = |r: &Row| match r.status.as_str() {
                "running" => 0u8,
                "starting" => 1u8,
                _ => 2u8,
            };
            rank(&rows[a])
                .cmp(&rank(&rows[b]))
                .then_with(|| rows[b].created_at.cmp(&rows[a].created_at))
                .then_with(|| rows[a].id.cmp(&rows[b].id))
        });
        let keep = group[0];
        for &idx in group.iter().skip(1) {
            let base = rows[keep].name.clone();
            let id_suffix = rows[idx].id.trim_start_matches("tn_").to_string();
            let mut candidate = format!("{base}-{id_suffix}");
            let mut n = 2u32;
            while used.contains(&testnet_name_key(&candidate)) {
                candidate = format!("{base}-{id_suffix}-{n}");
                n += 1;
            }
            used.insert(testnet_name_key(&candidate));
            let old = rows[idx].name.clone();
            rows[idx].name = candidate.clone();
            rows[idx].value["name"] = serde_json::json!(candidate);
            rows[idx].changed = true;
            renames.push((rows[idx].id.clone(), old, candidate));
        }
    }

    for row in &rows {
        let name_changed = row.db_name.as_deref() != Some(row.name.as_str());
        if !row.changed && !name_changed {
            continue;
        }
        let data = serde_json::to_string(&row.value)?;
        tx.execute(
            "UPDATE testnets SET data = ?2, name = ?3 WHERE id = ?1",
            params![row.id, data, row.name],
        )
        .with_context(|| format!("update testnet {} during name migration", row.id))?;
    }

    // Keep testnet graph labels in sync with every migrated name (trimmed, backfilled and
    // deduplicated). This also repairs labels left stale by an interrupted earlier run.
    for row in &rows {
        let gid = format!("testnet:{}", row.id);
        let existing: Option<String> = tx
            .query_row("SELECT data FROM graph_nodes WHERE id = ?1", params![gid], |r| r.get(0))
            .optional()?;
        if let Some(data) = existing {
            if let Ok(mut node) = from_row::<GraphNode>(data) {
                if node.label != row.name {
                    node.label = row.name.clone();
                    tx.execute(
                        "UPDATE graph_nodes SET data = ?2 WHERE id = ?1",
                        params![gid, json(&node)?],
                    )?;
                }
            }
        }
    }
    for (id, old, new) in &renames {
        tracing::warn!(testnet = %id, old = %old, new = %new, "renamed duplicate testnet name during migration (testnet names are unique)");
    }

    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_testnets_name ON testnets(name COLLATE NOCASE);",
    )?;
    tx.commit()?;
    Ok(())
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS testnets (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL, name TEXT
            );
            CREATE TABLE IF NOT EXISTS artifacts (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS instances (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, testnet_id TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_instances_testnet ON instances(testnet_id);
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at);
            CREATE TABLE IF NOT EXISTS intents (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                status TEXT NOT NULL, sequence INTEGER NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_intents_run ON intents(run_id, sequence);
            CREATE TABLE IF NOT EXISTS agents (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_agents_run ON agents(run_id);
            CREATE TABLE IF NOT EXISTS agent_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL,
                run_id TEXT NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL,
                message TEXT NOT NULL DEFAULT '', data TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_run ON agent_events(run_id, id);
            CREATE INDEX IF NOT EXISTS idx_events_agent ON agent_events(agent_id, seq);
            CREATE TABLE IF NOT EXISTS facts (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_facts_run ON facts(run_id);
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, vector_id TEXT,
                severity TEXT, status TEXT, instance_id TEXT, run_id TEXT,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_findings_vector ON findings(vector_id);
            CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
            CREATE TABLE IF NOT EXISTS evidence (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, run_id TEXT,
                finding_id TEXT, sha256 TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence(run_id);
            CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
            CREATE TABLE IF NOT EXISTS graph_nodes (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, run_id TEXT,
                kind TEXT, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS graph_edges (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, run_id TEXT,
                from_id TEXT, to_id TEXT, relation TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_graph_run ON graph_nodes(run_id);
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS goals (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_goals_run ON goals(run_id, created_at);
            CREATE TABLE IF NOT EXISTS constraints (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_constraints_run ON constraints(run_id);
            CREATE TABLE IF NOT EXISTS tool_calls (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                call_id TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL, status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_tool_calls_run ON tool_calls(run_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_tool_calls_call ON tool_calls(run_id, call_id);
            CREATE TABLE IF NOT EXISTS approvals (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                status TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_approvals_run ON approvals(run_id, created_at);
            CREATE TABLE IF NOT EXISTS subnet_agents (
                agent_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, data TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_subnet_agents_run ON subnet_agents(run_id);
            CREATE TABLE IF NOT EXISTS subnet_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
                agent_id TEXT, seq INTEGER NOT NULL, event_json TEXT NOT NULL, at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_subnet_events_run ON subnet_events(run_id, id);
            CREATE TABLE IF NOT EXISTS subnet_cluster (
                id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assets (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_assets_kind ON assets(kind);
            CREATE TABLE IF NOT EXISTS asset_versions (
                id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, data TEXT NOT NULL,
                code_hash_hex TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_asset_versions_asset ON asset_versions(asset_id);
            CREATE TABLE IF NOT EXISTS asset_relations (
                id TEXT PRIMARY KEY, from_asset_id TEXT NOT NULL, to_asset_id TEXT NOT NULL,
                relation TEXT NOT NULL, data TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_asset_relations_from ON asset_relations(from_asset_id);
            CREATE INDEX IF NOT EXISTS idx_asset_relations_to ON asset_relations(to_asset_id);
            CREATE TABLE IF NOT EXISTS asset_deployments (
                id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, data TEXT NOT NULL,
                environment TEXT NOT NULL, testnet_id TEXT, instance_id TEXT,
                contract_key TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_asset_deployments_asset ON asset_deployments(asset_id);
            CREATE INDEX IF NOT EXISTS idx_asset_deployments_instance ON asset_deployments(instance_id);
            CREATE TABLE IF NOT EXISTS finding_assets (
                id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, asset_id TEXT NOT NULL,
                data TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'affected', created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_finding_assets_finding ON finding_assets(finding_id);
            CREATE INDEX IF NOT EXISTS idx_finding_assets_asset ON finding_assets(asset_id);
            CREATE TABLE IF NOT EXISTS custom_vectors (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, code TEXT NOT NULL,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS retests (
                id TEXT PRIMARY KEY, finding_id TEXT NOT NULL, data TEXT NOT NULL,
                mode TEXT NOT NULL, status TEXT NOT NULL, asset_id TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_retests_finding ON retests(finding_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_retests_asset ON retests(asset_id);
            CREATE INDEX IF NOT EXISTS idx_retests_status ON retests(status);
            CREATE TABLE IF NOT EXISTS code_artifacts (
                id TEXT PRIMARY KEY, data TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
                language TEXT NOT NULL, asset_id TEXT, finding_id TEXT,
                created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_code_artifacts_updated ON code_artifacts(updated_at);
            CREATE INDEX IF NOT EXISTS idx_code_artifacts_asset ON code_artifacts(asset_id);
            CREATE INDEX IF NOT EXISTS idx_code_artifacts_finding ON code_artifacts(finding_id);
            CREATE TABLE IF NOT EXISTS code_artifact_versions (
                artifact_id TEXT NOT NULL, version INTEGER NOT NULL, data TEXT NOT NULL,
                digest TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
                PRIMARY KEY (artifact_id, version)
            );
            "#,
        )?;
        migrate_testnet_names(&conn)?;
        backfill_agent_names(&conn)?;
        Ok(())
    }

    // ---- meta / settings -------------------------------------------------

    pub fn get_meta(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Ok(conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Ok(conn
            .query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO settings(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn all_settings(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT key, value FROM settings ORDER BY key")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    // ---- testnets --------------------------------------------------------

    pub fn save_testnet(&self, t: &Testnet) -> Result<()> {
        let mut t = t.clone();
        let trimmed = t.name.trim().to_string();
        t.name = if trimmed.is_empty() {
            fallback_testnet_name(&t.id)
        } else {
            trimmed
        };
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        // Enforce uniqueness under the DB lock with the same Unicode-aware key used by
        // name lookup; SQLite's COLLATE NOCASE unique index is an ASCII-only backstop.
        let key = testnet_name_key(&t.name);
        {
            let mut stmt = conn.prepare("SELECT id, name FROM testnets WHERE id <> ?1")?;
            let rows = stmt.query_map(params![&t.id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })?;
            for row in rows {
                let (other_id, other_name) = row?;
                if testnet_name_key(other_name.as_deref().unwrap_or("")) == key {
                    bail!(
                        "testnet name '{}' is already in use by testnet {other_id}; testnet names must be unique",
                        t.name
                    );
                }
            }
        }
        let data = json(&t)?;
        conn.execute(
            "INSERT INTO testnets(id, data, created_at, name) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, name = excluded.name",
            params![&t.id, data, &t.created_at, &t.name],
        )
        .with_context(|| format!("save testnet {} (name '{}')", t.id, t.name))?;
        Ok(())
    }

    pub fn get_testnet(&self, id: &str) -> Result<Option<Testnet>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM testnets WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn get_testnet_by_name(&self, name: &str) -> Result<Option<Testnet>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let key = testnet_name_key(name);
        // Compare in Rust so Unicode case folding matches the API's uniqueness check
        // (SQLite COLLATE NOCASE only folds ASCII).
        let mut stmt = conn.prepare("SELECT data FROM testnets")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for data in rows {
            let t: Testnet = from_row(data?)?;
            if testnet_name_key(&t.name) == key {
                return Ok(Some(t));
            }
        }
        Ok(None)
    }

    pub fn list_testnets(&self) -> Result<Vec<Testnet>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM testnets ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Testnet>(r?)?);
        }
        Ok(out)
    }

    pub fn delete_testnet(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM testnets WHERE id = ?1", params![id])?;
        Ok(())
    }

    // ---- artifacts / instances ------------------------------------------

    pub fn save_artifact(&self, a: &ContractArtifact) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO artifacts(id, data, created_at) VALUES(?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![a.id, json(a)?, a.created_at],
        )?;
        Ok(())
    }

    pub fn get_artifact(&self, id: &str) -> Result<Option<ContractArtifact>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM artifacts WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_artifacts(&self) -> Result<Vec<ContractArtifact>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM artifacts ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<ContractArtifact>(r?)?);
        }
        Ok(out)
    }

    pub fn find_artifact_by_kind(&self, kind: &str) -> Result<Option<ContractArtifact>> {
        Ok(self.list_artifacts()?.into_iter().find(|a| a.kind == kind))
    }

    pub fn save_instance(&self, i: &ContractInstance) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO instances(id, data, testnet_id, created_at) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![i.id, json(i)?, i.testnet_id, i.created_at],
        )?;
        Ok(())
    }

    pub fn get_instance(&self, id: &str) -> Result<Option<ContractInstance>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM instances WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_instances(&self) -> Result<Vec<ContractInstance>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM instances ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<ContractInstance>(r?)?);
        }
        Ok(out)
    }

    pub fn list_instances_for_testnet(&self, testnet_id: &str) -> Result<Vec<ContractInstance>> {
        Ok(self
            .list_instances()?
            .into_iter()
            .filter(|i| i.testnet_id == testnet_id)
            .collect())
    }

    pub fn delete_instance(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM instances WHERE id = ?1", params![id])?;
        Ok(())
    }

    // ---- runs ------------------------------------------------------------

    pub fn save_run(&self, r: &Run) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO runs(id, data, status, created_at) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, status = excluded.status",
            params![r.id, json(r)?, r.status.as_str(), r.created_at],
        )?;
        Ok(())
    }

    pub fn get_run(&self, id: &str) -> Result<Option<Run>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM runs WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_runs(&self, limit: usize) -> Result<Vec<Run>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM runs ORDER BY created_at DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Run>(r?)?);
        }
        Ok(out)
    }

    pub fn list_active_runs(&self) -> Result<Vec<Run>> {
        Ok(self
            .list_runs(500)?
            .into_iter()
            .filter(|r| matches!(r.status, RunStatus::Queued | RunStatus::Planning | RunStatus::Running | RunStatus::Paused))
            .collect())
    }

    // ---- intents ---------------------------------------------------------

    pub fn next_intent_sequence(&self, run_id: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let max: Option<i64> = conn.query_row(
            "SELECT MAX(sequence) FROM intents WHERE run_id = ?1",
            params![run_id],
            |r| r.get(0),
        )?;
        Ok(max.map(|m| (m + 1) as u32).unwrap_or(0))
    }

    pub fn save_intent(&self, i: &Intent) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO intents(id, run_id, data, status, sequence, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, status = excluded.status",
            params![i.id, i.run_id, json(i)?, i.status.as_str(), i.sequence as i64, i.created_at],
        )?;
        Ok(())
    }

    pub fn get_intent(&self, id: &str) -> Result<Option<Intent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM intents WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_intents(&self, run_id: &str) -> Result<Vec<Intent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt =
            conn.prepare("SELECT data FROM intents WHERE run_id = ?1 ORDER BY sequence ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Intent>(r?)?);
        }
        Ok(out)
    }

    // ---- agents / events -------------------------------------------------

    pub fn save_agent(&self, a: &Agent) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO agents(id, run_id, data, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            params![a.id, a.run_id, json(a)?, a.created_at, a.updated_at],
        )?;
        Ok(())
    }

    pub fn get_agent(&self, id: &str) -> Result<Option<Agent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM agents WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_agents(&self, run_id: &str) -> Result<Vec<Agent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM agents WHERE run_id = ?1 ORDER BY created_at ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Agent>(r?)?);
        }
        Ok(out)
    }

    pub fn append_event(
        &self,
        agent_id: &str,
        run_id: &str,
        kind: &str,
        message: &str,
        data: serde_json::Value,
    ) -> Result<AgentEvent> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let next_seq: i64 = conn.query_row(
            "SELECT COALESCE(MAX(seq), -1) + 1 FROM agent_events WHERE agent_id = ?1",
            params![agent_id],
            |r| r.get(0),
        )?;
        let created_at = now_iso();
        conn.execute(
            "INSERT INTO agent_events(agent_id, run_id, seq, kind, message, data, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![agent_id, run_id, next_seq, kind, message, json(&data)?, created_at],
        )?;
        let id = conn.last_insert_rowid();
        Ok(AgentEvent {
            id,
            agent_id: agent_id.to_string(),
            run_id: run_id.to_string(),
            seq: next_seq,
            kind: kind.to_string(),
            message: message.to_string(),
            data,
            created_at,
        })
    }

    fn event_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentEvent> {
        let message: String = row.get(4)?;
        let data: String = row.get(5)?;
        Ok(AgentEvent {
            id: row.get(0)?,
            agent_id: row.get(1)?,
            run_id: row.get(2)?,
            seq: row.get(3)?,
            kind: row.get(6)?,
            message,
            data: serde_json::from_str(&data).unwrap_or(serde_json::Value::Null),
            created_at: row.get(7)?,
        })
    }

    pub fn list_events(&self, run_id: &str, after_id: i64, limit: usize) -> Result<Vec<AgentEvent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, agent_id, run_id, seq, message, data, kind, created_at
             FROM agent_events WHERE run_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![run_id, after_id, limit as i64], Self::event_from_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn list_agent_events(&self, agent_id: &str, after_seq: i64, limit: usize) -> Result<Vec<AgentEvent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, agent_id, run_id, seq, message, data, kind, created_at
             FROM agent_events WHERE agent_id = ?1 AND seq > ?2 ORDER BY seq ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![agent_id, after_seq, limit as i64], Self::event_from_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn list_recent_events(&self, limit: usize) -> Result<Vec<AgentEvent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, agent_id, run_id, seq, message, data, kind, created_at
             FROM agent_events ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::event_from_row)?;
        let mut out = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        out.reverse();
        Ok(out)
    }

    // ---- facts -----------------------------------------------------------

    pub fn save_fact(&self, f: &Fact) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO facts(id, run_id, data, created_at) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![f.id, f.run_id, json(f)?, f.created_at],
        )?;
        Ok(())
    }

    pub fn list_facts(&self, run_id: &str) -> Result<Vec<Fact>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM facts WHERE run_id = ?1 ORDER BY created_at ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Fact>(r?)?);
        }
        Ok(out)
    }

    // ---- findings --------------------------------------------------------

    pub fn save_finding(&self, f: &Finding) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO findings(id, data, vector_id, severity, status, instance_id, run_id, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, vector_id = excluded.vector_id,
               severity = excluded.severity, status = excluded.status,
               instance_id = excluded.instance_id, run_id = excluded.run_id,
               updated_at = excluded.updated_at",
            params![
                f.id,
                json(f)?,
                f.vector_id,
                f.severity.as_str(),
                f.status.as_str(),
                f.instance_id,
                f.run_id,
                f.created_at,
                f.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn get_finding(&self, id: &str) -> Result<Option<Finding>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM findings WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_findings(&self) -> Result<Vec<Finding>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM findings ORDER BY updated_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Finding>(r?)?);
        }
        Ok(out)
    }

    pub fn list_findings_for_run(&self, run_id: &str) -> Result<Vec<Finding>> {
        Ok(self
            .list_findings()?
            .into_iter()
            .filter(|f| f.run_id.as_deref() == Some(run_id))
            .collect())
    }

    pub fn find_finding_for_vector_instance(&self, vector_id: &str, instance_id: Option<&str>) -> Result<Option<Finding>> {
        Ok(self
            .list_findings()?
            .into_iter()
            .find(|f| f.vector_id.as_deref() == Some(vector_id) && f.instance_id.as_deref() == instance_id))
    }

    // ---- evidence --------------------------------------------------------

    pub fn save_evidence(&self, e: &Evidence) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO evidence(id, data, run_id, finding_id, sha256, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, finding_id = excluded.finding_id",
            params![e.id, json(e)?, e.run_id, e.finding_id, e.sha256, e.created_at],
        )?;
        Ok(())
    }

    pub fn get_evidence(&self, id: &str) -> Result<Option<Evidence>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM evidence WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_evidence(&self) -> Result<Vec<Evidence>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM evidence ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Evidence>(r?)?);
        }
        Ok(out)
    }

    pub fn evidence_for_finding(&self, finding_id: &str) -> Result<Vec<Evidence>> {
        Ok(self
            .list_evidence()?
            .into_iter()
            .filter(|e| e.finding_id.as_deref() == Some(finding_id))
            .collect())
    }

    pub fn link_evidence_to_finding(&self, evidence_ids: &[String], finding_id: &str) -> Result<()> {
        for id in evidence_ids {
            if let Some(mut e) = self.get_evidence(id)? {
                e.finding_id = Some(finding_id.to_string());
                self.save_evidence(&e)?;
            }
        }
        Ok(())
    }

    // ---- graph -----------------------------------------------------------

    pub fn save_graph_node(&self, n: &GraphNode) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO graph_nodes(id, data, run_id, kind, created_at) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![n.id, json(n)?, n.run_id, n.kind, n.created_at],
        )?;
        Ok(())
    }

    pub fn save_graph_edge(&self, e: &GraphEdge) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO graph_edges(id, data, run_id, from_id, to_id, relation, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![e.id, json(e)?, e.run_id, e.from, e.to, e.relation, e.created_at],
        )?;
        Ok(())
    }

    pub fn list_graph(&self, run_id: Option<&str>) -> Result<GraphView> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        match run_id {
            Some(rid) => {
                let mut stmt = conn.prepare("SELECT data FROM graph_nodes WHERE run_id = ?1 OR run_id IS NULL ORDER BY created_at ASC")?;
                let rows = stmt.query_map(params![rid], |r| r.get::<_, String>(0))?;
                for r in rows {
                    nodes.push(from_row::<GraphNode>(r?)?);
                }
                let mut stmt = conn.prepare("SELECT data FROM graph_edges WHERE run_id = ?1 OR run_id IS NULL ORDER BY created_at ASC")?;
                let rows = stmt.query_map(params![rid], |r| r.get::<_, String>(0))?;
                for r in rows {
                    edges.push(from_row::<GraphEdge>(r?)?);
                }
            }
            None => {
                let mut stmt = conn.prepare("SELECT data FROM graph_nodes ORDER BY created_at ASC")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for r in rows {
                    nodes.push(from_row::<GraphNode>(r?)?);
                }
                let mut stmt = conn.prepare("SELECT data FROM graph_edges ORDER BY created_at ASC")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for r in rows {
                    edges.push(from_row::<GraphEdge>(r?)?);
                }
            }
        }
        Ok(GraphView { nodes, edges })
    }

    // ---- reports ---------------------------------------------------------

    pub fn save_report(&self, r: &ReportInfo) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO reports(id, data, created_at) VALUES(?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![r.id, json(r)?, r.created_at],
        )?;
        Ok(())
    }

    pub fn get_report(&self, id: &str) -> Result<Option<ReportInfo>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM reports WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_reports(&self) -> Result<Vec<ReportInfo>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM reports ORDER BY created_at DESC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<ReportInfo>(r?)?);
        }
        Ok(out)
    }

    // ---- autonomous runs: goals / constraints ----------------------------

    pub fn save_goal(&self, g: &Goal) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO goals(id, run_id, data, status, created_at) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, status = excluded.status",
            params![g.id, g.run_id, json(g)?, g.status.as_str(), g.created_at],
        )?;
        Ok(())
    }

    pub fn get_goal(&self, id: &str) -> Result<Option<Goal>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM goals WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_goals(&self, run_id: &str) -> Result<Vec<Goal>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM goals WHERE run_id = ?1 ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Goal>(r?)?);
        }
        Ok(out)
    }

    pub fn delete_goal(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM goals WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn save_constraint(&self, c: &Constraint) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO constraints(id, run_id, data, created_at) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![c.id, c.run_id, json(c)?, c.created_at],
        )?;
        Ok(())
    }

    pub fn get_constraint(&self, id: &str) -> Result<Option<Constraint>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM constraints WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_constraints(&self, run_id: &str) -> Result<Vec<Constraint>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM constraints WHERE run_id = ?1 ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Constraint>(r?)?);
        }
        Ok(out)
    }

    pub fn delete_constraint(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM constraints WHERE id = ?1", params![id])?;
        Ok(())
    }

    // ---- autonomous runs: tool calls / approvals --------------------------

    pub fn save_tool_call(&self, t: &ToolCall) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO tool_calls(id, run_id, data, call_id, tool, status, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, status = excluded.status, call_id = excluded.call_id",
            params![t.id, t.run_id, json(t)?, t.call_id, t.tool, t.status.as_str(), t.created_at],
        )?;
        Ok(())
    }

    pub fn get_tool_call(&self, id: &str) -> Result<Option<ToolCall>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM tool_calls WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_tool_calls(&self, run_id: &str) -> Result<Vec<ToolCall>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM tool_calls WHERE run_id = ?1 ORDER BY created_at ASC, rowid ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<ToolCall>(r?)?);
        }
        Ok(out)
    }

    pub fn find_tool_call(&self, run_id: &str, call_id: &str) -> Result<Option<ToolCall>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row(
                "SELECT data FROM tool_calls WHERE run_id = ?1 AND call_id = ?2 ORDER BY created_at DESC LIMIT 1",
                params![run_id, call_id],
                |r| r.get(0),
            )
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn save_approval(&self, a: &Approval) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO approvals(id, run_id, data, status, created_at) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, status = excluded.status",
            params![a.id, a.run_id, json(a)?, a.status.as_str(), a.created_at],
        )?;
        Ok(())
    }

    pub fn get_approval(&self, id: &str) -> Result<Option<Approval>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM approvals WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_approvals(&self, run_id: &str) -> Result<Vec<Approval>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM approvals WHERE run_id = ?1 ORDER BY created_at ASC, rowid ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Approval>(r?)?);
        }
        Ok(out)
    }

    // ---- autonomous runs: subnet mirror ----------------------------------

    pub fn save_subnet_agent(&self, a: &SubnetAgent) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut row = a.clone();
        // Assign a stable display name the first time an agent is mirrored (and rename it when
        // an unmirrored agent's role was guessed wrong — e.g. a reverse agent first registered
        // as a worker). Existing names are never overwritten.
        let existing: Option<SubnetAgent> = conn
            .query_row(
                "SELECT data FROM subnet_agents WHERE agent_id = ?1",
                params![row.agent_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|s| from_row::<SubnetAgent>(s).ok());
        let needs_name = row.name.is_empty()
            || existing
                .as_ref()
                .is_some_and(|e| e.role != row.role && is_auto_agent_name(&e.name, &e.role));
        if needs_name {
            row.name = next_agent_name(&conn, &row.run_id, &row.role, &row.agent_id)?;
        }
        let created = if row.created_at.is_empty() { now_iso() } else { row.created_at.clone() };
        conn.execute(
            "INSERT INTO subnet_agents(agent_id, run_id, data, created_at) VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(agent_id) DO UPDATE SET data = excluded.data,
               run_id = excluded.run_id,
               created_at = CASE WHEN subnet_agents.created_at = '' THEN excluded.created_at ELSE subnet_agents.created_at END",
            params![row.agent_id, row.run_id, json(&row)?, created],
        )?;
        Ok(())
    }

    /// Remap mirrored subagent-net agent ids after a hub `upgrade`: old→new UUID pairs.
    ///
    /// The hub's upgrade copies an agent tree's history into new agents and supersedes the old
    /// ones; every workbench row that refers to the old agents (the run's planner id, mirrored
    /// agents, intents, tool calls, facts, approvals, events, code artifacts, ...) must follow
    /// the copy so the run continues seamlessly. Agent ids are UUIDs, so an exact textual
    /// replace in the JSON/text columns is unambiguous — the same approach the hub uses to
    /// remap the copied event log. Returns the number of rows changed.
    pub fn remap_subnet_agent_ids(&self, pairs: &[(String, String)]) -> Result<usize> {
        if pairs.is_empty() {
            return Ok(0);
        }
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.unchecked_transaction()?;
        // Tables whose JSON `data` can mention an agent id (run-scoped tables and the shared
        // asset/code-artifact/retest library).
        const DATA_TABLES: &[&str] = &[
            "runs",
            "intents",
            "agents",
            "goals",
            "constraints",
            "facts",
            "findings",
            "evidence",
            "tool_calls",
            "approvals",
            "assets",
            "asset_versions",
            "asset_deployments",
            "asset_relations",
            "code_artifacts",
            "code_artifact_versions",
            "retests",
            "custom_vectors",
            "artifacts",
            "reports",
            "finding_assets",
            "graph_edges",
            "graph_nodes",
        ];
        let mut changed = 0usize;
        for (old, new) in pairs {
            if old.is_empty() || new.is_empty() || old == new {
                continue;
            }
            for table in DATA_TABLES {
                let sql = format!(
                    "UPDATE {table} SET data = REPLACE(data, ?1, ?2) WHERE data LIKE '%' || ?1 || '%'"
                );
                changed += tx.execute(&sql, params![old, new])?;
            }
            // agent_events: agent_id column + JSON data.
            changed += tx.execute(
                "UPDATE agent_events SET agent_id = ?2, message = REPLACE(message, ?1, ?2), \
                 data = REPLACE(data, ?1, ?2) \
                 WHERE agent_id = ?1 OR message LIKE '%' || ?1 || '%' OR data LIKE '%' || ?1 || '%'",
                params![old, new],
            )?;
            // subnet_agents: keep the old row as superseded history (it keeps its display
            // name and links), and mirror the upgraded copy under the new id with a fresh
            // name and the remapped parent link. The copy keeps the old row's report and
            // transcript cursor; its usage snapshot is refreshed by the supervisor (the copy
            // was built on the current cluster version, so it is not outdated).
            let old_data: Option<String> = tx
                .query_row(
                    "SELECT data FROM subnet_agents WHERE agent_id = ?1",
                    params![old],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(data) = old_data {
                let new_exists: bool = tx
                    .query_row(
                        "SELECT 1 FROM subnet_agents WHERE agent_id = ?1",
                        params![new],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if !new_exists {
                    let mut row: SubnetAgent = from_row(data)?;
                    row.agent_id = new.clone();
                    row.parent_agent_id = row.parent_agent_id.and_then(|p| {
                        pairs
                            .iter()
                            .find(|(o, _)| *o == p)
                            .map(|(_, n)| n.clone())
                            .or(Some(p))
                    });
                    row.name = String::new();
                    row.created_at = now_iso();
                    if let Some(u) = row.usage_json.as_object_mut() {
                        u.insert("outdated".into(), Value::Bool(false));
                        u.insert("superseded_by".into(), Value::Null);
                    }
                    row.name = next_agent_name(&tx, &row.run_id, &row.role, &row.agent_id)?;
                    changed += tx.execute(
                        "INSERT INTO subnet_agents(agent_id, run_id, data, created_at) VALUES(?1, ?2, ?3, ?4)",
                        params![row.agent_id, row.run_id, json(&row)?, row.created_at],
                    )?;
                }
            }
            // subnet_events: agent_id column + raw event JSON.
            changed += tx.execute(
                "UPDATE subnet_events SET agent_id = CASE WHEN agent_id = ?1 THEN ?2 ELSE agent_id END, \
                 event_json = REPLACE(event_json, ?1, ?2) \
                 WHERE agent_id = ?1 OR event_json LIKE '%' || ?1 || '%'",
                params![old, new],
            )?;
        }
        tx.commit()?;
        Ok(changed)
    }

    pub fn get_subnet_agent(&self, agent_id: &str) -> Result<Option<SubnetAgent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM subnet_agents WHERE agent_id = ?1", params![agent_id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_subnet_agents(&self, run_id: &str) -> Result<Vec<SubnetAgent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM subnet_agents WHERE run_id = ?1 ORDER BY created_at ASC, rowid ASC")?;
        let rows = stmt.query_map(params![run_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<SubnetAgent>(r?)?);
        }
        Ok(out)
    }

    pub fn append_subnet_event(&self, e: &SubnetEvent) -> Result<i64> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO subnet_events(run_id, agent_id, seq, event_json, at) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![e.run_id, e.agent_id, e.seq, json(&e.event_json)?, e.at],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_subnet_events(&self, run_id: &str, after_id: i64, limit: usize) -> Result<Vec<SubnetEvent>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT run_id, agent_id, seq, event_json, at FROM subnet_events
             WHERE run_id = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![run_id, after_id, limit as i64], |r| {
            Ok(SubnetEvent {
                run_id: r.get(0)?,
                agent_id: r.get(1)?,
                seq: r.get(2)?,
                event_json: serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or(Value::Null),
                at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn save_subnet_cluster(&self, c: &SubnetCluster) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO subnet_cluster(id, data) VALUES(1, ?1)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![json(c)?],
        )?;
        Ok(())
    }

    pub fn get_subnet_cluster(&self) -> Result<Option<SubnetCluster>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM subnet_cluster WHERE id = 1", [], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    // ---- contract-centric assets -----------------------------------------

    pub fn save_asset(&self, a: &Asset) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO assets(id, data, kind, name, created_at, updated_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, kind = excluded.kind, name = excluded.name, updated_at = excluded.updated_at",
            params![a.id, json(a)?, a.kind.as_str(), a.name, a.created_at, a.updated_at],
        )?;
        Ok(())
    }

    pub fn get_asset(&self, id: &str) -> Result<Option<Asset>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM assets WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_assets(&self) -> Result<Vec<Asset>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM assets ORDER BY kind ASC, name ASC, id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Asset>(r?)?);
        }
        Ok(out)
    }

    pub fn delete_asset(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM assets WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Delete one asset version row.
    pub fn delete_asset_version(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM asset_versions WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Delete all version rows of an asset.
    pub fn delete_asset_versions_for_asset(&self, asset_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM asset_versions WHERE asset_id = ?1",
            params![asset_id],
        )?;
        Ok(())
    }

    /// Delete one asset deployment row.
    pub fn delete_asset_deployment(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM asset_deployments WHERE id = ?1", params![id])?;
        Ok(())
    }

    /// Delete all deployment rows of an asset.
    pub fn delete_asset_deployments_for_asset(&self, asset_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM asset_deployments WHERE asset_id = ?1",
            params![asset_id],
        )?;
        Ok(())
    }

    /// Delete all typed relations touching an asset (either direction).
    pub fn delete_asset_relations_for_asset(&self, asset_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM asset_relations WHERE from_asset_id = ?1 OR to_asset_id = ?1",
            params![asset_id],
        )?;
        Ok(())
    }

    pub fn save_asset_version(&self, v: &AssetVersion) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO asset_versions(id, asset_id, data, code_hash_hex, created_at) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, asset_id = excluded.asset_id, code_hash_hex = excluded.code_hash_hex",
            params![v.id, v.asset_id, json(v)?, v.code_hash_hex, v.created_at],
        )?;
        Ok(())
    }

    pub fn get_asset_version(&self, id: &str) -> Result<Option<AssetVersion>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM asset_versions WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_asset_versions(&self, asset_id: &str) -> Result<Vec<AssetVersion>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM asset_versions WHERE asset_id = ?1 ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map(params![asset_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<AssetVersion>(r?)?);
        }
        Ok(out)
    }

    pub fn list_all_asset_versions(&self) -> Result<Vec<AssetVersion>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM asset_versions ORDER BY asset_id ASC, created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<AssetVersion>(r?)?);
        }
        Ok(out)
    }

    pub fn save_asset_relation(&self, r: &AssetRelation) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO asset_relations(id, from_asset_id, to_asset_id, relation, data, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, relation = excluded.relation",
            params![r.id, r.from_asset_id, r.to_asset_id, r.relation, json(r)?, r.created_at],
        )?;
        Ok(())
    }

    pub fn get_asset_relation(&self, id: &str) -> Result<Option<AssetRelation>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM asset_relations WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn delete_asset_relation(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM asset_relations WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_asset_relations(&self, asset_id: Option<&str>) -> Result<Vec<AssetRelation>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        match asset_id {
            Some(aid) => {
                let mut stmt = conn.prepare(
                    "SELECT data FROM asset_relations WHERE from_asset_id = ?1 OR to_asset_id = ?1 ORDER BY created_at ASC, id ASC",
                )?;
                let rows = stmt.query_map(params![aid], |r| r.get::<_, String>(0))?;
                for r in rows {
                    out.push(from_row::<AssetRelation>(r?)?);
                }
            }
            None => {
                let mut stmt = conn.prepare("SELECT data FROM asset_relations ORDER BY created_at ASC, id ASC")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for r in rows {
                    out.push(from_row::<AssetRelation>(r?)?);
                }
            }
        }
        Ok(out)
    }

    pub fn save_asset_deployment(&self, d: &AssetDeployment) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO asset_deployments(id, asset_id, data, environment, testnet_id, instance_id, contract_key, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, environment = excluded.environment,
               testnet_id = excluded.testnet_id, instance_id = excluded.instance_id, contract_key = excluded.contract_key",
            params![d.id, d.asset_id, json(d)?, d.environment, d.testnet_id, d.instance_id, d.contract_key, d.created_at],
        )?;
        Ok(())
    }

    pub fn get_asset_deployment(&self, id: &str) -> Result<Option<AssetDeployment>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM asset_deployments WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_asset_deployments(&self, asset_id: &str) -> Result<Vec<AssetDeployment>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM asset_deployments WHERE asset_id = ?1 ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map(params![asset_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<AssetDeployment>(r?)?);
        }
        Ok(out)
    }

    pub fn list_all_asset_deployments(&self) -> Result<Vec<AssetDeployment>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM asset_deployments ORDER BY asset_id ASC, created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<AssetDeployment>(r?)?);
        }
        Ok(out)
    }

    pub fn find_deployment_by_instance(&self, instance_id: &str) -> Result<Option<AssetDeployment>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row(
                "SELECT data FROM asset_deployments WHERE instance_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![instance_id],
                |r| r.get(0),
            )
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn find_deployment_by_contract_key(&self, contract_key: &str) -> Result<Option<AssetDeployment>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row(
                "SELECT data FROM asset_deployments WHERE contract_key = ?1 ORDER BY created_at DESC LIMIT 1",
                params![contract_key],
                |r| r.get(0),
            )
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn save_finding_asset(&self, l: &FindingAsset) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO finding_assets(id, finding_id, asset_id, data, role, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, role = excluded.role",
            params![l.id, l.finding_id, l.asset_id, json(l)?, l.role, l.created_at],
        )?;
        Ok(())
    }

    pub fn get_finding_asset(&self, id: &str) -> Result<Option<FindingAsset>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM finding_assets WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn delete_finding_asset(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM finding_assets WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn list_finding_assets(&self, finding_id: &str) -> Result<Vec<FindingAsset>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM finding_assets WHERE finding_id = ?1 ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map(params![finding_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<FindingAsset>(r?)?);
        }
        Ok(out)
    }

    pub fn list_asset_finding_links(&self, asset_id: &str) -> Result<Vec<FindingAsset>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM finding_assets WHERE asset_id = ?1 ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map(params![asset_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<FindingAsset>(r?)?);
        }
        Ok(out)
    }

    // ---- retests ------------------------------------------------------------

    // ---- agent-authored custom scripted vectors ----------------------------

    pub fn save_custom_vector(&self, cv: &CustomVector) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO custom_vectors(id, data, code, created_at, updated_at) VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, code = excluded.code, updated_at = excluded.updated_at",
            params![
                cv.id,
                json(cv)?,
                cv.code,
                cv.created_at,
                if cv.updated_at.is_empty() { &cv.created_at } else { &cv.updated_at }
            ],
        )?;
        Ok(())
    }

    pub fn get_custom_vector(&self, id: &str) -> Result<Option<CustomVector>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row(
                "SELECT data FROM custom_vectors WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_custom_vectors(&self) -> Result<Vec<CustomVector>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT data FROM custom_vectors ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<CustomVector>(r?)?);
        }
        Ok(out)
    }

    pub fn delete_custom_vector(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM custom_vectors WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn save_retest(&self, r: &Retest) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO retests(id, finding_id, data, mode, status, asset_id, created_at) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, mode = excluded.mode, status = excluded.status, asset_id = excluded.asset_id",
            params![r.id, r.finding_id, json(r)?, r.mode.as_str(), r.status.as_str(), r.asset_id, r.created_at],
        )?;
        Ok(())
    }

    pub fn get_retest(&self, id: &str) -> Result<Option<Retest>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM retests WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_retests_for_finding(&self, finding_id: &str) -> Result<Vec<Retest>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM retests WHERE finding_id = ?1 ORDER BY created_at DESC, id DESC")?;
        let rows = stmt.query_map(params![finding_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Retest>(r?)?);
        }
        Ok(out)
    }

    pub fn list_retests_for_asset(&self, asset_id: &str) -> Result<Vec<Retest>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM retests WHERE asset_id = ?1 ORDER BY created_at DESC, id DESC")?;
        let rows = stmt.query_map(params![asset_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Retest>(r?)?);
        }
        Ok(out)
    }

    pub fn list_retests(&self, limit: usize) -> Result<Vec<Retest>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM retests ORDER BY created_at DESC, id DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Retest>(r?)?);
        }
        Ok(out)
    }

    pub fn list_active_retests(&self) -> Result<Vec<Retest>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM retests WHERE status IN ('pending','running') ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<Retest>(r?)?);
        }
        Ok(out)
    }

    // ---- shared code artifacts -------------------------------------------

    /// Insert a new artifact and its first version atomically (version 1).
    pub fn create_code_artifact(&self, a: &CodeArtifact, v: &CodeArtifactVersion) -> Result<()> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO code_artifacts(id, data, name, kind, language, asset_id, finding_id, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                a.id, json(a)?, a.name, a.kind, a.language, a.asset_id, a.finding_id,
                a.created_at, a.updated_at
            ],
        )?;
        tx.execute(
            "INSERT INTO code_artifact_versions(artifact_id, version, data, digest, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![v.artifact_id, v.version, json(v)?, v.digest, v.created_at],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Upsert artifact metadata (versions live in their own immutable table).
    pub fn save_code_artifact(&self, a: &CodeArtifact) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO code_artifacts(id, data, name, kind, language, asset_id, finding_id, created_at, updated_at)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data, name = excluded.name,
                kind = excluded.kind, language = excluded.language, asset_id = excluded.asset_id,
                finding_id = excluded.finding_id, updated_at = excluded.updated_at",
            params![
                a.id, json(a)?, a.name, a.kind, a.language, a.asset_id, a.finding_id,
                a.created_at, a.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn get_code_artifact(&self, id: &str) -> Result<Option<CodeArtifact>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM code_artifacts WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_code_artifacts(&self) -> Result<Vec<CodeArtifact>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT data FROM code_artifacts ORDER BY updated_at DESC, id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<CodeArtifact>(r?)?);
        }
        Ok(out)
    }

    /// Delete an artifact and all of its version rows atomically. Returns whether it existed.
    pub fn delete_code_artifact(&self, id: &str) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM code_artifact_versions WHERE artifact_id = ?1", params![id])?;
        let removed = tx.execute("DELETE FROM code_artifacts WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(removed > 0)
    }

    /// Allocate the next immutable version number for an artifact and insert it atomically.
    /// Returns the allocated version. The artifact row itself is not rewritten on version
    /// adds (effective `updated_at` is derived from the latest version by the store).
    pub fn append_code_artifact_version(&self, v: &mut CodeArtifactVersion) -> Result<u32> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let next: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM code_artifact_versions WHERE artifact_id = ?1",
            params![v.artifact_id],
            |r| r.get(0),
        )?;
        let next = u32::try_from(next).map_err(|_| anyhow::anyhow!("code artifact version overflow"))?;
        v.version = next;
        tx.execute(
            "INSERT INTO code_artifact_versions(artifact_id, version, data, digest, created_at)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![v.artifact_id, v.version, json(v)?, v.digest, v.created_at],
        )?;
        tx.commit()?;
        Ok(next)
    }

    pub fn get_code_artifact_version(&self, artifact_id: &str, version: u32) -> Result<Option<CodeArtifactVersion>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row(
                "SELECT data FROM code_artifact_versions WHERE artifact_id = ?1 AND version = ?2",
                params![artifact_id, version],
                |r| r.get(0),
            )
            .optional()?;
        s.map(from_row).transpose()
    }

    pub fn list_code_artifact_versions(&self, artifact_id: &str) -> Result<Vec<CodeArtifactVersion>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT data FROM code_artifact_versions WHERE artifact_id = ?1 ORDER BY version ASC",
        )?;
        let rows = stmt.query_map(params![artifact_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<CodeArtifactVersion>(r?)?);
        }
        Ok(out)
    }

    pub fn list_all_code_artifact_versions(&self) -> Result<Vec<CodeArtifactVersion>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT data FROM code_artifact_versions ORDER BY artifact_id ASC, version ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(from_row::<CodeArtifactVersion>(r?)?);
        }
        Ok(out)
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeInfo, TestnetStatus};

    fn temp_db(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "loophole-db-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() % 1_000_000_000)
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (dir.clone(), dir.join("test.db"))
    }

    fn legacy_testnet(
        id: &str,
        name: &str,
        status: TestnetStatus,
        created_at: &str,
        error: Option<&str>,
    ) -> Testnet {
        Testnet {
            id: id.into(),
            name: name.into(),
            status,
            gateways: 1,
            peers: 2,
            binary: "freenet".into(),
            run_root: None,
            created_at: created_at.into(),
            started_at: None,
            stopped_at: None,
            error: error.map(ToString::to_string),
            nodes: vec![NodeInfo {
                index: 0,
                role: "gateway".into(),
                id: "gw0".into(),
                ws_url: "ws://127.0.0.1:1/v1/contract/command".into(),
                network_port: 1,
                data_dir: format!("/tmp/{id}/gw0"),
                log_path: format!("/tmp/{id}/gw0/peer.log"),
                alive: true,
                hosted: vec![],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn testnet_name_migration_dedupes_legacy_rows_and_enforces_uniqueness() {
        let (dir, path) = temp_db("migrate-names");
        {
            // Old schema: no `name` column, JSON documents only.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE testnets (id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL);
                CREATE TABLE graph_nodes (id TEXT PRIMARY KEY, data TEXT NOT NULL, run_id TEXT, kind TEXT, created_at TEXT NOT NULL);
                "#,
            )
            .unwrap();
            let rows = vec![
                legacy_testnet("tn_old1", "primary", TestnetStatus::Stopped, "2026-01-01T00:00:00Z", Some(LEGACY_TESTNET_RESTART_ERROR)),
                legacy_testnet("tn_old2", "primary", TestnetStatus::Stopped, "2026-01-02T00:00:00Z", None),
                legacy_testnet("tn_case", "PRIMARY", TestnetStatus::Stopped, "2025-12-31T00:00:00Z", None),
                legacy_testnet("tn_new", "primary", TestnetStatus::Running, "2026-01-03T00:00:00Z", None),
                legacy_testnet("tn_other", "fh-recon-verify", TestnetStatus::Stopped, "2026-01-02T12:00:00Z", Some(LEGACY_TESTNET_RESTART_ERROR)),
                legacy_testnet("tn_space", "  spaced  ", TestnetStatus::Running, "2026-01-02T13:00:00Z", None),
                legacy_testnet("tn_blank", "", TestnetStatus::Stopped, "2026-01-02T14:00:00Z", None),
            ];
            for t in &rows {
                conn.execute(
                    "INSERT INTO testnets(id, data, created_at) VALUES(?1, ?2, ?3)",
                    params![t.id, serde_json::to_string(t).unwrap(), t.created_at],
                )
                .unwrap();
                let node = GraphNode {
                    id: format!("testnet:{}", t.id),
                    run_id: None,
                    kind: "testnet".into(),
                    label: t.name.clone(),
                    data: serde_json::json!({"status": t.status}),
                    created_at: t.created_at.clone(),
                };
                conn.execute(
                    "INSERT INTO graph_nodes(id, data, run_id, kind, created_at) VALUES(?1, ?2, NULL, 'testnet', ?3)",
                    params![node.id, serde_json::to_string(&node).unwrap(), node.created_at],
                )
                .unwrap();
            }
        }

        let db = Db::open(&path).unwrap();
        let testnets = db.list_testnets().unwrap();
        assert_eq!(testnets.len(), 7);
        // Unique keys (case-insensitive, trimmed).
        let mut keys: Vec<String> = testnets.iter().map(|t| testnet_name_key(&t.name)).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), testnets.len(), "all migrated names unique: {testnets:#?}");

        let by_id = |id: &str| {
            testnets
                .iter()
                .find(|t| t.id == id)
                .unwrap_or_else(|| panic!("missing testnet {id}"))
        };
        // The running/newest record keeps the contested name; older duplicates are
        // renamed deterministically with their id suffix.
        assert_eq!(by_id("tn_new").name, "primary");
        assert_eq!(by_id("tn_old1").name, "primary-old1");
        assert_eq!(by_id("tn_old2").name, "primary-old2");
        assert_eq!(by_id("tn_case").name, "primary-case");
        assert_eq!(by_id("tn_other").name, "fh-recon-verify");
        assert_eq!(by_id("tn_space").name, "spaced");
        assert_eq!(by_id("tn_blank").name, "testnet-blank");

        // Legacy recovery cleanup: stale restart errors cleared, dead nodes marked down.
        assert!(by_id("tn_old1").error.is_none(), "legacy recovery error cleared");
        assert!(by_id("tn_other").error.is_none());
        assert!(by_id("tn_old1").nodes.iter().all(|n| !n.alive));
        assert!(by_id("tn_old2").nodes.iter().all(|n| !n.alive));
        assert!(by_id("tn_new").nodes.iter().all(|n| n.alive), "running row untouched");

        // Name lookup is trimmed + case-insensitive.
        assert_eq!(db.get_testnet_by_name("  PRIMARY  ").unwrap().unwrap().id, "tn_new");
        assert_eq!(db.get_testnet_by_name("spaced").unwrap().unwrap().id, "tn_space");

        // Graph labels follow the rename.
        let graph = db.list_graph(None).unwrap();
        let label = |id: &str| {
            graph
                .nodes
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.label.clone())
                .unwrap()
        };
        assert_eq!(label("testnet:tn_old1"), "primary-old1");
        assert_eq!(label("testnet:tn_new"), "primary");
        assert_eq!(label("testnet:tn_space"), "spaced");
        assert_eq!(label("testnet:tn_blank"), "testnet-blank");

        // The unique index blocks a duplicate name (case-insensitive) at the DB layer.
        let dup = legacy_testnet("tn_dup", "PRIMARY", TestnetStatus::Stopped, "2026-01-04T00:00:00Z", None);
        let err = db.save_testnet(&dup).unwrap_err().to_string();
        assert!(err.contains("already in use by testnet tn_new"), "duplicate message: {err}");
        assert!(err.contains("names must be unique"), "duplicate message: {err}");
        assert!(db.get_testnet("tn_dup").unwrap().is_none());
        // save_testnet trims names and enforces case-insensitive uniqueness.
        let mut trimmed = legacy_testnet("tn_trim", "  trimmed-name  ", TestnetStatus::Stopped, "2026-01-04T00:00:00Z", None);
        db.save_testnet(&trimmed).unwrap();
        assert_eq!(db.get_testnet("tn_trim").unwrap().unwrap().name, "trimmed-name");
        trimmed.id = "tn_trim2".into();
        trimmed.name = "TRIMMED-NAME".into();
        assert!(db.save_testnet(&trimmed).is_err());

        // Duplicates differing only by Unicode case are rejected by the app-level
        // check even though SQLite's NOCASE index only folds ASCII; lookup uses the
        // same Unicode-aware key.
        let mut unicode = legacy_testnet("tn_uniq_a", "Ärger", TestnetStatus::Stopped, "2026-01-05T00:00:00Z", None);
        db.save_testnet(&unicode).unwrap();
        unicode.id = "tn_uniq_b".into();
        unicode.name = "ärger".into();
        assert!(db.save_testnet(&unicode).is_err(), "Unicode case-fold duplicates must be rejected");
        assert_eq!(db.get_testnet_by_name("ärger").unwrap().unwrap().id, "tn_uniq_a");

        // Simulate a label left stale by an interrupted earlier migration; the next
        // open repairs it even though no row name changes.
        let mut stale = db
            .list_graph(None)
            .unwrap()
            .nodes
            .into_iter()
            .find(|n| n.id == "testnet:tn_space")
            .unwrap();
        stale.label = "  spaced  ".into();
        db.save_graph_node(&stale).unwrap();

        // Reopening is idempotent: no further renames, stale labels are repaired.
        drop(db);
        let db2 = Db::open(&path).unwrap();
        let names: HashMap<String, String> = db2
            .list_testnets()
            .unwrap()
            .into_iter()
            .map(|t| (t.id, t.name))
            .collect();
        assert_eq!(db2.list_testnets().unwrap().len(), 9);
        assert_eq!(names["tn_old1"], "primary-old1");
        assert_eq!(names["tn_new"], "primary");
        assert_eq!(names["tn_trim"], "trimmed-name");
        assert_eq!(names["tn_uniq_a"], "Ärger");
        let graph2 = db2.list_graph(None).unwrap();
        let label2 = |id: &str| {
            graph2
                .nodes
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.label.clone())
                .unwrap_or_default()
        };
        assert_eq!(label2("testnet:tn_space"), "spaced");
        assert_eq!(label2("testnet:tn_blank"), "testnet-blank");
        drop(db2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
