//! SQLite persistence. JSON documents keep the schema small and let the domain
//! model evolve without migrations; a few indexed columns exist for filtering.

use crate::model::*;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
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
                id TEXT PRIMARY KEY, data TEXT NOT NULL, created_at TEXT NOT NULL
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
            "#,
        )?;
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
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO testnets(id, data, created_at) VALUES(?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET data = excluded.data",
            params![t.id, json(t)?, t.created_at],
        )?;
        Ok(())
    }

    pub fn get_testnet(&self, id: &str) -> Result<Option<Testnet>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let s: Option<String> = conn
            .query_row("SELECT data FROM testnets WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        s.map(from_row).transpose()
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
}
