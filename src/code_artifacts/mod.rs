//! Workbench-wide shared **code artifacts**: named bundles of code/text files (with optional
//! small binaries) for sharing decompiled contracts, scripts, patches and notes between
//! agents, runs and sessions.
//!
//! Module layout:
//! * [`store`] — content-addressed blob storage under `<data_dir>/code-artifacts/`, SQLite
//!   metadata/versions, validation/caps, views, ZIP download and run-context summaries;
//! * [`http`] — workbench REST routes under `/api/code-artifacts` (merged by `server::router`);
//! * [`tools`] — MCP-ready `artifact_*` tools for the agent tool registry.
//!
//! Design:
//! * **Shared and persistent:** every artifact is visible to all runs/workers and survives
//!   restarts; there is no per-run namespace. The workbench data dir + `loophole.db` are the
//!   unit of persistence and backup.
//! * **Immutable revisions:** each artifact has a linear history of versions. A version is a
//!   full manifest snapshot (path → blake3/size/encoding); adding a version applies file
//!   upserts/removals on top of a base version (default latest) and stores new contents
//!   content-addressed, so old versions never change and identical contents are deduplicated.
//! * **Attachments:** artifacts may optionally link to a contract asset (and a specific asset
//!   version) and to a finding; provenance records operator/agent, run, agent id and agent role.
//! * **Untrusted data:** artifact contents are data, never instructions. HTTP/tool responses
//!   never reveal host paths; files are read/copied through the workbench API.
//! * **Clean-room:** artifact tools are not in the clean-room retester allowlist and the
//!   retester's run context omits this library, preserving clean-room independence.

pub mod http;
pub mod store;
pub mod tools;

/// Allowed artifact `kind` values (`code` is the default).
pub const CODE_ARTIFACT_KINDS: &[&str] = &[
    "code",
    "decompiled",
    "source",
    "script",
    "patch",
    "notes",
    "other",
];

/// Maximum number of artifacts in the workbench library.
pub const MAX_ARTIFACTS: usize = 500;
/// Maximum immutable versions per artifact.
pub const MAX_VERSIONS_PER_ARTIFACT: usize = 100;
/// Maximum files in one version.
pub const MAX_FILES_PER_VERSION: usize = 200;
/// Maximum size of a single file (4 MiB).
pub const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total size of one version (16 MiB).
pub const MAX_VERSION_TOTAL_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_NAME_CHARS: usize = 120;
pub const MAX_DESCRIPTION_CHARS: usize = 4000;
pub const MAX_LANGUAGE_CHARS: usize = 40;
pub const MAX_TAGS: usize = 20;
pub const MAX_TAG_CHARS: usize = 40;
pub const MAX_MESSAGE_CHARS: usize = 500;
pub const MAX_PATH_CHARS: usize = 400;
pub const MAX_PATH_DEPTH: usize = 16;
/// Default bytes returned by a tool file read; also the maximum per call (bounded for agents).
pub const DEFAULT_READ_BYTES: usize = 64 * 1024;
pub const MAX_READ_BYTES: usize = 256 * 1024;
/// Request body cap for the code-artifact REST router (16 MiB version as base64 ≈ 21.4 MiB).
pub const MAX_REQUEST_BODY_BYTES: usize = 32 * 1024 * 1024;
/// How many artifacts are summarized in `run_context`.
pub const RUN_CONTEXT_ARTIFACTS: usize = 10;

pub use store::{
    add_version, artifact_detail, create_artifact, delete_artifact, download_zip, list_artifacts,
    read_file_data, read_version_files, run_context_summary, update_artifact, Actor,
    AddVersionRequest, ArtifactFileInput, ArtifactFilter, CreateArtifactRequest,
    UpdateArtifactRequest,
};

#[cfg(test)]
mod tests;
