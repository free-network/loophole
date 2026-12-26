//! Host-level vectors in the catalog are catalog-only in this build unless a concrete executable
//! test is added here. See research/host/FINDINGS.md for the host audit; the executable
//! contract-level manifestations of the host validate/update gap are covered by the Calliope and
//! Radica first-PUT vectors.

use crate::attacks::AttackRun;
use crate::model::{AttackContext, VectorDef};
use crate::state::AppState;
use std::sync::Arc;

/// Host vectors are not executable against a contract testnet; they require host-level
/// instrumentation (validate/update call tracing, __frnt__update_validates export inspection or
/// concurrent update races) that is catalogued but not implemented as a standalone attack here.
pub async fn not_executable(
    _state: &Arc<AppState>,
    def: &VectorDef,
    _ctx: &AttackContext,
) -> anyhow::Result<AttackRun> {
    anyhow::bail!(
        "host vector '{}' is catalog-only in this build; see research/host/FINDINGS.md and the contract-level first-PUT vectors",
        def.id
    )
}
