//! Explicit recovery-authorized generation transition. Old approvals do not transfer.
use super::*;

pub const MAX_GENERATIONS: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RolloverPlan {
    pub old_id: [u8; 32],
    pub old_head: Head,
    pub new_id: [u8; 32],
    pub pending_tag: Option<[u8; 32]>,
}

fn rollover_mac(key: &[u8;32], plan: &RolloverPlan) -> Result<HmacSha256> {
    if *key == [0;32] || plan.old_id == [0;32] || plan.new_id == [0;32]
        || plan.old_id == plan.new_id || plan.old_head.sequence > MAX_EVENTS {
        return Err(Error::Invalid);
    }
    let mut m = mac(key);
    m.update(b"PhiDote/rollover/v1");
    m.update(&plan.old_id);
    m.update(&plan.old_head.sequence.to_be_bytes());
    m.update(&plan.old_head.tag);
    m.update(&plan.new_id);
    match plan.pending_tag {
        None => m.update(&[0]),
        Some(tag) => { m.update(&[1]); m.update(&tag); }
    }
    Ok(m)
}

pub fn sign_rollover(key: &[u8;32], plan: &RolloverPlan) -> Result<[u8;32]> {
    Ok(rollover_mac(key, plan)?.finalize().into_bytes().into())
}

impl GuardedStore<SqliteAnchor> {
    /// Trusted host maintenance interface. Quiesce all writers and consumers
    /// before invoking it, including any in-flight revocation. Do not expose
    /// raw operator, gate, paths or keys to agents.
    ///
    /// The same protected gate selects exactly one active generation. No old
    /// journal or anchor is deleted. A failed staging operation leaves the
    /// old generation and its denial marker unchanged.
    pub fn rollover_local(
        mut old: OperatorStore<SqliteAnchor>, mut gate: DenialGate,
        plan: &RolloverPlan, authorization: &[u8;32],
        pending: Option<(&Command<'_>, &[u8;32])>,
        new_journal: &Path, new_anchor: &Path, new_key: [u8;32],
    ) -> Result<Self> {
        let old_id = old.store.journal.id;
        if old_id != plan.old_id { return Err(Error::Unauthorized); }
        rollover_mac(&old.keys.recover, plan)?.verify_slice(authorization)
            .map_err(|_| Error::Unauthorized)?;
        if new_key == [0;32] || new_key == old.store.journal.key
            || [old.keys.quarantine, old.keys.approve, old.keys.revoke, old.keys.recover].contains(&new_key) {
            return Err(Error::Invalid);
        }

        // The gate lock prevents other guarded operations during staging.
        let tx = gate.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<Vec<u8>> = tx.query_row(
            "SELECT pending FROM denial WHERE singleton=1 AND store_id=?1 AND (pending IS NULL OR length(pending)=32)",
            [&old_id[..]], |r| r.get(0))?;
        let stored = stored.map(array).transpose()?;
        if stored != plan.pending_tag { return Err(Error::Stale); }
        let (head, mut revoked) = old.store.checked(|state| {
            (state.head, state.policy.revoked.clone())
        })?;
        if head != plan.old_head { return Err(Error::Stale); }

        match (stored, pending) {
            (None, None) => {}
            (Some(marker), Some((command, tag))) => {
                if *tag != marker || command.store_id != old_id || command.scope != Scope::Apply {
                    return Err(Error::Unauthorized);
                }
                let Operation::Revoke { digest } = command.operation else { return Err(Error::Unauthorized); };
                old.keys.verify(command, tag)?;
                // The exact pending command must be either still unapplied
                // at its original head or already committed as the last event.
                if command.previous != head {
                    let event = command.operation.event()?;
                    let expected = Head {
                        sequence: command.previous.sequence + 1,
                        tag: event_mac(&old.store.journal.key, &old_id, command.previous, &event)
                            .finalize().into_bytes().into(),
                    };
                    if expected != head || !revoked.contains(&digest) { return Err(Error::Stale); }
                }
                revoked.insert(digest);
            }
            _ => return Err(Error::Unauthorized),
        }

        // Keep at least one ordinary event slot as well as the reserve.
        if revoked.len() as u64 >= MAX_EVENTS - REVOCATION_RESERVE {
            return Err(Error::Capacity);
        }

        // Track all active/retired IDs under the same trusted gate. The first
        // rollover initializes history for the original Mission 02D1 gate.
        tx.execute_batch("CREATE TABLE IF NOT EXISTS generations(store_id BLOB PRIMARY KEY CHECK(length(store_id)=32)) STRICT;")?;
        tx.execute("INSERT OR IGNORE INTO generations VALUES(?1)", [&old_id[..]])?;
        let count: i64 = tx.query_row("SELECT count(*) FROM generations", [], |r| r.get(0))?;
        if count >= MAX_GENERATIONS as i64 { return Err(Error::Capacity); }
        let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM generations WHERE store_id=?1)",
            [&plan.new_id[..]], |r| r.get(0))?;
        if exists { return Err(Error::Invalid); }

        // Fresh files only. Any partial staging files are retained, never
        // silently reused or deleted. No old approvals or payloads migrate.
        let mut new = AnchoredStore::create_local(new_journal, new_anchor, new_key, plan.new_id)?;
        let mut next = new.head()?;
        let mut ordered: Vec<_> = revoked.iter().copied().collect();
        ordered.sort_by_key(|d| d.0);
        for digest in ordered { next = new.revoke(next, digest)?; }
        let verified = new.checked(|state| state.head == next
            && state.policy.revoked == revoked && state.policy.approvals.is_empty())?;
        if !verified { return Err(Error::Integrity); }

        // Recheck the old head before switching. Host quiescence is required
        // because privileged legacy writers are outside this gate boundary.
        if old.store.head()? != head { return Err(Error::Stale); }
        tx.execute("INSERT INTO generations VALUES(?1)", [&plan.new_id[..]])?;
        let changed = tx.execute("UPDATE denial SET store_id=?1,pending=NULL WHERE singleton=1 AND store_id=?2",
            params![&plan.new_id[..], &old_id[..]])?;
        if changed != 1 { return Err(Error::Integrity); }
        tx.commit()?;
        Self::attach(OperatorStore::attach(new, old.keys), gate)
    }
}
