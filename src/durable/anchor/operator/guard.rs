//! Durable revocation interlock. Keep gate in an independently protected domain.
use super::*;

pub const REVOCATION_RESERVE: u64 = 16;

/// Reference gate. Its integrity and freshness are trusted prerequisites,
/// just as for the anchor. Do not expose its file or privileged APIs to agents.
pub struct DenialGate { conn: Connection }

fn require_clear(conn: &Connection, id: &[u8; 32]) -> Result<()> {
    let pending: Option<Vec<u8>> = conn.query_row(
        "SELECT pending FROM denial WHERE singleton=1 AND store_id=?1 AND (pending IS NULL OR length(pending)=32)",
        [&id[..]], |r| r.get(0))?;
    if pending.is_some() { return Err(Error::Halted); }
    Ok(())
}

impl DenialGate {
    /// Provision once for a fresh store with a unique ID. Never recreate on error.
    pub fn create(path: &Path, id: &[u8; 32]) -> Result<Self> {
        if *id == [0; 32] { return Err(Error::Invalid); }
        OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE denial(singleton INTEGER PRIMARY KEY CHECK(singleton=1), store_id BLOB NOT NULL CHECK(length(store_id)=32), pending BLOB CHECK(pending IS NULL OR length(pending)=32)) STRICT;")?;
        tx.execute("INSERT INTO denial VALUES(1,?1,NULL)", [&id[..]])?;
        tx.commit()?;
        Ok(Self { conn })
    }

    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        Ok(Self { conn })
    }
}

/// Use only this interface for guarded consumers. All instances must share
/// the same independently protected gate and anchored journal. Direct legacy
/// accesses bypass this policy and must remain inside the trusted host.
pub struct GuardedStore<A: TrustedAnchor> {
    operator: OperatorStore<A>,
    gate: DenialGate,
}

impl<A: TrustedAnchor> GuardedStore<A> {
    pub fn attach(operator: OperatorStore<A>, gate: DenialGate) -> Result<Self> {
        let mut result = Self { operator, gate };
        result.head()?;
        Ok(result)
    }

    fn checked<T>(&mut self, action: impl FnOnce(&mut OperatorStore<A>) -> Result<T>) -> Result<T> {
        let id = self.operator.store.journal.id;
        // Serialize all guarded operations on the gate, including reads.
        let tx = self.gate.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        require_clear(&tx, &id)?;
        let result = action(&mut self.operator)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn head(&mut self) -> Result<Head> { self.checked(|o| o.head()) }

    pub fn evaluate(&mut self, source: &str, bytes: &[u8], expected: Option<Fingerprint>) -> Result<Decision> {
        self.checked(|o| o.evaluate(source, bytes, expected))
    }

    pub fn submit(&mut self, command: &Command<'_>, tag: &[u8; 32]) -> Result<Head> {
        let id = self.operator.store.journal.id;
        if command.store_id != id || command.scope != Scope::Apply { return Err(Error::Unauthorized); }
        self.operator.keys.verify(command, tag)?;
        if !matches!(command.operation, Operation::Revoke { .. }) {
            return self.checked(|o| {
                let current = o.head()?;
                if current != command.previous { return Err(Error::Stale); }
                if current.sequence >= MAX_EVENTS - REVOCATION_RESERVE { return Err(Error::Capacity); }
                o.submit(command, tag)
            });
        }

        // Commit a denial marker BEFORE attempting a current, authenticated
        // revocation. A failed or interrupted operation leaves the gate halted.
        {
            let tx = self.gate.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            require_clear(&tx, &id)?;
            if self.operator.head()? != command.previous { return Err(Error::Stale); }
            let changed = tx.execute("UPDATE denial SET pending=?1 WHERE singleton=1 AND store_id=?2 AND pending IS NULL",
                params![&tag[..], &id[..]])?;
            if changed != 1 { return Err(Error::Integrity); }
            tx.commit()?;
        }
        // The marker blocks all other guarded operations while this is running.
        let next = self.operator.submit(command, tag)?;
        if self.operator.head()? != next { return Err(Error::AnchorMismatch); }
        // Only this successful path clears its own marker. No public unlock API.
        let tx = self.gate.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute("UPDATE denial SET pending=NULL WHERE singleton=1 AND store_id=?1 AND pending=?2",
            params![&id[..], &tag[..]])?;
        if changed != 1 { return Err(Error::Integrity); }
        tx.commit()?;
        Ok(next)
    }
}

impl GuardedStore<SqliteAnchor> {
    /// Fresh provisioning. If any step fails, preserve all files for review.
    pub fn create_local(journal: &Path, anchor: &Path, gate: &Path, key: [u8; 32], id: [u8; 32], keys: OperatorKeys) -> Result<Self> {
        let store = AnchoredStore::create_local(journal, anchor, key, id)?;
        Self::attach(OperatorStore::attach(store, keys), DenialGate::create(gate, &id)?)
    }
}

mod rollover;
pub use rollover::{RolloverPlan, sign_rollover, MAX_GENERATIONS};
