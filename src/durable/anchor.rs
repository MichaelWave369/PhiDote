//! The anchor is a separate trust domain, not merely a second journal file.
use super::*;

/// Trusted, durable, monotonic compare-and-swap authority for one store ID.
/// Implementations must never acknowledge a non-durable update, accept a stale
/// expected head, or permit rollback. Errors may mean the update committed.
pub trait TrustedAnchor {
    fn load(&mut self, id: &[u8; 32]) -> Result<Head>;
    fn advance(&mut self, id: &[u8; 32], expected: Head, next: Head) -> Result<()>;
}

/// Reference local anchor. Security requires host-controlled storage that the
/// journal attacker cannot modify, restore or replace. Same-disk backup of both
/// files is NOT rollback protection against an attacker controlling both files.
pub struct SqliteAnchor { conn: Connection }

impl SqliteAnchor {
    /// Provision only for a genuinely new store with a fresh ID and key.
    /// Never recreate a missing anchor for an existing store.
    pub fn create(path: &Path, key: &[u8; 32], id: &[u8; 32]) -> Result<Self> {
        if *key == [0; 32] || *id == [0; 32] { return Err(Error::Invalid); }
        OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE checkpoint(singleton INTEGER PRIMARY KEY CHECK(singleton=1), store_id BLOB NOT NULL CHECK(length(store_id)=32), seq INTEGER NOT NULL CHECK(seq>=0), tag BLOB NOT NULL CHECK(length(tag)=32)) STRICT;")?;
        let tag: [u8; 32] = genesis(key, id).finalize().into_bytes().into();
        tx.execute("INSERT INTO checkpoint VALUES(1,?1,0,?2)", params![&id[..], &tag[..]])?;
        tx.commit()?;
        Ok(Self { conn })
    }

    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        Ok(Self { conn })
    }
}

impl TrustedAnchor for SqliteAnchor {
    fn load(&mut self, id: &[u8; 32]) -> Result<Head> {
        let (seq, tag): (i64, Vec<u8>) = self.conn.query_row(
            "SELECT seq,tag FROM checkpoint WHERE singleton=1 AND store_id=?1 AND length(tag)=32",
            [&id[..]], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if !(0..=MAX_EVENTS as i64).contains(&seq) { return Err(Error::Integrity); }
        Ok(Head { sequence: seq as u64, tag: array(tag)? })
    }

    fn advance(&mut self, id: &[u8; 32], expected: Head, next: Head) -> Result<()> {
        if expected.sequence >= MAX_EVENTS || next.sequence != expected.sequence + 1 {
            return Err(Error::Invalid);
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE checkpoint SET seq=?1,tag=?2 WHERE singleton=1 AND store_id=?3 AND seq=?4 AND tag=?5",
            params![next.sequence as i64, &next.tag[..], &id[..], expected.sequence as i64, &expected.tag[..]])?;
        if updated != 1 { return Err(Error::AnchorMismatch); }
        tx.commit()?;
        Ok(())
    }
}

/// The protected admission interface. Do not expose the legacy unanchored
/// DurableStore or direct anchor writes to downstream callers.
pub struct AnchoredStore<A: TrustedAnchor> {
    journal: DurableStore,
    anchor: A,
}

impl<A: TrustedAnchor> AnchoredStore<A> {
    /// Attach an already provisioned authority; never adopt an unknown head.
    pub fn attach(journal: DurableStore, anchor: A) -> Result<Self> {
        let mut store = Self { journal, anchor };
        store.head()?;
        Ok(store)
    }

    pub fn open(path: &Path, key: [u8; 32], id: [u8; 32], anchor: A) -> Result<Self> {
        Self::attach(DurableStore::open(path, key, id)?, anchor)
    }

    fn checked<T>(&mut self, read: impl FnOnce(&State) -> T) -> Result<T> {
        let tx = self.journal.conn.transaction()?;
        let state = reconstruct(&tx, &self.journal.key, &self.journal.id)?;
        if self.anchor.load(&self.journal.id)? != state.head { return Err(Error::AnchorMismatch); }
        let result = read(&state);
        tx.commit()?;
        Ok(result)
    }

    pub fn head(&mut self) -> Result<Head> { self.checked(|s| s.head) }

    pub fn evaluate(&mut self, source: &str, bytes: &[u8], expected: Option<Fingerprint>) -> Result<Decision> {
        self.checked(|s| s.policy.evaluate(source, bytes, expected))
    }

    pub fn quarantine(&mut self, head: Head, source: &str, bytes: &[u8]) -> Result<Head> {
        if !valid_source(source) || bytes.len() > MAX_ARTIFACT_BYTES { return Err(Error::Invalid); }
        self.append(head, Event { kind: Kind::Quarantine, source, digest: Fingerprint::of(bytes), payload: bytes })
    }
    pub fn approve(&mut self, head: Head, source: &str, digest: Fingerprint) -> Result<Head> {
        if !valid_source(source) { return Err(Error::Invalid); }
        self.append(head, Event { kind: Kind::Approve, source, digest, payload: &[] })
    }
    pub fn revoke(&mut self, head: Head, digest: Fingerprint) -> Result<Head> {
        self.append(head, Event { kind: Kind::Revoke, source: "", digest, payload: &[] })
    }

    fn append(&mut self, head: Head, event: Event<'_>) -> Result<Head> {
        let id = self.journal.id;
        if self.anchor.load(&id)? != head { return Err(Error::AnchorMismatch); }
        let anchor = &mut self.anchor;
        // Anchor FIRST, then commit journal. A crash between commits locks out
        // reads rather than allowing an older approval to become trusted again.
        // Never automatically reconcile mismatched heads.
        self.journal.append_with(head, event, |old, next| anchor.advance(&id, old, next))
    }
}

impl AnchoredStore<SqliteAnchor> {
    /// Fresh provisioning only. Partial creation requires explicit operator
    /// investigation; no implicit cleanup or reset of either trust domain.
    pub fn create_local(journal_path: &Path, anchor_path: &Path, key: [u8; 32], id: [u8; 32]) -> Result<Self> {
        let journal = DurableStore::create(journal_path, key, id)?;
        let anchor = SqliteAnchor::create(anchor_path, &key, &id)?;
        Self::attach(journal, anchor)
    }
}

mod operator;
pub use operator::{OperatorStore, OperatorKeys, Operation, Command, Scope, sign_command, DenialGate, GuardedStore, REVOCATION_RESERVE, RolloverPlan, sign_rollover, MAX_GENERATIONS, IndexedStore, RevocationIndex, IndexHead, IndexRevoke, IndexRollover, sign_index_revoke, sign_index_rollover, MAX_INDEX_REVOKED};
