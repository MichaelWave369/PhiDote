//! Bounded, authenticated SQLite journal. The host owns the key and authority.
//! A valid historical database can still be rolled back without an external anchor.
use super::{valid_source, Decision, Fingerprint, Outcome, Policy, MAX_ARTIFACT_BYTES, MAX_SOURCE_BYTES};
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use sha2::Sha256;
use std::{fs::OpenOptions, path::Path, time::Duration};

type HmacSha256 = Hmac<Sha256>;
pub const MAX_EVENTS: u64 = 256;
pub const MAX_QUARANTINE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Sql(rusqlite::Error),
    Invalid,
    Integrity,
    Stale,
    Capacity,
    NotQuarantined,
    AnchorMismatch,
    Unauthorized,
    Halted,
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self { Self::Sql(e) }
}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self { Self::Io(e) }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub sequence: u64,
    pub tag: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind { Quarantine = 1, Approve = 2, Revoke = 3 }
impl Kind {
    fn parse(value: i64) -> Result<Self> {
        match value { 1 => Ok(Self::Quarantine), 2 => Ok(Self::Approve), 3 => Ok(Self::Revoke), _ => Err(Error::Integrity) }
    }
}

struct State {
    policy: Policy,
    head: Head,
    quarantine_bytes: usize,
}
struct Event<'a> {
    kind: Kind,
    source: &'a str,
    digest: Fingerprint,
    payload: &'a [u8],
}

fn mac(key: &[u8; 32]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC accepts 32-byte keys")
}
fn genesis(key: &[u8; 32], id: &[u8; 32]) -> HmacSha256 {
    let mut m = mac(key);
    m.update(b"PhiDote/genesis/v1");
    m.update(id);
    m
}
fn event_mac(key: &[u8; 32], id: &[u8; 32], prev: Head, event: &Event<'_>) -> HmacSha256 {
    let mut m = mac(key);
    m.update(b"PhiDote/event/v1");
    m.update(id);
    m.update(&prev.tag);
    m.update(&(prev.sequence + 1).to_be_bytes());
    m.update(&[event.kind as u8]);
    m.update(&(event.source.len() as u64).to_be_bytes());
    m.update(event.source.as_bytes());
    m.update(&event.digest.0);
    m.update(&(event.payload.len() as u64).to_be_bytes());
    m.update(event.payload);
    m
}
fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
    Ok(())
}
fn array(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes.try_into().map_err(|_| Error::Integrity)
}

fn reconstruct(conn: &Connection, key: &[u8; 32], id: &[u8; 32]) -> Result<State> {
    let stored: Vec<u8> = conn.query_row(
        "SELECT tag FROM identity WHERE singleton=1 AND length(tag)=32", [], |r| r.get(0))?;
    genesis(key, id).verify_slice(&stored).map_err(|_| Error::Integrity)?;
    let mut state = State { policy: Policy::default(), head: Head { sequence: 0, tag: array(stored)? }, quarantine_bytes: 0 };
    // Check sizes before allocating any event fields, even on a malformed database.
    let mut stmt = conn.prepare("SELECT seq, kind, length(CAST(source AS BLOB)), length(digest), length(payload), length(tag) FROM events ORDER BY seq")?;
    let mut rows = stmt.query([])?;
    let mut data = conn.prepare("SELECT source,digest,payload,tag FROM events WHERE seq=?1")?;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let kind = Kind::parse(row.get(1)?)?;
        let source_len: i64 = row.get(2)?;
        let digest_len: i64 = row.get(3)?;
        let payload_len: i64 = row.get(4)?;
        let tag_len: i64 = row.get(5)?;
        if state.head.sequence >= MAX_EVENTS || seq != (state.head.sequence + 1) as i64
            || !(0..=MAX_SOURCE_BYTES as i64).contains(&source_len)
            || digest_len != 32 || tag_len != 32
            || !(0..=MAX_ARTIFACT_BYTES as i64).contains(&payload_len) {
            return Err(Error::Integrity);
        }
        if state.quarantine_bytes + payload_len as usize > MAX_QUARANTINE_BYTES {
            return Err(Error::Integrity);
        }
        let (source, digest, payload, tag): (String, Vec<u8>, Vec<u8>, Vec<u8>) =
            data.query_row([seq], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        let digest = Fingerprint(array(digest)?);
        let event = Event { kind, source: &source, digest, payload: &payload };
        event_mac(key, id, state.head, &event).verify_slice(&tag).map_err(|_| Error::Integrity)?;
        apply(&mut state, &event)?;
        state.head = Head { sequence: seq as u64, tag: array(tag)? };
    }
    Ok(state)
}

fn apply(state: &mut State, event: &Event<'_>) -> Result<()> {
    match event.kind {
        Kind::Quarantine => {
            if !valid_source(event.source) || Fingerprint::of(event.payload) != event.digest
                || state.policy.evaluate(event.source, event.payload, None).outcome != Outcome::Quarantine {
                return Err(Error::Integrity);
            }
            state.quarantine_bytes += event.payload.len();
        }
        Kind::Approve => {
            if !event.payload.is_empty() || !state.policy.approve(event.source, event.digest) {
                return Err(Error::Integrity);
            }
        }
        Kind::Revoke => {
            if !event.source.is_empty() || !event.payload.is_empty() { return Err(Error::Integrity); }
            state.policy.revoke(event.digest);
        }
    }
    Ok(())
}

/// One local journal. Keep key and store ID in trusted host storage.
/// Do not give this write-capable object to untrusted agents.
pub struct DurableStore {
    conn: Connection,
    key: [u8; 32],
    id: [u8; 32],
}

impl DurableStore {
    /// Explicit creation only; never overwrites an existing database.
    pub fn create(path: &Path, key: [u8; 32], id: [u8; 32]) -> Result<Self> {
        if key == [0; 32] || id == [0; 32] { return Err(Error::Invalid); }
        OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),tag BLOB NOT NULL) STRICT;
            CREATE TABLE events(seq INTEGER PRIMARY KEY,kind INTEGER NOT NULL,source TEXT NOT NULL,digest BLOB NOT NULL,payload BLOB NOT NULL,tag BLOB NOT NULL) STRICT;")?;
        let tag: [u8; 32] = genesis(&key, &id).finalize().into_bytes().into();
        tx.execute("INSERT INTO identity VALUES(1,?1)", [&tag[..]])?;
        tx.commit()?;
        Ok(Self { conn, key, id })
    }

    /// No create flag: missing state is an error, never a fresh empty policy.
    pub fn open(path: &Path, key: [u8; 32], id: [u8; 32]) -> Result<Self> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        let mut store = Self { conn, key, id };
        store.head()?;
        Ok(store)
    }

    pub fn head(&mut self) -> Result<Head> {
        let tx = self.conn.transaction()?;
        let state = reconstruct(&tx, &self.key, &self.id)?;
        tx.commit()?;
        Ok(state.head)
    }

    pub fn evaluate(&mut self, source: &str, bytes: &[u8], expected: Option<Fingerprint>) -> Result<Decision> {
        let tx = self.conn.transaction()?;
        let state = reconstruct(&tx, &self.key, &self.id)?;
        let decision = state.policy.evaluate(source, bytes, expected);
        tx.commit()?;
        Ok(decision)
    }

    /// Retains bounded quarantine bytes locally, but never automatically approves them.
    pub fn quarantine(&mut self, head: Head, source: &str, bytes: &[u8]) -> Result<Head> {
        if !valid_source(source) || bytes.len() > MAX_ARTIFACT_BYTES { return Err(Error::Invalid); }
        self.append(head, Event { kind: Kind::Quarantine, source, digest: Fingerprint::of(bytes), payload: bytes })
    }

    /// Trusted host approval, authenticated journal receipt, not source authentication.
    pub fn approve(&mut self, head: Head, source: &str, digest: Fingerprint) -> Result<Head> {
        if !valid_source(source) { return Err(Error::Invalid); }
        self.append(head, Event { kind: Kind::Approve, source, digest, payload: &[] })
    }

    pub fn revoke(&mut self, head: Head, digest: Fingerprint) -> Result<Head> {
        self.append(head, Event { kind: Kind::Revoke, source: "", digest, payload: &[] })
    }

    fn append(&mut self, head: Head, event: Event<'_>) -> Result<Head> {
        self.append_with(head, event, |_, _| Ok(()))
    }

    fn append_with(&mut self, head: Head, event: Event<'_>, before_commit: impl FnOnce(Head, Head) -> Result<()>) -> Result<Head> {
        // Serialize writers, verify complete history and compare-and-append atomically.
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut state = reconstruct(&tx, &self.key, &self.id)?;
        if state.head != head { return Err(Error::Stale); }
        if head.sequence >= MAX_EVENTS || state.quarantine_bytes + event.payload.len() > MAX_QUARANTINE_BYTES {
            return Err(Error::Capacity);
        }
        if event.kind == Kind::Quarantine && state.policy.evaluate(event.source, event.payload, None).outcome != Outcome::Quarantine {
            return Err(Error::NotQuarantined);
        }
        apply(&mut state, &event)?;
        let next = Head { sequence: head.sequence + 1, tag: event_mac(&self.key, &self.id, head, &event).finalize().into_bytes().into() };
        tx.execute("INSERT INTO events VALUES(?1,?2,?3,?4,?5,?6)",
            params![next.sequence as i64, event.kind as i64, event.source, &event.digest.0[..], event.payload, &next.tag[..]])?;
        before_commit(head, next)?;
        tx.commit()?;
        Ok(next)
    }
}

mod anchor;
pub use anchor::{AnchoredStore, SqliteAnchor, TrustedAnchor, OperatorStore, OperatorKeys, Operation, Command, Scope, sign_command, DenialGate, GuardedStore, REVOCATION_RESERVE, RolloverPlan, sign_rollover, MAX_GENERATIONS, IndexedStore, RevocationIndex, IndexHead, IndexRevoke, IndexRollover, sign_index_revoke, sign_index_rollover, MAX_INDEX_REVOKED};
