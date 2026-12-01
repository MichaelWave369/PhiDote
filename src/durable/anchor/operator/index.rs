//! Separate protected, monotonic revocation index. No removal or reset API.
use super::*;
use crate::{decision, Reason};

pub const MAX_INDEX_REVOKED: u64 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexHead {
    pub journal: Head,
    pub revision: u64,
}

#[derive(Clone, Copy)]
pub struct IndexRevoke {
    pub store_id: [u8;32],
    pub previous: IndexHead,
    pub digest: Fingerprint,
}

#[derive(Clone, Copy)]
pub struct IndexRollover {
    pub store_id: [u8;32],
    pub previous: IndexHead,
    pub new_id: [u8;32],
}

fn prefix(key: &[u8;32], domain: &[u8], id: &[u8;32], previous: IndexHead) -> Result<HmacSha256> {
    if *key == [0;32] || *id == [0;32] || previous.revision > MAX_INDEX_REVOKED
        || previous.journal.sequence > MAX_EVENTS { return Err(Error::Invalid); }
    let mut m = mac(key);
    m.update(domain);
    m.update(id);
    m.update(&previous.journal.sequence.to_be_bytes());
    m.update(&previous.journal.tag);
    m.update(&previous.revision.to_be_bytes());
    Ok(m)
}
fn revoke_mac(key: &[u8;32], request: &IndexRevoke) -> Result<HmacSha256> {
    let mut m = prefix(key, b"PhiDote/index-revoke/v1", &request.store_id, request.previous)?;
    m.update(&request.digest.0);
    Ok(m)
}
fn rollover_mac(key: &[u8;32], request: &IndexRollover) -> Result<HmacSha256> {
    if request.new_id == [0;32] || request.new_id == request.store_id { return Err(Error::Invalid); }
    let mut m = prefix(key, b"PhiDote/index-rollover/v1", &request.store_id, request.previous)?;
    m.update(&request.new_id);
    Ok(m)
}
pub fn sign_index_revoke(key: &[u8;32], request: &IndexRevoke) -> Result<[u8;32]> {
    Ok(revoke_mac(key, request)?.finalize().into_bytes().into())
}
pub fn sign_index_rollover(key: &[u8;32], request: &IndexRollover) -> Result<[u8;32]> {
    Ok(rollover_mac(key, request)?.finalize().into_bytes().into())
}

/// The host must protect this file from modification, substitution and rollback.
/// It is the independent authority for indexed revocations and active generation.
pub struct RevocationIndex { conn: Connection }

impl RevocationIndex {
    pub fn create(path: &Path, id: &[u8;32]) -> Result<Self> {
        if *id == [0;32] { return Err(Error::Invalid); }
        OpenOptions::new().write(true).create_new(true).open(path)?;
        let mut conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch("CREATE TABLE active(singleton INTEGER PRIMARY KEY CHECK(singleton=1), store_id BLOB NOT NULL CHECK(length(store_id)=32), revision INTEGER NOT NULL CHECK(revision>=0), halted INTEGER NOT NULL CHECK(halted IN (0,1))) STRICT;
            CREATE TABLE revoked(digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32), revision INTEGER UNIQUE NOT NULL CHECK(revision>0)) STRICT;
            CREATE TABLE generations(store_id BLOB PRIMARY KEY NOT NULL CHECK(length(store_id)=32)) STRICT;")?;
        tx.execute("INSERT INTO active VALUES(1,?1,0,0)", [&id[..]])?;
        tx.execute("INSERT INTO generations VALUES(?1)", [&id[..]])?;
        tx.commit()?;
        Ok(Self { conn })
    }
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        configure(&conn)?;
        Ok(Self { conn })
    }
}

fn revision(conn: &Connection, id: &[u8;32]) -> Result<u64> {
    let (rev, halted): (i64,i64) = conn.query_row(
        "SELECT revision,halted FROM active WHERE singleton=1 AND store_id=?1",
        [&id[..]], |r| Ok((r.get(0)?,r.get(1)?)))?;
    if !(0..=MAX_INDEX_REVOKED as i64).contains(&rev) || !(0..=1).contains(&halted) {
        return Err(Error::Integrity);
    }
    if halted != 0 { return Err(Error::Halted); }
    Ok(rev as u64)
}
fn contains(conn: &Connection, digest: Fingerprint) -> Result<bool> {
    Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM revoked WHERE digest=?1)", [&digest.0[..]], |r| r.get(0))?)
}

/// New, opt-in admission boundary. Never expose legacy privileged APIs or
/// mix a legacy journal with this index. All handles share one protected index.
pub struct IndexedStore<A: TrustedAnchor> {
    operator: OperatorStore<A>,
    index: RevocationIndex,
}

impl<A: TrustedAnchor> IndexedStore<A> {
    pub fn attach(mut operator: OperatorStore<A>, index: RevocationIndex) -> Result<Self> {
        // A legacy revocation history must not be silently lost on rollover.
        if !operator.store.checked(|s| s.policy.revoked.is_empty())? { return Err(Error::Invalid); }
        let mut s = Self { operator, index };
        s.head()?;
        Ok(s)
    }

    pub fn head(&mut self) -> Result<IndexHead> {
        let id = self.operator.store.journal.id;
        let tx = self.index.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rev = revision(&tx,&id)?;
        let journal = self.operator.head()?;
        tx.commit()?;
        Ok(IndexHead { journal, revision: rev })
    }

    pub fn evaluate(&mut self, source: &str, bytes: &[u8], expected: Option<Fingerprint>) -> Result<Decision> {
        let id = self.operator.store.journal.id;
        let tx = self.index.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        revision(&tx,&id)?;
        let mut result = self.operator.evaluate(source,bytes,expected)?;
        if let Some(digest) = result.observed {
            if contains(&tx,digest)? {
                result = decision(Outcome::Reject, Reason::Revoked, Some(digest));
            }
        }
        tx.commit()?;
        Ok(result)
    }

    /// Only quarantine and approval use the journal. Indexed revocation uses
    /// a distinct signed request with an independent revision token.
    pub fn submit(&mut self, command: &Command<'_>, tag: &[u8;32]) -> Result<Head> {
        let id = self.operator.store.journal.id;
        if command.store_id != id || command.scope != Scope::Apply
            || matches!(command.operation, Operation::Revoke { .. }) { return Err(Error::Unauthorized); }
        self.operator.keys.verify(command,tag)?;
        let event = command.operation.event()?;
        let tx = self.index.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        revision(&tx,&id)?;
        if contains(&tx,event.digest)? { return Err(Error::Invalid); }
        let next = self.operator.submit(command,tag)?;
        tx.commit()?;
        Ok(next)
    }

    pub fn revoke(&mut self, request: &IndexRevoke, tag: &[u8;32]) -> Result<IndexHead> {
        let id = self.operator.store.journal.id;
        if request.store_id != id { return Err(Error::Unauthorized); }
        revoke_mac(&self.operator.keys.revoke,request)?.verify_slice(tag).map_err(|_| Error::Unauthorized)?;
        let tx = self.index.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rev = revision(&tx,&id)?;
        let journal = self.operator.head()?;
        if request.previous != (IndexHead {journal,revision:rev}) { return Err(Error::Stale); }
        if contains(&tx,request.digest)? { return Err(Error::Invalid); }
        if rev >= MAX_INDEX_REVOKED {
            tx.execute("UPDATE active SET halted=1 WHERE singleton=1", [])?;
            tx.commit()?;
            return Err(Error::Capacity);
        }
        let next = rev+1;
        tx.execute("INSERT INTO revoked VALUES(?1,?2)", params![&request.digest.0[..],next as i64])?;
        tx.execute("UPDATE active SET revision=?1 WHERE singleton=1", [next as i64])?;
        tx.commit()?;
        Ok(IndexHead {journal,revision:next})
    }
}

impl IndexedStore<SqliteAnchor> {
    /// Fresh provisioning only. Do not recreate a missing index for an old store.
    pub fn create_local(journal: &Path, anchor: &Path, index: &Path, key: [u8;32], id: [u8;32], keys: OperatorKeys) -> Result<Self> {
        let store = AnchoredStore::create_local(journal,anchor,key,id)?;
        Self::attach(OperatorStore::attach(store,keys),RevocationIndex::create(index,&id)?)
    }

    /// Recovery-role authorized transition, preserving the entire index in
    /// place. Old approvals and quarantine payloads stay in archived files.
    pub fn rollover_local(mut self, request: &IndexRollover, tag: &[u8;32], journal: &Path, anchor: &Path, key: [u8;32]) -> Result<Self> {
        let id = self.operator.store.journal.id;
        if request.store_id != id { return Err(Error::Unauthorized); }
        rollover_mac(&self.operator.keys.recover,request)?.verify_slice(tag).map_err(|_| Error::Unauthorized)?;
        if key == [0;32] || key == self.operator.store.journal.key
            || [self.operator.keys.quarantine,self.operator.keys.approve,self.operator.keys.revoke,self.operator.keys.recover].contains(&key) {
            return Err(Error::Invalid);
        }
        let tx = self.index.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rev = revision(&tx,&id)?;
        let (head,legacy_empty) = self.operator.store.checked(|s| (s.head,s.policy.revoked.is_empty()))?;
        if !legacy_empty { return Err(Error::Invalid); }
        if request.previous != (IndexHead {journal:head,revision:rev}) { return Err(Error::Stale); }
        let count: i64 = tx.query_row("SELECT count(*) FROM generations",[],|r|r.get(0))?;
        if count >= MAX_GENERATIONS as i64 { return Err(Error::Capacity); }
        let seen: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM generations WHERE store_id=?1)",[&request.new_id[..]],|r|r.get(0))?;
        if seen { return Err(Error::Invalid); }
        let mut new = AnchoredStore::create_local(journal,anchor,key,request.new_id)?;
        if new.head()?.sequence != 0 || self.operator.head()? != head { return Err(Error::Integrity); }
        tx.execute("INSERT INTO generations VALUES(?1)",[&request.new_id[..]])?;
        tx.execute("UPDATE active SET store_id=?1 WHERE singleton=1", [&request.new_id[..]])?;
        tx.commit()?;
        Self::attach(OperatorStore::attach(new,self.operator.keys),self.index)
    }
}

impl<A: TrustedAnchor> IndexedStore<A> {
    /// Internal cross-authority gate. Lock order is index, then artifact
    /// authority. No user-supplied callbacks or readers may run under this lock.
    pub(crate) fn with_artifact_check<T>(
        &mut self, digests: &[Fingerprint],
        action: impl FnOnce([u8;32]) -> crate::artifact::Result<T>,
    ) -> crate::artifact::Result<T> {
        use crate::artifact::Error as ArtifactError;
        let id = self.operator.store.journal.id;
        let tx = self.index.conn.transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ArtifactError::Index(Error::Sql(e)))?;
        revision(&tx,&id).map_err(ArtifactError::Index)?;
        if !self.operator.store.checked(|s| s.policy.revoked.is_empty()).map_err(ArtifactError::Index)? {
            return Err(ArtifactError::Index(Error::Invalid));
        }
        for digest in digests {
            if contains(&tx,*digest).map_err(ArtifactError::Index)? {
                return Err(ArtifactError::RevokedContent);
            }
        }
        let result = action(id)?;
        tx.commit().map_err(|e| ArtifactError::Index(Error::Sql(e)))?;
        Ok(result)
    }
}

impl<A: TrustedAnchor> IndexedStore<A> {
    /// Internal snapshot check for already computed evidence. Same protected
    /// index and active generation as artifact admission; no external callback.
    pub(crate) fn check_evidence_digests(
        &mut self, digests: &[Fingerprint],
    ) -> crate::artifact::Result<[u8;32]> {
        self.with_artifact_check(digests, Ok)
    }
}
