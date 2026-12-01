//! Host-controlled durable version and publisher policy. The database is
//! an independent trust authority: protect it against rollback and substitution.
use super::*;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{fs::OpenOptions, path::Path, time::Duration};

pub const MAX_ARTIFACT_IDS: i64 = 4096;
pub const MAX_REVOKED_SIGNERS: i64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactState {
    pub public_key: [u8;32],
    pub checkpoint: Option<Checkpoint>,
    pub content_digest: Option<Fingerprint>,
}

pub struct VersionAuthority {
    conn: Connection,
    id: [u8;32],
}

fn sql(e: rusqlite::Error) -> Error { Error::Storage(e) }
fn configure(conn: &Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5)).map_err(sql)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;").map_err(sql)?;
    Ok(())
}
fn array<const N: usize>(bytes: Vec<u8>) -> Result<[u8;N]> {
    bytes.try_into().map_err(|_| Error::AuthorityIntegrity)
}
fn check_key(key: &[u8;32]) -> Result<()> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| Error::InvalidKey)?;
    if key.is_weak() { return Err(Error::InvalidKey); }
    Ok(())
}
fn identity(conn: &Connection, id: &[u8;32]) -> Result<()> {
    let value: Vec<u8> = conn.query_row(
        "SELECT id FROM identity WHERE singleton=1 AND length(id)=32", [], |r| r.get(0)).map_err(sql)?;
    if array::<32>(value)? != *id { return Err(Error::AuthorityIntegrity); }
    Ok(())
}
fn revoked(conn: &Connection, key: &[u8;32]) -> Result<bool> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM revoked_signers WHERE public_key=?1)", [&key[..]], |r| r.get(0)).map_err(sql)
}
fn state(conn: &Connection, id: &str) -> Result<ArtifactState> {
    if !valid_id(id) { return Err(Error::WrongArtifact); }
    type Row = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);
    let row: Option<Row> = conn.query_row(
        "SELECT public_key,version,manifest_digest,content_digest FROM artifacts WHERE id=?1",
        [id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sql)?;
    let (key, version, manifest, content) = row.ok_or(Error::UnknownArtifact)?;
    let public_key = array(key)?;
    check_key(&public_key)?;
    match (version,manifest,content) {
        (None,None,None) => Ok(ArtifactState {public_key,checkpoint:None,content_digest:None}),
        (Some(v),Some(m),Some(c)) => {
            let version = u64::from_be_bytes(array(v)?);
            if version == 0 { return Err(Error::AuthorityIntegrity); }
            Ok(ArtifactState { public_key, checkpoint:Some(Checkpoint {version,manifest_digest:Fingerprint(array(m)?)}),content_digest:Some(Fingerprint(array(c)?)) })
        }
        _ => Err(Error::AuthorityIntegrity),
    }
}

impl VersionAuthority {
    /// Fresh, unique authority identity provisioned by the trusted host.
    /// Never recreate a missing authority to recover from an error.
    pub fn create(path: &Path, id: [u8;32]) -> Result<Self> {
        if id == [0;32] { return Err(Error::AuthorityIntegrity); }
        OpenOptions::new().write(true).create_new(true).open(path).map_err(Error::Io)?;
        let mut conn = Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(sql)?;
        configure(&conn)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        tx.execute_batch("CREATE TABLE identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1), id BLOB NOT NULL CHECK(length(id)=32)) STRICT;
            CREATE TABLE artifacts(id TEXT PRIMARY KEY NOT NULL, public_key BLOB NOT NULL CHECK(length(public_key)=32),
                version BLOB CHECK(length(version)=8), manifest_digest BLOB CHECK(length(manifest_digest)=32), content_digest BLOB CHECK(length(content_digest)=32),
                CHECK((version IS NULL AND manifest_digest IS NULL AND content_digest IS NULL) OR
                      (version IS NOT NULL AND manifest_digest IS NOT NULL AND content_digest IS NOT NULL))) STRICT;
            CREATE TABLE revoked_signers(public_key BLOB PRIMARY KEY NOT NULL CHECK(length(public_key)=32)) STRICT;").map_err(sql)?;
        tx.execute("INSERT INTO identity VALUES(1,?1)",[&id[..]]).map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(Self {conn,id})
    }

    pub fn open(path: &Path, id: [u8;32]) -> Result<Self> {
        if id == [0;32] { return Err(Error::AuthorityIntegrity); }
        let conn = Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_WRITE).map_err(sql)?;
        configure(&conn)?;
        identity(&conn,&id)?;
        Ok(Self {conn,id})
    }

    /// Privileged explicit registration; no registration from downloaded data.
    pub fn register(&mut self, artifact_id: &str, public_key: [u8;32]) -> Result<()> {
        if !valid_id(artifact_id) { return Err(Error::WrongArtifact); }
        check_key(&public_key)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        identity(&tx,&self.id)?;
        if revoked(&tx,&public_key)? { return Err(Error::RevokedSigner); }
        let count: i64 = tx.query_row("SELECT count(*) FROM artifacts",[],|r|r.get(0)).map_err(sql)?;
        if count >= MAX_ARTIFACT_IDS { return Err(Error::AuthorityCapacity); }
        if tx.execute("INSERT OR IGNORE INTO artifacts VALUES(?1,?2,NULL,NULL,NULL)",
            params![artifact_id,&public_key[..]]).map_err(sql)? != 1 { return Err(Error::AlreadyRegistered); }
        tx.commit().map_err(sql)
    }

    /// Snapshot for inspection or compare-and-swap rotation. Not an admission.
    pub fn inspect(&mut self, artifact_id: &str) -> Result<ArtifactState> {
        let tx = self.conn.transaction().map_err(sql)?;
        identity(&tx,&self.id)?;
        let result = state(&tx,artifact_id)?;
        tx.commit().map_err(sql)?;
        Ok(result)
    }

    /// Privileged global irreversible signer revocation within this authority.
    /// The host must deny consumers if the write fails or acknowledgement is lost.
    pub fn revoke_signer(&mut self, public_key: [u8;32]) -> Result<()> {
        check_key(&public_key)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        identity(&tx,&self.id)?;
        if !revoked(&tx,&public_key)? {
            let count: i64 = tx.query_row("SELECT count(*) FROM revoked_signers",[],|r|r.get(0)).map_err(sql)?;
            if count >= MAX_REVOKED_SIGNERS { return Err(Error::AuthorityCapacity); }
            tx.execute("INSERT INTO revoked_signers VALUES(?1)",[&public_key[..]]).map_err(sql)?;
        }
        tx.commit().map_err(sql)
    }

    /// Privileged compare-and-swap key rotation, preserving accepted history.
    /// A revoked old key may be replaced, but a revoked new key may not be used.
    pub fn rotate(&mut self, artifact_id: &str, expected: ArtifactState, new_key: [u8;32]) -> Result<()> {
        check_key(&new_key)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        identity(&tx,&self.id)?;
        if state(&tx,artifact_id)? != expected { return Err(Error::StaleAuthority); }
        if new_key == expected.public_key { return Err(Error::InvalidKey); }
        if revoked(&tx,&new_key)? { return Err(Error::RevokedSigner); }
        tx.execute("UPDATE artifacts SET public_key=?1 WHERE id=?2",params![&new_key[..],artifact_id]).map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// Explicit host authorization to verify a complete candidate and persist
    /// its checkpoint. No checkpoint is advanced by a partial stream or error.
    /// The reader must be bounded by host timeout/cancellation and must not
    /// re-enter this authority. This locks out other authority writers while
    /// reading; use trusted staged input, not a live unbounded network stream.
    pub fn verify_and_commit(&mut self, artifact_id: &str, manifest: Manifest, signature: &[u8;64], reader: impl Read) -> Result<StreamReceipt> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
        identity(&tx,&self.id)?;
        let current = state(&tx,artifact_id)?;
        if revoked(&tx,&current.public_key)? { return Err(Error::RevokedSigner); }
        let verified = authenticate(manifest,signature,&TrustPolicy {
            artifact_id,public_key:current.public_key,checkpoint:current.checkpoint,
        })?;
        let receipt = verified.verify_stream(reader)?;
        if current.checkpoint == Some(receipt.checkpoint) && current.content_digest != Some(receipt.content_digest) {
            return Err(Error::AuthorityIntegrity);
        }
        tx.execute("UPDATE artifacts SET version=?1,manifest_digest=?2,content_digest=?3 WHERE id=?4",
            params![&receipt.checkpoint.version.to_be_bytes()[..],&receipt.checkpoint.manifest_digest.0[..],&receipt.content_digest.0[..],artifact_id]).map_err(sql)?;
        tx.commit().map_err(sql)?;
        Ok(receipt)
    }
}

mod staging;
pub use staging::{StagedArtifact, AdmittedArtifact, MAX_STAGED_BYTES};

mod streaming;
pub use streaming::{StreamSession, AdmittedChunk};
