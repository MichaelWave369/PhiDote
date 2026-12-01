//! Bounded-memory whole-artifact verification followed by exact chunk release.
//! A session is not a permanent lease: every new release rechecks live policy.
use super::*;
use crate::durable::{IndexedStore, TrustedAnchor};

/// Process-local, non-forgeable evidence of a complete authenticated read.
/// Retains the signed chunk map, not the artifact itself.
pub struct StreamSession {
    authority_id: [u8;32],
    generation_id: [u8;32],
    publisher: [u8;32],
    verified: VerifiedManifest,
    receipt: StreamReceipt,
}

impl StreamSession {
    pub fn artifact_id(&self) -> &str { self.verified.artifact_id() }
    pub fn receipt(&self) -> StreamReceipt { self.receipt }
    pub fn chunk_count(&self) -> usize { self.verified.chunk_count() }
    pub fn chunk_len(&self, chunk: usize) -> Result<usize> { self.verified.expected_len(chunk) }
}

/// A snapshot of one exact verified chunk. No mutable byte access is exposed.
/// Already released bytes cannot be remotely recalled by this library.
pub struct AdmittedChunk {
    receipt: StreamReceipt,
    index: usize,
    bytes: Box<[u8]>,
}
impl AdmittedChunk {
    pub fn receipt(&self) -> StreamReceipt { self.receipt }
    pub fn index(&self) -> usize { self.index }
    pub fn as_bytes(&self) -> &[u8] { &self.bytes }
    pub fn into_bytes(self) -> Box<[u8]> { self.bytes }
}

impl VersionAuthority {
    /// Verify the entire stream before issuing a session or committing a
    /// version. No caller-controlled I/O runs under the authority/index locks.
    /// All manifest chunk fingerprints are checked against the index at setup.
    pub fn begin_stream<A: TrustedAnchor>(
        &mut self, index: &mut IndexedStore<A>, artifact_id: &str,
        manifest: Manifest, signature: &[u8;64], reader: impl Read,
    ) -> Result<StreamSession> {
        let initial = self.inspect(artifact_id)?;
        let verified = authenticate(manifest,signature,&TrustPolicy {
            artifact_id, public_key:initial.public_key, checkpoint:initial.checkpoint,
        })?;
        let receipt = verified.verify_stream(reader)?;
        let mut digests = Vec::with_capacity(verified.chunk_count()+2);
        digests.push(receipt.content_digest);
        digests.push(receipt.checkpoint.manifest_digest);
        digests.extend_from_slice(&verified.manifest.chunks);
        let generation_id = index.with_artifact_check(&digests, |id| {
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
            identity(&tx,&self.id)?;
            let current = state(&tx,artifact_id)?;
            if revoked(&tx,&current.public_key)? { return Err(Error::RevokedSigner); }
            // A signature authenticated against the initial key is not evidence
            // for a different current key. Require a fresh stream after rotation.
            if current.public_key != initial.public_key { return Err(Error::StaleAuthority); }
            if let Some(checkpoint) = current.checkpoint {
                if receipt.checkpoint.version < checkpoint.version { return Err(Error::Rollback); }
                if receipt.checkpoint.version == checkpoint.version {
                    if receipt.checkpoint != checkpoint { return Err(Error::Equivocation); }
                    if current.content_digest != Some(receipt.content_digest) { return Err(Error::AuthorityIntegrity); }
                }
            }
            tx.execute("UPDATE artifacts SET version=?1,manifest_digest=?2,content_digest=?3 WHERE id=?4",
                params![&receipt.checkpoint.version.to_be_bytes()[..],&receipt.checkpoint.manifest_digest.0[..],&receipt.content_digest.0[..],artifact_id]).map_err(sql)?;
            tx.commit().map_err(sql)?;
            Ok(id)
        })?;
        Ok(StreamSession {authority_id:self.id,generation_id,publisher:initial.public_key,verified,receipt})
    }

    /// Read exactly one chunk from any source, with EOF required. The source
    /// may change between calls: only matching privately owned bytes leave
    /// this boundary. The original full stream is never reopened implicitly.
    pub fn admit_chunk<A: TrustedAnchor>(
        &mut self, index: &mut IndexedStore<A>, session: &StreamSession,
        chunk: usize, mut reader: impl Read,
    ) -> Result<AdmittedChunk> {
        if session.authority_id != self.id { return Err(Error::StaleStage); }
        let len = session.chunk_len(chunk)?;
        let mut bytes = vec![0u8;len].into_boxed_slice();
        if let Err(err) = reader.read_exact(&mut bytes) {
            return Err(if err.kind() == io::ErrorKind::UnexpectedEof {
                Error::Truncated { index:chunk }
            } else { Error::Io(err) });
        }
        let mut extra = [0u8;1];
        loop {
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return Err(Error::TrailingBytes),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        }
        session.verified.verify_chunk(chunk,&bytes)?;
        let receipt = session.receipt;
        let digest = session.verified.manifest.chunks[chunk];
        index.with_artifact_check(&[receipt.content_digest,receipt.checkpoint.manifest_digest,digest],|id| {
            if id != session.generation_id { return Err(Error::StaleStage); }
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
            identity(&tx,&self.id)?;
            let current = state(&tx,session.artifact_id())?;
            if revoked(&tx,&session.publisher)? || revoked(&tx,&current.public_key)? {
                return Err(Error::RevokedSigner);
            }
            if current.public_key != session.publisher || current.checkpoint != Some(receipt.checkpoint)
                || current.content_digest != Some(receipt.content_digest) {
                return Err(Error::StaleStage);
            }
            tx.commit().map_err(sql)?;
            Ok(AdmittedChunk {receipt,index:chunk,bytes})
        })
    }
}
