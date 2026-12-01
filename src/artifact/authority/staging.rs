//! Owned in-memory staging, separate from actual execution or model loading.
use super::*;
use crate::durable::{IndexedStore, TrustedAnchor};

pub const MAX_STAGED_BYTES: usize = 16 * 1024 * 1024;

/// Opaque verified candidate. No byte access before the admission recheck.
/// Bound to one authority and indexed journal generation.
pub struct StagedArtifact {
    authority_id: [u8;32],
    generation_id: [u8;32],
    manifest: Manifest,
    signature: [u8;64],
    receipt: StreamReceipt,
    bytes: Box<[u8]>,
}

impl StagedArtifact {
    pub fn receipt(&self) -> StreamReceipt { self.receipt }
    pub fn artifact_id(&self) -> &str { &self.manifest.artifact_id }
}

/// Owned bytes released after a successful policy recheck. This is a
/// snapshot, not a lifetime lease or permission to execute arbitrary code.
pub struct AdmittedArtifact {
    receipt: StreamReceipt,
    bytes: Box<[u8]>,
}
impl AdmittedArtifact {
    pub fn receipt(&self) -> StreamReceipt { self.receipt }
    pub fn as_bytes(&self) -> &[u8] { &self.bytes }
    pub fn into_bytes(self) -> Box<[u8]> { self.bytes }
}

impl VersionAuthority {
    /// Explicit trusted-host staging. Read exact bytes into a private buffer
    /// before acquiring the cross-authority locks; then verify and commit
    /// against live policy. No caller-controlled reader executes under locks.
    pub fn stage<A: TrustedAnchor>(
        &mut self, index: &mut IndexedStore<A>, artifact_id: &str,
        manifest: Manifest, signature: &[u8;64], mut reader: impl Read,
    ) -> Result<StagedArtifact> {
        manifest.validate()?;
        if manifest.total_bytes > MAX_STAGED_BYTES as u64 { return Err(Error::StagingCapacity); }
        // Early authentication prevents consuming data for invalid manifests.
        // This snapshot is only a prefilter; the live check below is mandatory.
        let current = self.inspect(artifact_id)?;
        let verified = authenticate(manifest.clone(),signature,&TrustPolicy {
            artifact_id, public_key:current.public_key, checkpoint:current.checkpoint,
        })?;
        let mut bytes = vec![0u8;manifest.total_bytes as usize].into_boxed_slice();
        reader.read_exact(&mut bytes).map_err(Error::Io)?;
        let mut extra = [0u8;1];
        loop {
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return Err(Error::TrailingBytes),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        }
        let preview = verified.verify_stream(bytes.as_ref())?;
        let authority_id = self.id;
        let (receipt,generation_id) = index.with_artifact_check(
            &[preview.content_digest,preview.checkpoint.manifest_digest],
            |id| {
                let receipt = self.verify_and_commit(artifact_id,manifest.clone(),signature,bytes.as_ref())?;
                if receipt != preview { return Err(Error::AuthorityIntegrity); }
                Ok((receipt,id))
            })?;
        Ok(StagedArtifact {authority_id,generation_id,manifest,signature:*signature,receipt,bytes})
    }

    /// Consumes a staged candidate and checks the current generation,
    /// revocation index, signer and exact accepted checkpoint before releasing
    /// the exact owned bytes. Never reopen the original source.
    pub fn admit<A: TrustedAnchor>(
        &mut self, index: &mut IndexedStore<A>, candidate: StagedArtifact,
    ) -> Result<AdmittedArtifact> {
        if candidate.authority_id != self.id { return Err(Error::StaleStage); }
        let receipt = candidate.receipt;
        index.with_artifact_check(&[receipt.content_digest,receipt.checkpoint.manifest_digest],|id| {
            if id != candidate.generation_id { return Err(Error::StaleStage); }
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(sql)?;
            identity(&tx,&self.id)?;
            let current = state(&tx,&candidate.manifest.artifact_id)?;
            if revoked(&tx,&current.public_key)? { return Err(Error::RevokedSigner); }
            if current.checkpoint != Some(receipt.checkpoint)
                || current.content_digest != Some(receipt.content_digest) {
                return Err(Error::StaleStage);
            }
            let artifact_id = candidate.manifest.artifact_id.clone();
            let verified = authenticate(candidate.manifest,&candidate.signature,&TrustPolicy {
                artifact_id: &artifact_id,
                public_key: current.public_key,
                checkpoint: current.checkpoint,
            })?;
            if verified.checkpoint() != receipt.checkpoint { return Err(Error::AuthorityIntegrity); }
            tx.commit().map_err(sql)?;
            Ok(AdmittedArtifact {receipt,bytes:candidate.bytes})
        })
    }
}
