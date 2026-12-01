//! Mission 03A: signed, bounded artifact manifests and streaming integrity.
//! A trusted signature authenticates a statement about bytes, not their safety.
use crate::Fingerprint;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

pub const MAX_ID_BYTES: usize = 128;
pub const MAX_CHUNK_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CHUNKS: usize = 65_536;
pub const MAX_STREAM_BYTES: u64 = MAX_CHUNK_BYTES as u64 * MAX_CHUNKS as u64;
const DOMAIN: &[u8] = b"PhiDote/artifact-manifest/v1\0";

#[derive(Debug)]
pub enum Error {
    InvalidManifest,
    WrongArtifact,
    InvalidKey,
    InvalidSignature,
    Rollback,
    Equivocation,
    ChunkIndex,
    ChunkLength { index: usize },
    ChunkDigest { index: usize },
    Truncated { index: usize },
    TrailingBytes,
    Io(io::Error),
    Storage(rusqlite::Error),
    AuthorityIntegrity,
    AuthorityCapacity,
    UnknownArtifact,
    AlreadyRegistered,
    RevokedSigner,
    StaleAuthority,
    StagingCapacity,
    RevokedContent,
    StaleStage,
    Index(crate::durable::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub artifact_id: String,
    pub version: u64,
    pub total_bytes: u64,
    pub chunk_bytes: u32,
    pub chunks: Vec<Fingerprint>,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID_BYTES
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl Manifest {
    pub fn validate(&self) -> Result<()> {
        if !valid_id(&self.artifact_id) || self.version == 0 || self.total_bytes == 0
            || self.total_bytes > MAX_STREAM_BYTES || self.chunk_bytes == 0
            || self.chunk_bytes as usize > MAX_CHUNK_BYTES || self.chunks.is_empty()
            || self.chunks.len() > MAX_CHUNKS {
            return Err(Error::InvalidManifest);
        }
        let n = (self.total_bytes - 1) / u64::from(self.chunk_bytes) + 1;
        if n != self.chunks.len() as u64 { return Err(Error::InvalidManifest); }
        Ok(())
    }

    /// Canonical binary transcript for an offline signer; not a wire parser.
    /// Integer fields are big endian, hashes are raw 32-byte SHA-256 values.
    pub fn signing_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(DOMAIN.len()+32+self.artifact_id.len()+32*self.chunks.len());
        out.extend_from_slice(DOMAIN);
        out.extend_from_slice(&(self.artifact_id.len() as u32).to_be_bytes());
        out.extend_from_slice(self.artifact_id.as_bytes());
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out.extend_from_slice(&self.chunk_bytes.to_be_bytes());
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for chunk in &self.chunks { out.extend_from_slice(&chunk.0); }
        Ok(out)
    }
}

/// Trusted external state, not supplied by a downloaded manifest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub version: u64,
    pub manifest_digest: Fingerprint,
}

pub struct TrustPolicy<'a> {
    pub artifact_id: &'a str,
    pub public_key: [u8;32],
    pub checkpoint: Option<Checkpoint>,
}

/// Private construction prevents unsigned manifests from reaching verification.
pub struct VerifiedManifest {
    manifest: Manifest,
    checkpoint: Checkpoint,
}

pub fn authenticate(manifest: Manifest, signature: &[u8;64], policy: &TrustPolicy<'_>) -> Result<VerifiedManifest> {
    let canonical = manifest.signing_bytes()?;
    if !valid_id(policy.artifact_id) || manifest.artifact_id != policy.artifact_id {
        return Err(Error::WrongArtifact);
    }
    let key = VerifyingKey::from_bytes(&policy.public_key).map_err(|_| Error::InvalidKey)?;
    if key.is_weak() { return Err(Error::InvalidKey); }
    key.verify_strict(&canonical, &Signature::from_bytes(signature)).map_err(|_| Error::InvalidSignature)?;
    let checkpoint = Checkpoint { version: manifest.version, manifest_digest: Fingerprint::of(&canonical) };
    if let Some(previous) = policy.checkpoint {
        if previous.version == 0 { return Err(Error::InvalidManifest); }
        if checkpoint.version < previous.version { return Err(Error::Rollback); }
        if checkpoint.version == previous.version && checkpoint.manifest_digest != previous.manifest_digest {
            return Err(Error::Equivocation);
        }
    }
    Ok(VerifiedManifest { manifest, checkpoint })
}

/// Evidence of this read only. Does not grant admission, update the trusted
/// checkpoint, or guarantee that a subsequently reopened file is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamReceipt {
    pub checkpoint: Checkpoint,
    pub total_bytes: u64,
    pub content_digest: Fingerprint,
}

impl VerifiedManifest {
    pub fn checkpoint(&self) -> Checkpoint { self.checkpoint }
    pub fn artifact_id(&self) -> &str { &self.manifest.artifact_id }
    pub fn chunk_count(&self) -> usize { self.manifest.chunks.len() }

    fn expected_len(&self, index: usize) -> Result<usize> {
        if index >= self.chunk_count() { return Err(Error::ChunkIndex); }
        let offset = index as u64 * u64::from(self.manifest.chunk_bytes);
        Ok((self.manifest.total_bytes-offset).min(u64::from(self.manifest.chunk_bytes)) as usize)
    }

    /// Validates the exact caller-owned bytes at the specified chunk index.
    /// Does not attest to the presence or correctness of any other chunk.
    pub fn verify_chunk(&self, index: usize, bytes: &[u8]) -> Result<()> {
        if bytes.len() != self.expected_len(index)? { return Err(Error::ChunkLength { index }); }
        if Fingerprint::of(bytes) != self.manifest.chunks[index] { return Err(Error::ChunkDigest { index }); }
        Ok(())
    }

    /// Reads a complete stream with a bounded reusable buffer. No verified
    /// bytes are released by this API; the caller must bind subsequent use to
    /// an immutable verified copy or verify the exact bytes consumed.
    pub fn verify_stream(&self, mut reader: impl Read) -> Result<StreamReceipt> {
        let mut buffer = vec![0u8;self.expected_len(0)?];
        let mut whole = Sha256::new();
        for index in 0..self.chunk_count() {
            let len = self.expected_len(index)?;
            let chunk = &mut buffer[..len];
            if let Err(err) = reader.read_exact(chunk) {
                return Err(if err.kind() == io::ErrorKind::UnexpectedEof {
                    Error::Truncated { index }
                } else { Error::Io(err) });
            }
            self.verify_chunk(index, chunk)?;
            whole.update(chunk);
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
        Ok(StreamReceipt {
            checkpoint: self.checkpoint,
            total_bytes: self.manifest.total_bytes,
            content_digest: Fingerprint(whole.finalize().into()),
        })
    }
}

mod authority;
pub use authority::{VersionAuthority, ArtifactState, MAX_ARTIFACT_IDS, MAX_REVOKED_SIGNERS};
pub use authority::{StagedArtifact, AdmittedArtifact, MAX_STAGED_BYTES};
pub use authority::{StreamSession, AdmittedChunk};
