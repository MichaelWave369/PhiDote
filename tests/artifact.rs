use ed25519_dalek::{Signer, SigningKey};
use phidote::{artifact::{authenticate, Checkpoint, Error, Manifest, TrustPolicy, MAX_CHUNK_BYTES, MAX_CHUNKS, MAX_STREAM_BYTES}, Fingerprint};
use std::io::{self, Read};

const DATA: &[u8] = b"abcdefghijklmnopq";
const ID: &str = "model.fixture";
fn signer() -> SigningKey { SigningKey::from_bytes(&[19;32]) }
fn manifest(data: &[u8], version: u64) -> Manifest {
    Manifest { artifact_id: ID.into(), version, total_bytes: data.len() as u64,
        chunk_bytes: 4, chunks: data.chunks(4).map(Fingerprint::of).collect() }
}
fn sign(m: &Manifest) -> [u8;64] { signer().sign(&m.signing_bytes().unwrap()).to_bytes() }
fn policy(checkpoint: Option<Checkpoint>) -> TrustPolicy<'static> {
    TrustPolicy { artifact_id: ID, public_key: signer().verifying_key().to_bytes(), checkpoint }
}
fn verified() -> phidote::artifact::VerifiedManifest {
    let m = manifest(DATA,1); let tag = sign(&m); authenticate(m,&tag,&policy(None)).unwrap()
}

#[test]
fn complete_stream_and_tail_produce_expected_receipt() {
    let v = verified();
    assert_eq!(v.chunk_count(),5); assert_eq!(v.artifact_id(),ID);
    let receipt = v.verify_stream(DATA).unwrap();
    assert_eq!(receipt.total_bytes,DATA.len() as u64);
    assert_eq!(receipt.content_digest,Fingerprint::of(DATA));
    assert_eq!(receipt.checkpoint,v.checkpoint());
    assert!(v.verify_chunk(4,b"q").is_ok());
}
#[test]
fn valid_signature_from_wrong_key_is_denied() {
    let m = manifest(DATA,1);
    let sig = SigningKey::from_bytes(&[20;32]).sign(&m.signing_bytes().unwrap()).to_bytes();
    assert!(matches!(authenticate(m,&sig,&policy(None)),Err(Error::InvalidSignature)));
}
#[test]
fn wrong_artifact_and_weak_key_are_denied() {
    let m = manifest(DATA,1); let sig = sign(&m);
    let p = TrustPolicy { artifact_id:"other",..policy(None) };
    assert!(matches!(authenticate(m.clone(),&sig,&p),Err(Error::WrongArtifact)));
    let mut weak = [0u8;32]; weak[0]=1;
    let p = TrustPolicy { public_key:weak,..policy(None) };
    assert!(matches!(authenticate(m,&sig,&p),Err(Error::InvalidKey)));
}
#[test]
fn changed_signed_fields_and_forged_signature_are_denied() {
    let m = manifest(DATA,1); let sig = sign(&m);
    let mut changed = m.clone(); changed.version=2;
    assert!(matches!(authenticate(changed,&sig,&policy(None)),Err(Error::InvalidSignature)));
    let mut changed=m.clone(); changed.chunks.swap(0,1);
    assert!(matches!(authenticate(changed,&sig,&policy(None)),Err(Error::InvalidSignature)));
    assert!(matches!(authenticate(m,&[0;64],&policy(None)),Err(Error::InvalidSignature)));
}
#[test]
fn rollback_and_same_version_equivocation_are_denied() {
    let m=manifest(DATA,2); let sig=sign(&m);
    let cp=authenticate(m,&sig,&policy(None)).unwrap().checkpoint();
    let old=manifest(DATA,1); let sig=sign(&old);
    assert!(matches!(authenticate(old,&sig,&policy(Some(cp))),Err(Error::Rollback)));
    let changed=manifest(b"other",2); let sig=sign(&changed);
    assert!(matches!(authenticate(changed,&sig,&policy(Some(cp))),Err(Error::Equivocation)));
    let same=manifest(DATA,2); let sig=sign(&same);
    assert!(authenticate(same,&sig,&policy(Some(cp))).is_ok());
    let next=manifest(b"other",3); let sig=sign(&next);
    assert_eq!(authenticate(next,&sig,&policy(Some(cp))).unwrap().checkpoint().version,3);
}
#[test]
fn invalid_geometry_and_ids_reject_before_signing() {
    let m=manifest(DATA,1);
    for bad in [
        Manifest{version:0,..m.clone()},
        Manifest{total_bytes:0,..m.clone()},
        Manifest{total_bytes:MAX_STREAM_BYTES+1,..m.clone()},
        Manifest{chunk_bytes:0,..m.clone()},
        Manifest{chunk_bytes:MAX_CHUNK_BYTES as u32+1,..m.clone()},
        Manifest{artifact_id:"../model".into(),..m.clone()},
        Manifest{artifact_id:"x".repeat(129),..m.clone()},
        Manifest{chunks:vec![],..m.clone()},
        Manifest{chunks:vec![Fingerprint::of(b"x");MAX_CHUNKS+1],..m.clone()},
        Manifest{total_bytes:4,..m.clone()},
    ] { assert!(matches!(bad.signing_bytes(),Err(Error::InvalidManifest))); }
}
#[test]
fn corrupted_and_reordered_chunks_are_rejected() {
    let v=verified(); let mut bytes=DATA.to_vec(); bytes[7]^=1;
    assert!(matches!(v.verify_stream(bytes.as_slice()),Err(Error::ChunkDigest{index:1})));
    let mut bytes=DATA.to_vec(); bytes[..8].rotate_left(4);
    assert!(matches!(v.verify_stream(bytes.as_slice()),Err(Error::ChunkDigest{index:0})));
}
#[test]
fn truncated_and_trailing_streams_are_rejected() {
    let v=verified();
    assert!(matches!(v.verify_stream(&DATA[..16]),Err(Error::Truncated{index:4})));
    let mut extra=DATA.to_vec(); extra.push(0);
    assert!(matches!(v.verify_stream(extra.as_slice()),Err(Error::TrailingBytes)));
}
#[test]
fn random_access_chunk_checks_length_index_and_identity() {
    let v=verified();
    assert!(v.verify_chunk(2,b"ijkl").is_ok());
    assert!(matches!(v.verify_chunk(2,b"abcd"),Err(Error::ChunkDigest{index:2})));
    assert!(matches!(v.verify_chunk(4,b"qr"),Err(Error::ChunkLength{index:4})));
    assert!(matches!(v.verify_chunk(5,b""),Err(Error::ChunkIndex)));
}
struct Fragmented<'a> { data: &'a [u8], interrupt: bool }
impl Read for Fragmented<'_> {
    fn read(&mut self,out:&mut [u8])->io::Result<usize>{
        if self.interrupt { self.interrupt=false; return Err(io::ErrorKind::Interrupted.into()); }
        if self.data.is_empty() || out.is_empty() { return Ok(0); }
        out[0]=self.data[0]; self.data=&self.data[1..]; self.interrupt=true; Ok(1)
    }
}
#[test]
fn short_reads_and_interruptions_are_supported() {
    let v=verified();
    let receipt=v.verify_stream(Fragmented{data:DATA,interrupt:true}).unwrap();
    assert_eq!(receipt.content_digest,Fingerprint::of(DATA));
}
struct Broken;
impl Read for Broken {fn read(&mut self,_:&mut [u8])->io::Result<usize>{Err(io::ErrorKind::PermissionDenied.into())}}
#[test]
fn io_error_never_produces_receipt() {
    assert!(matches!(verified().verify_stream(Broken),Err(Error::Io(_))));
}
#[test]
fn canonical_transcript_is_stable_and_domain_separated() {
    let m=Manifest {artifact_id:"x".into(),version:1,total_bytes:1,chunk_bytes:1,chunks:vec![Fingerprint::of(b"a")]};
    let bytes=m.signing_bytes().unwrap();
    let mut expected=b"PhiDote/artifact-manifest/v1\0".to_vec();
    expected.extend_from_slice(&[0,0,0,1,b'x']);
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(&1u64.to_be_bytes());
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&1u32.to_be_bytes());
    expected.extend_from_slice(&[0xca,0x97,0x81,0x12,0xca,0x1b,0xbd,0xca,0xfa,0xc2,0x31,0xb3,0x9a,0x23,0xdc,0x4d,0xa7,0x86,0xef,0xf8,0x14,0x7c,0x4e,0x72,0xb9,0x80,0x77,0x85,0xaf,0xee,0x48,0xbb]);
    assert_eq!(bytes,expected);
}
