use ed25519_dalek::{Signer,SigningKey};
use phidote::{artifact::{Error,Manifest,VersionAuthority,MAX_CHUNK_BYTES,MAX_STAGED_BYTES},durable::{IndexedStore,IndexRevoke,IndexRollover,OperatorKeys,SqliteAnchor,sign_index_revoke,sign_index_rollover},Fingerprint};
use std::{io::{self,Read},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
const ID:[u8;32]=[81;32];const AUTH:[u8;32]=[82;32];const J:[u8;32]=[83;32];
const Q:[u8;32]=[84;32];const A:[u8;32]=[85;32];const R:[u8;32]=[86;32];const C:[u8;32]=[87;32];
const NAME:&str="model.fixture";const DATA:&[u8]=b"abcdefghijklmnopq";
static COUNT:AtomicU64=AtomicU64::new(0);
fn signer()->SigningKey{SigningKey::from_bytes(&[88;32])}
fn key()->[u8;32]{signer().verifying_key().to_bytes()}
fn signed(data:&[u8],version:u64,size:usize)->(Manifest,[u8;64]){
    let m=Manifest{artifact_id:NAME.into(),version,total_bytes:data.len() as u64,chunk_bytes:size as u32,chunks:data.chunks(size).map(Fingerprint::of).collect()};
    let sig=signer().sign(&m.signing_bytes().unwrap()).to_bytes();(m,sig)
}
struct F(PathBuf);
impl F {
    fn new()->Self{
        let p=std::env::temp_dir().join(format!("phidote-stream-{}-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();Self(p)
    }
    fn p(&self,n:&str)->PathBuf{self.0.join(n)}
    fn create(&self)->(VersionAuthority,IndexedStore<SqliteAnchor>){
        let mut v=VersionAuthority::create(&self.p("v"),AUTH).unwrap();v.register(NAME,key()).unwrap();
        let i=IndexedStore::create_local(&self.p("j"),&self.p("a"),&self.p("i"),J,ID,OperatorKeys::new(Q,A,R,C).unwrap()).unwrap();(v,i)
    }
}
impl Drop for F{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn revoke(i:&mut IndexedStore<SqliteAnchor>,digest:Fingerprint){
    let r=IndexRevoke{store_id:ID,previous:i.head().unwrap(),digest};i.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();
}
#[test]
fn random_access_and_short_tail_release_exact_owned_bytes(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let session=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();
    assert_eq!(session.chunk_count(),5);assert_eq!(session.chunk_len(4).unwrap(),1);
    assert_eq!(session.receipt().content_digest,Fingerprint::of(DATA));
    let mut original=b"ijkl".to_vec();
    let released=v.admit_chunk(&mut i,&session,2,original.as_slice()).unwrap();
    original[0]=0;
    assert_eq!(released.as_bytes(),b"ijkl");assert_eq!(released.index(),2);assert_eq!(released.receipt(),session.receipt());
    assert_eq!(v.admit_chunk(&mut i,&session,4,b"q".as_slice()).unwrap().into_bytes().as_ref(),b"q");
}
#[test]
fn larger_than_owned_stage_is_supported(){
    let f=F::new();let(mut v,mut i)=f.create();
    let data=vec![7u8;MAX_STAGED_BYTES+1];let(m,s)=signed(&data,1,MAX_CHUNK_BYTES);
    let session=v.begin_stream(&mut i,NAME,m,&s,data.as_slice()).unwrap();
    assert_eq!(session.chunk_count(),5);assert_eq!(session.receipt().total_bytes,data.len() as u64);
    assert_eq!(v.admit_chunk(&mut i,&session,4,b"\x07".as_slice()).unwrap().as_bytes(),b"\x07");
}
#[test]
fn corrupt_short_trailing_and_wrong_index_are_denied(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let session=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();
    assert!(matches!(v.admit_chunk(&mut i,&session,1,b"abcd".as_slice()),Err(Error::ChunkDigest{index:1})));
    assert!(matches!(v.admit_chunk(&mut i,&session,1,b"efg".as_slice()),Err(Error::Truncated{index:1})));
    assert!(matches!(v.admit_chunk(&mut i,&session,1,b"efghx".as_slice()),Err(Error::TrailingBytes)));
    assert!(matches!(v.admit_chunk(&mut i,&session,5,b"".as_slice()),Err(Error::ChunkIndex)));
}
#[test]
fn no_session_or_checkpoint_for_partial_or_forged_full_stream(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    assert!(v.begin_stream(&mut i,NAME,m.clone(),&s,&DATA[..16]).is_err());
    assert!(matches!(v.begin_stream(&mut i,NAME,m,&[0;64],DATA),Err(Error::InvalidSignature)));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
#[test]
fn preexisting_chunk_revocation_denies_setup(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    revoke(&mut i,Fingerprint::of(b"efgh"));
    assert!(matches!(v.begin_stream(&mut i,NAME,m,&s,DATA),Err(Error::RevokedContent)));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
#[test]
fn content_or_manifest_revocation_denies_any_new_chunk(){
    for manifest_only in [false,true] {
        let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
        let session=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();let receipt=session.receipt();
        revoke(&mut i,if manifest_only{receipt.checkpoint.manifest_digest}else{receipt.content_digest});
        assert!(matches!(v.admit_chunk(&mut i,&session,0,b"abcd".as_slice()),Err(Error::RevokedContent)));
    }
}
#[test]
fn revoked_chunk_is_denied_even_with_valid_hash(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let session=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();revoke(&mut i,Fingerprint::of(b"efgh"));
    assert!(matches!(v.admit_chunk(&mut i,&session,1,b"efgh".as_slice()),Err(Error::RevokedContent)));
    // Revocation of one chunk does not itself revoke all sibling chunks.
    assert!(v.admit_chunk(&mut i,&session,0,b"abcd".as_slice()).is_ok());
}
#[test]
fn newer_version_invalidates_old_session(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let old=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();let(m,s)=signed(b"new",2,4);
    v.begin_stream(&mut i,NAME,m,&s,b"new".as_slice()).unwrap();
    assert!(matches!(v.admit_chunk(&mut i,&old,0,b"abcd".as_slice()),Err(Error::StaleStage)));
}
#[test]
fn signer_revocation_and_rotation_deny_old_session(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let session=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();
    let state=v.inspect(NAME).unwrap();v.rotate(NAME,state,SigningKey::from_bytes(&[89;32]).verifying_key().to_bytes()).unwrap();
    assert!(matches!(v.admit_chunk(&mut i,&session,0,b"abcd".as_slice()),Err(Error::StaleStage)));
    v.revoke_signer(key()).unwrap();
    assert!(matches!(v.admit_chunk(&mut i,&session,0,b"abcd".as_slice()),Err(Error::RevokedSigner)));
}
#[test]
fn rollover_and_wrong_authority_deny_session(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let session=v.begin_stream(&mut i,NAME,m.clone(),&s,DATA).unwrap();
    let mut other=VersionAuthority::create(&f.p("other"),[90;32]).unwrap();other.register(NAME,key()).unwrap();
    assert!(matches!(other.admit_chunk(&mut i,&session,0,b"abcd".as_slice()),Err(Error::StaleStage)));
    let r=IndexRollover{store_id:ID,previous:i.head().unwrap(),new_id:[91;32]};
    let mut i=i.rollover_local(&r,&sign_index_rollover(&C,&r).unwrap(),&f.p("j2"),&f.p("a2"),[92;32]).unwrap();
    assert!(matches!(v.admit_chunk(&mut i,&session,0,b"abcd".as_slice()),Err(Error::StaleStage)));
    let fresh=v.begin_stream(&mut i,NAME,m,&s,DATA).unwrap();
    assert!(v.admit_chunk(&mut i,&fresh,0,b"abcd".as_slice()).is_ok());
}
struct RevokeWhileReading<'a>{data:&'a[u8],other:VersionAuthority,fired:bool}
impl Read for RevokeWhileReading<'_>{
    fn read(&mut self,out:&mut[u8])->io::Result<usize>{
        if !self.fired{self.other.revoke_signer(key()).unwrap();self.fired=true;}
        self.data.read(out)
    }
}
#[test]
fn publisher_revoked_during_full_read_is_denied_before_commit(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let other=VersionAuthority::open(&f.p("v"),AUTH).unwrap();
    let reader=RevokeWhileReading{data:DATA,other,fired:false};
    assert!(matches!(v.begin_stream(&mut i,NAME,m,&s,reader),Err(Error::RevokedSigner)));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
#[test]
fn halted_index_denies_setup_and_chunk_release(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1,4);
    let session=v.begin_stream(&mut i,NAME,m.clone(),&s,DATA).unwrap();
    let c=rusqlite::Connection::open(f.p("i")).unwrap();c.execute("UPDATE active SET halted=1",[]).unwrap();
    assert!(matches!(v.admit_chunk(&mut i,&session,0,b"abcd".as_slice()),Err(Error::Index(_))));
    assert!(matches!(v.begin_stream(&mut i,NAME,m,&s,DATA),Err(Error::Index(_))));
}
