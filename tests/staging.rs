use ed25519_dalek::{Signer,SigningKey};
use phidote::{artifact::{Error,Manifest,VersionAuthority,MAX_STAGED_BYTES},durable::{IndexRevoke,IndexRollover,IndexedStore,OperatorKeys,SqliteAnchor,sign_index_revoke,sign_index_rollover},Fingerprint};
use std::{io::{self,Read},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
const ID:[u8;32]=[61;32];const AUTH:[u8;32]=[62;32];const J:[u8;32]=[63;32];
const Q:[u8;32]=[64;32];const A:[u8;32]=[65;32];const R:[u8;32]=[66;32];const C:[u8;32]=[67;32];
const NAME:&str="model.fixture";const DATA:&[u8]=b"immutable fixture";
static COUNT:AtomicU64=AtomicU64::new(0);
fn signer()->SigningKey{SigningKey::from_bytes(&[68;32])}
fn key()->[u8;32]{signer().verifying_key().to_bytes()}
fn signed(data:&[u8],version:u64)->(Manifest,[u8;64]){
    let m=Manifest{artifact_id:NAME.into(),version,total_bytes:data.len() as u64,chunk_bytes:4,chunks:data.chunks(4).map(Fingerprint::of).collect()};
    let s=signer().sign(&m.signing_bytes().unwrap()).to_bytes();(m,s)
}
struct F(PathBuf);
impl F{
    fn new()->Self{
        let p=std::env::temp_dir().join(format!("phidote-stage-{}-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();Self(p)
    }
    fn p(&self,n:&str)->PathBuf{self.0.join(n)}
    fn create(&self)->(VersionAuthority,IndexedStore<SqliteAnchor>){
        let mut v=VersionAuthority::create(&self.p("authority"),AUTH).unwrap();v.register(NAME,key()).unwrap();
        let i=IndexedStore::create_local(&self.p("j"),&self.p("a"),&self.p("i"),J,ID,OperatorKeys::new(Q,A,R,C).unwrap()).unwrap();
        (v,i)
    }
}
impl Drop for F{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn revoke(i:&mut IndexedStore<SqliteAnchor>,digest:Fingerprint){
    let r=IndexRevoke{store_id:ID,previous:i.head().unwrap(),digest};
    i.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();
}
#[test]
fn exact_owned_bytes_survive_source_file_replacement(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let path=f.p("source");std::fs::write(&path,DATA).unwrap();
    let stage=v.stage(&mut i,NAME,m,&s,std::fs::File::open(&path).unwrap()).unwrap();
    std::fs::write(&path,b"replacement").unwrap();
    let receipt=stage.receipt();let admitted=v.admit(&mut i,stage).unwrap();
    assert_eq!(admitted.as_bytes(),DATA);assert_eq!(admitted.receipt(),receipt);
    assert_eq!(admitted.into_bytes().as_ref(),DATA);
}
#[test]
fn content_revoked_before_stage_never_advances_checkpoint(){
    let f=F::new();let(mut v,mut i)=f.create();revoke(&mut i,Fingerprint::of(DATA));let(m,s)=signed(DATA,1);
    assert!(matches!(v.stage(&mut i,NAME,m,&s,DATA),Err(Error::RevokedContent)));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
#[test]
fn manifest_revoked_before_stage_is_denied(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    revoke(&mut i,Fingerprint::of(&m.signing_bytes().unwrap()));
    assert!(matches!(v.stage(&mut i,NAME,m,&s,DATA),Err(Error::RevokedContent)));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
#[test]
fn content_revoked_after_stage_prevents_release(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let staged=v.stage(&mut i,NAME,m,&s,DATA).unwrap();revoke(&mut i,Fingerprint::of(DATA));
    assert!(matches!(v.admit(&mut i,staged),Err(Error::RevokedContent)));
}
#[test]
fn manifest_revoked_after_stage_prevents_release(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let staged=v.stage(&mut i,NAME,m,&s,DATA).unwrap();revoke(&mut i,staged.receipt().checkpoint.manifest_digest);
    assert!(matches!(v.admit(&mut i,staged),Err(Error::RevokedContent)));
}
#[test]
fn signer_revocation_and_rotation_invalidate_old_candidate(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let a=v.stage(&mut i,NAME,m.clone(),&s,DATA).unwrap();
    let b=v.stage(&mut i,NAME,m,&s,DATA).unwrap();
    v.revoke_signer(key()).unwrap();
    assert!(matches!(v.admit(&mut i,a),Err(Error::RevokedSigner)));
    let old=v.inspect(NAME).unwrap();let new=SigningKey::from_bytes(&[69;32]).verifying_key().to_bytes();
    v.rotate(NAME,old,new).unwrap();
    assert!(matches!(v.admit(&mut i,b),Err(Error::InvalidSignature)));
}
#[test]
fn newer_checkpoint_invalidates_old_candidate(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let old=v.stage(&mut i,NAME,m,&s,DATA).unwrap();
    let(m,s)=signed(b"new",2);let new=v.stage(&mut i,NAME,m,&s,b"new".as_slice()).unwrap();
    assert!(matches!(v.admit(&mut i,old),Err(Error::StaleStage)));
    assert_eq!(v.admit(&mut i,new).unwrap().as_bytes(),b"new");
}
#[test]
fn generation_rollover_requires_fresh_stage(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let old=v.stage(&mut i,NAME,m.clone(),&s,DATA).unwrap();
    let r=IndexRollover{store_id:ID,previous:i.head().unwrap(),new_id:[70;32]};
    let mut i=i.rollover_local(&r,&sign_index_rollover(&C,&r).unwrap(),&f.p("j2"),&f.p("a2"),[71;32]).unwrap();
    assert!(matches!(v.admit(&mut i,old),Err(Error::StaleStage)));
    let fresh=v.stage(&mut i,NAME,m,&s,DATA).unwrap();
    assert_eq!(v.admit(&mut i,fresh).unwrap().as_bytes(),DATA);
}
#[test]
fn candidate_cannot_cross_authorities(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let stage=v.stage(&mut i,NAME,m,&s,DATA).unwrap();
    let mut other=VersionAuthority::create(&f.p("other"),[72;32]).unwrap();other.register(NAME,key()).unwrap();
    assert!(matches!(other.admit(&mut i,stage),Err(Error::StaleStage)));
}
#[test]
fn failed_streams_do_not_advance(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    assert!(v.stage(&mut i,NAME,m.clone(),&s,&DATA[..DATA.len()-1]).is_err());
    let mut extra=DATA.to_vec();extra.push(0);
    assert!(matches!(v.stage(&mut i,NAME,m.clone(),&s,extra.as_slice()),Err(Error::TrailingBytes)));
    let mut wrong=DATA.to_vec();wrong[0]^=1;
    assert!(matches!(v.stage(&mut i,NAME,m,&s,wrong.as_slice()),Err(Error::ChunkDigest{..})));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
struct NeverRead;
impl Read for NeverRead{fn read(&mut self,_:&mut[u8])->io::Result<usize>{panic!("reader must not be called")}}
#[test]
fn staging_cap_and_forged_signature_fail_before_read(){
    let f=F::new();let(mut v,mut i)=f.create();
    let m=Manifest{artifact_id:NAME.into(),version:1,total_bytes:MAX_STAGED_BYTES as u64+1,chunk_bytes:4*1024*1024,chunks:vec![Fingerprint::of(b"x");5]};
    assert!(matches!(v.stage(&mut i,NAME,m,&[0;64],NeverRead),Err(Error::StagingCapacity)));
    let(m,_)=signed(DATA,1);
    assert!(matches!(v.stage(&mut i,NAME,m,&[0;64],NeverRead),Err(Error::InvalidSignature)));
    assert_eq!(v.inspect(NAME).unwrap().checkpoint,None);
}
#[test]
fn halted_index_denies_staging_and_admission(){
    let f=F::new();let(mut v,mut i)=f.create();let(m,s)=signed(DATA,1);
    let stage=v.stage(&mut i,NAME,m.clone(),&s,DATA).unwrap();
    // Trusted synthetic fixture simulates a persisted emergency halt.
    let c=rusqlite::Connection::open(f.p("i")).unwrap();c.execute("UPDATE active SET halted=1",[]).unwrap();
    assert!(matches!(v.stage(&mut i,NAME,m,&s,DATA),Err(Error::Index(_))));
    assert!(matches!(v.admit(&mut i,stage),Err(Error::Index(_))));
}
