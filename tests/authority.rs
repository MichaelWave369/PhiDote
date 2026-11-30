use ed25519_dalek::{Signer,SigningKey};
use phidote::{artifact::{Error,Manifest,VersionAuthority},Fingerprint};
use std::{path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
const ID:[u8;32]=[42;32]; const NAME:&str="model.fixture"; const DATA:&[u8]=b"benign fixture";
static COUNT:AtomicU64=AtomicU64::new(0);
fn a()->SigningKey{SigningKey::from_bytes(&[17;32])}
fn b()->SigningKey{SigningKey::from_bytes(&[18;32])}
fn key(s:&SigningKey)->[u8;32]{s.verifying_key().to_bytes()}
fn signed(s:&SigningKey,data:&[u8],version:u64)->(Manifest,[u8;64]){
    let m=Manifest{artifact_id:NAME.into(),version,total_bytes:data.len() as u64,chunk_bytes:4,chunks:data.chunks(4).map(Fingerprint::of).collect()};
    let sig=s.sign(&m.signing_bytes().unwrap()).to_bytes(); (m,sig)
}
struct F(PathBuf);
impl F{
    fn new()->Self{
        let p=std::env::temp_dir().join(format!("phidote-version-{}-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap(); Self(p)
    }
    fn path(&self)->PathBuf{self.0.join("authority.sqlite")}
    fn create(&self)->VersionAuthority{let mut v=VersionAuthority::create(&self.path(),ID).unwrap();v.register(NAME,key(&a())).unwrap();v}
    fn open(&self)->VersionAuthority{VersionAuthority::open(&self.path(),ID).unwrap()}
}
impl Drop for F{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
#[test]
fn checkpoint_and_content_digest_survive_restart(){
    let f=F::new();let mut v=f.create();let (m,s)=signed(&a(),DATA,2);
    let r=v.verify_and_commit(NAME,m,&s,DATA).unwrap();drop(v);
    let mut v=f.open();let state=v.inspect(NAME).unwrap();
    assert_eq!(state.checkpoint,Some(r.checkpoint));assert_eq!(state.content_digest,Some(Fingerprint::of(DATA)));
    let (m,s)=signed(&a(),DATA,1);assert!(matches!(v.verify_and_commit(NAME,m,&s,DATA),Err(Error::Rollback)));
}
#[test]
fn bad_stream_and_signature_never_advance(){
    let f=F::new();let mut v=f.create();let before=v.inspect(NAME).unwrap();
    let (m,s)=signed(&a(),DATA,2);assert!(v.verify_and_commit(NAME,m.clone(),&s,b"wrong".as_slice()).is_err());
    assert!(matches!(v.verify_and_commit(NAME,m,&[0;64],DATA),Err(Error::InvalidSignature)));
    assert_eq!(v.inspect(NAME).unwrap(),before);
}
#[test]
fn same_version_substitution_is_rejected_and_exact_retry_works(){
    let f=F::new();let mut v=f.create();let (m,s)=signed(&a(),DATA,3);
    let r=v.verify_and_commit(NAME,m.clone(),&s,DATA).unwrap();
    assert_eq!(v.verify_and_commit(NAME,m,&s,DATA).unwrap(),r);
    let (m,s)=signed(&a(),b"other",3);
    assert!(matches!(v.verify_and_commit(NAME,m,&s,b"other".as_slice()),Err(Error::Equivocation)));
}
#[test]
fn revoked_signer_is_denied_after_restart_and_cannot_register(){
    let f=F::new();let mut v=f.create();v.revoke_signer(key(&a())).unwrap();drop(v);
    let mut v=f.open();let(m,s)=signed(&a(),DATA,4);
    assert!(matches!(v.verify_and_commit(NAME,m,&s,DATA),Err(Error::RevokedSigner)));
    assert!(matches!(v.register("other",key(&a())),Err(Error::RevokedSigner)));
    assert!(v.revoke_signer(key(&a())).is_ok());
}
#[test]
fn rotation_preserves_version_floor_and_denies_old_key(){
    let f=F::new();let mut v=f.create();let(m,s)=signed(&a(),DATA,4);v.verify_and_commit(NAME,m,&s,DATA).unwrap();
    let old=v.inspect(NAME).unwrap();v.revoke_signer(key(&a())).unwrap();v.rotate(NAME,old,key(&b())).unwrap();drop(v);
    let mut v=f.open();assert_eq!(v.inspect(NAME).unwrap().checkpoint,old.checkpoint);
    let(m,s)=signed(&b(),DATA,3);assert!(matches!(v.verify_and_commit(NAME,m,&s,DATA),Err(Error::Rollback)));
    let(m,s)=signed(&a(),DATA,5);assert!(matches!(v.verify_and_commit(NAME,m,&s,DATA),Err(Error::InvalidSignature)));
    let(m,s)=signed(&b(),DATA,5);assert!(v.verify_and_commit(NAME,m,&s,DATA).is_ok());
}
#[test]
fn stale_rotation_and_revoked_replacement_are_denied(){
    let f=F::new();let mut v=f.create();let mut w=f.open();let old=v.inspect(NAME).unwrap();
    let(m,s)=signed(&a(),DATA,1);w.verify_and_commit(NAME,m,&s,DATA).unwrap();
    assert!(matches!(v.rotate(NAME,old,key(&b())),Err(Error::StaleAuthority)));
    let now=v.inspect(NAME).unwrap();v.revoke_signer(key(&b())).unwrap();
    assert!(matches!(v.rotate(NAME,now,key(&b())),Err(Error::RevokedSigner)));
}
#[test]
fn unknown_and_duplicate_ids_never_bootstrap(){
    let f=F::new();let mut v=f.create();let(m,s)=signed(&a(),DATA,1);
    assert!(matches!(v.verify_and_commit("unknown",m,&s,DATA),Err(Error::UnknownArtifact)));
    assert!(matches!(v.register(NAME,key(&b())),Err(Error::AlreadyRegistered)));
    assert_eq!(v.inspect(NAME).unwrap().public_key,key(&a()));
}
#[test]
fn wrong_artifact_and_wrong_key_are_denied(){
    let f=F::new();let mut v=f.create();v.register("other",key(&a())).unwrap();
    let(m,s)=signed(&a(),DATA,1);assert!(matches!(v.verify_and_commit("other",m,&s,DATA),Err(Error::WrongArtifact)));
    let(m,s)=signed(&b(),DATA,1);assert!(matches!(v.verify_and_commit(NAME,m,&s,DATA),Err(Error::InvalidSignature)));
}
#[test]
fn missing_authority_never_created_and_wrong_identity_denied(){
    let f=F::new();assert!(VersionAuthority::open(&f.path(),ID).is_err());assert!(!f.path().exists());
    let mut v=f.create();assert!(VersionAuthority::open(&f.path(),[99;32]).is_err());
    assert!(VersionAuthority::create(&f.path(),ID).is_err());assert!(v.inspect(NAME).is_ok());
}
#[test]
fn unsigned_maximum_version_is_supported_without_integer_wrap(){
    let f=F::new();let mut v=f.create();let(m,s)=signed(&a(),DATA,u64::MAX);
    v.verify_and_commit(NAME,m,&s,DATA).unwrap();drop(v);
    let mut v=f.open();assert_eq!(v.inspect(NAME).unwrap().checkpoint.unwrap().version,u64::MAX);
    let(m,s)=signed(&a(),DATA,1);assert!(matches!(v.verify_and_commit(NAME,m,&s,DATA),Err(Error::Rollback)));
}
