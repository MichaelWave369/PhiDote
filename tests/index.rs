use phidote::{durable::{AnchoredStore, Command, Error, IndexHead, IndexRevoke, IndexRollover, IndexedStore, Operation, OperatorKeys, OperatorStore, RevocationIndex, Scope, SqliteAnchor, MAX_EVENTS, MAX_INDEX_REVOKED, sign_command, sign_index_revoke, sign_index_rollover}, Fingerprint, Outcome, Reason};
use std::{path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
const J:[u8;32]=[51;32]; const ID:[u8;32]=[52;32]; const N:[u8;32]=[53;32]; const NEW:[u8;32]=[54;32];
const Q:[u8;32]=[55;32]; const A:[u8;32]=[56;32]; const R:[u8;32]=[57;32]; const C:[u8;32]=[58;32];
static COUNT:AtomicU64=AtomicU64::new(0);
fn keys()->OperatorKeys{OperatorKeys::new(Q,A,R,C).unwrap()}
fn digest()->Fingerprint{Fingerprint::of(b"fixture")}
struct F(PathBuf);
impl F {
    fn new()->Self{
        let p=std::env::temp_dir().join(format!("phidote-index-{}-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap(); Self(p)
    }
    fn p(&self,n:&str)->PathBuf{self.0.join(n)}
    fn create(&self)->IndexedStore<SqliteAnchor>{IndexedStore::create_local(&self.p("j"),&self.p("a"),&self.p("i"),J,ID,keys()).unwrap()}
    fn raw(&self)->AnchoredStore<SqliteAnchor>{AnchoredStore::open(&self.p("j"),J,ID,SqliteAnchor::open(&self.p("a")).unwrap()).unwrap()}
    fn open(&self)->phidote::durable::Result<IndexedStore<SqliteAnchor>>{IndexedStore::attach(OperatorStore::attach(self.raw(),keys()),RevocationIndex::open(&self.p("i"))?)}
}
impl Drop for F{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
fn approve(h:IndexHead)->Command<'static>{Command{store_id:ID,previous:h.journal,scope:Scope::Apply,operation:Operation::Approve{source:"s",digest:digest()}}}
fn revoke(h:IndexHead,digest:Fingerprint)->IndexRevoke{IndexRevoke{store_id:ID,previous:h,digest}}
fn plan(h:IndexHead)->IndexRollover{IndexRollover{store_id:ID,previous:h,new_id:NEW}}
#[test]
fn indexed_revocation_overrides_approval_after_restart(){
    let f=F::new(); let mut s=f.create(); let a=approve(s.head().unwrap());
    s.submit(&a,&sign_command(&A,&a).unwrap()).unwrap();
    assert_eq!(s.evaluate("s",b"fixture",None).unwrap().outcome,Outcome::Admit);
    let r=revoke(s.head().unwrap(),digest()); let next=s.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();
    assert_eq!(next.journal,r.previous.journal); drop(s);
    let mut s=f.open().unwrap();
    assert_eq!(s.head().unwrap(),next);
    for source in ["s","alias"]{assert_eq!(s.evaluate(source,b"fixture",None).unwrap().reason,Reason::Revoked);}
    let a=approve(next); assert!(s.submit(&a,&sign_command(&A,&a).unwrap()).is_err());
}
#[test]
fn forged_wrong_role_and_changed_request_do_not_mutate(){
    let f=F::new(); let mut s=f.create(); let h=s.head().unwrap(); let r=revoke(h,digest());
    for tag in [[0;32],sign_index_revoke(&A,&r).unwrap()]{assert!(matches!(s.revoke(&r,&tag),Err(Error::Unauthorized)));}
    let changed=IndexRevoke{digest:Fingerprint::of(b"other"),..r};
    assert!(matches!(s.revoke(&changed,&sign_index_revoke(&R,&r).unwrap()),Err(Error::Unauthorized)));
    assert_eq!(s.head().unwrap(),h);
}
#[test]
fn stale_requests_and_duplicate_digest_fail_across_handles(){
    let f=F::new(); let mut a=f.create(); let mut b=f.open().unwrap();
    let r=revoke(a.head().unwrap(),digest()); let tag=sign_index_revoke(&R,&r).unwrap();
    let next=a.revoke(&r,&tag).unwrap();
    assert!(matches!(b.revoke(&r,&tag),Err(Error::Stale)));
    let dup=revoke(next,digest());
    assert!(matches!(b.revoke(&dup,&sign_index_revoke(&R,&dup).unwrap()),Err(Error::Invalid)));
    assert_eq!(b.head().unwrap(),next);
}
#[test]
fn more_than_239_distinct_revocations_survive_empty_generation_rollover(){
    let f=F::new(); let mut old=f.create(); let mut h=old.head().unwrap();
    for i in 0u32..300 {let r=revoke(h,Fingerprint::of(&i.to_be_bytes())); h=old.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();}
    assert_eq!(h.journal.sequence,0); assert_eq!(h.revision,300);
    let mut second=f.open().unwrap(); let p=plan(h);
    let mut new=old.rollover_local(&p,&sign_index_rollover(&C,&p).unwrap(),&f.p("j2"),&f.p("a2"),N).unwrap();
    assert_eq!(new.head().unwrap().revision,300); assert_eq!(new.head().unwrap().journal.sequence,0);
    for i in [0u32,239,299] {assert_eq!(new.evaluate("alias",&i.to_be_bytes(),None).unwrap().reason,Reason::Revoked);}
    assert!(second.head().is_err()); assert!(f.open().is_err());
    drop(new);
    let mut new=IndexedStore::attach(OperatorStore::attach(AnchoredStore::open(&f.p("j2"),N,NEW,SqliteAnchor::open(&f.p("a2")).unwrap()).unwrap(),keys()),RevocationIndex::open(&f.p("i")).unwrap()).unwrap();
    assert_eq!(new.head().unwrap().revision,300);
}
#[test]
fn full_journal_does_not_prevent_indexed_revocation(){
    let f=F::new(); drop(f.create());
    // Trusted-only fixture to fill journal without a network or agent.
    let mut raw=f.raw(); let mut h=raw.head().unwrap();
    for _ in 0..MAX_EVENTS {h=raw.approve(h,"s",digest()).unwrap();}
    drop(raw); let mut s=f.open().unwrap();
    let r=revoke(s.head().unwrap(),digest());
    let n=s.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();
    assert_eq!(n.journal.sequence,MAX_EVENTS);
    assert_eq!(s.evaluate("s",b"fixture",None).unwrap().reason,Reason::Revoked);
}
#[test]
fn legacy_revoke_and_legacy_history_cannot_enter_indexed_mode(){
    let f=F::new(); let mut s=f.create(); let c=Command{operation:Operation::Revoke{digest:digest()},..approve(s.head().unwrap())};
    assert!(matches!(s.submit(&c,&sign_command(&R,&c).unwrap()),Err(Error::Unauthorized)));
    drop(s); let mut raw=f.raw(); let h=raw.head().unwrap(); raw.revoke(h,digest()).unwrap(); drop(raw);
    assert!(matches!(f.open(),Err(Error::Invalid)));
}
#[test]
fn missing_index_never_recreated(){
    let f=F::new(); drop(f.create()); std::fs::remove_file(f.p("i")).unwrap();
    assert!(f.open().is_err()); assert!(!f.p("i").exists());
}
#[test]
fn wrong_role_or_stale_rollover_does_not_stage(){
    let f=F::new(); let mut s=f.create(); let p=plan(s.head().unwrap());
    assert!(matches!(s.rollover_local(&p,&sign_index_rollover(&A,&p).unwrap(),&f.p("j2"),&f.p("a2"),N),Err(Error::Unauthorized)));
    let mut s=f.open().unwrap(); let r=revoke(s.head().unwrap(),digest()); s.revoke(&r,&sign_index_revoke(&R,&r).unwrap()).unwrap();
    assert!(matches!(s.rollover_local(&p,&sign_index_rollover(&C,&p).unwrap(),&f.p("j2"),&f.p("a2"),N),Err(Error::Stale)));
    assert!(!f.p("j2").exists()); assert_eq!(f.open().unwrap().head().unwrap().revision,1);
}
#[test]
fn index_capacity_persists_halt_instead_of_dropping_revocations(){
    let f=F::new(); drop(f.create());
    // Populate all slots directly in a trusted synthetic fixture transaction.
    let mut c=rusqlite::Connection::open(f.p("i")).unwrap();
    let tx=c.transaction().unwrap();
    tx.execute("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<?1) INSERT INTO revoked SELECT CAST(printf('%032d',x) AS BLOB),x FROM n",[MAX_INDEX_REVOKED as i64]).unwrap();
    tx.execute("UPDATE active SET revision=?1",[MAX_INDEX_REVOKED as i64]).unwrap(); tx.commit().unwrap(); drop(c);
    let mut s=f.open().unwrap(); let r=revoke(s.head().unwrap(),digest());
    assert!(matches!(s.revoke(&r,&sign_index_revoke(&R,&r).unwrap()),Err(Error::Capacity)));
    assert!(matches!(s.evaluate("s",b"fixture",None),Err(Error::Halted))); drop(s);
    assert!(matches!(f.open(),Err(Error::Halted)));
}
