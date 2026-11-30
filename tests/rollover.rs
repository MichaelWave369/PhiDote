use phidote::{durable::{AnchoredStore, Command, DenialGate, Error, GuardedStore, Head, Operation, OperatorKeys, OperatorStore, Result, RolloverPlan, Scope, SqliteAnchor, MAX_EVENTS, REVOCATION_RESERVE, sign_command, sign_rollover}, Fingerprint, Outcome, Reason};
use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}};
const J: [u8;32]=[31;32]; const N: [u8;32]=[32;32]; const ID: [u8;32]=[33;32]; const NEW: [u8;32]=[34;32];
const Q: [u8;32]=[35;32]; const A: [u8;32]=[36;32]; const R: [u8;32]=[37;32]; const C: [u8;32]=[38;32];
static COUNT: AtomicU64=AtomicU64::new(0);
fn keys()->OperatorKeys { OperatorKeys::new(Q,A,R,C).unwrap() }
fn d()->Fingerprint { Fingerprint::of(b"revoked") }
fn p()->Fingerprint { Fingerprint::of(b"approved") }
struct F(PathBuf);
impl F {
    fn new()->Self {
        let path=std::env::temp_dir().join(format!("phidote-roll-{}-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&path).unwrap(); Self(path)
    }
    fn path(&self,n:&str)->PathBuf { self.0.join(n) }
    fn create(&self)->GuardedStore<SqliteAnchor> { GuardedStore::create_local(&self.path("j"),&self.path("a"),&self.path("g"),J,ID,keys()).unwrap() }
    fn raw(&self)->OperatorStore<SqliteAnchor> { OperatorStore::attach(AnchoredStore::open(&self.path("j"),J,ID,SqliteAnchor::open(&self.path("a")).unwrap()).unwrap(),keys()) }
    fn old(&self)->Result<GuardedStore<SqliteAnchor>> { GuardedStore::attach(self.raw(),DenialGate::open(&self.path("g"))?) }
    fn roll(&self,plan:&RolloverPlan,tag:&[u8;32],pending:Option<(&Command<'_>,&[u8;32])>)->Result<GuardedStore<SqliteAnchor>> {
        GuardedStore::rollover_local(self.raw(),DenialGate::open(&self.path("g"))?,plan,tag,pending,&self.path("j2"),&self.path("a2"),N)
    }
}
impl Drop for F { fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);} }
fn command(h:Head,operation:Operation<'_>)->Command<'_> {Command{store_id:ID,previous:h,scope:Scope::Apply,operation}}
fn plan(h:Head)->RolloverPlan {RolloverPlan{old_id:ID,old_head:h,new_id:NEW,pending_tag:None}}
fn setup(f:&F)->(GuardedStore<SqliteAnchor>,Head) {
    let mut s=f.create(); let a=command(s.head().unwrap(),Operation::Approve{source:"s",digest:p()});
    let h=s.submit(&a,&sign_command(&A,&a).unwrap()).unwrap();
    let r=command(h,Operation::Revoke{digest:d()});
    let h=s.submit(&r,&sign_command(&R,&r).unwrap()).unwrap();
    (s,h)
}

#[test]
fn carries_revocations_drops_approvals_retires_live_handles_and_reopens() {
    let f=F::new(); let (mut old,h)=setup(&f); let pl=plan(h);
    let mut new=f.roll(&pl,&sign_rollover(&C,&pl).unwrap(),None).unwrap();
    assert_eq!(new.evaluate("alias",b"revoked",None).unwrap().reason,Reason::Revoked);
    assert_eq!(new.evaluate("s",b"approved",None).unwrap().outcome,Outcome::Quarantine);
    assert!(old.head().is_err()); assert!(f.old().is_err());
    let nh=new.head().unwrap(); drop(new);
    let mut new=GuardedStore::attach(OperatorStore::attach(AnchoredStore::open(&f.path("j2"),N,NEW,SqliteAnchor::open(&f.path("a2")).unwrap()).unwrap(),keys()),DenialGate::open(&f.path("g")).unwrap()).unwrap();
    assert_eq!(new.head().unwrap(),nh);
    assert_eq!(new.evaluate("s",b"revoked",None).unwrap().reason,Reason::Revoked);
    assert!(f.path("j").exists() && f.path("a").exists());
}

#[test]
fn wrong_role_and_modified_plan_do_not_stage() {
    let f=F::new(); let (mut old,h)=setup(&f); let pl=plan(h);
    assert!(matches!(f.roll(&pl,&sign_rollover(&A,&pl).unwrap(),None),Err(Error::Unauthorized)));
    let changed=RolloverPlan{new_id:[99;32],..pl};
    assert!(matches!(f.roll(&changed,&sign_rollover(&C,&pl).unwrap(),None),Err(Error::Unauthorized)));
    assert!(!f.path("j2").exists()); assert_eq!(old.head().unwrap(),h);
}

#[test]
fn stale_plan_cannot_switch() {
    let f=F::new(); let mut old=f.create(); let pl=plan(old.head().unwrap());
    let r=command(pl.old_head,Operation::Revoke{digest:d()});
    let h=old.submit(&r,&sign_command(&R,&r).unwrap()).unwrap();
    assert!(matches!(f.roll(&pl,&sign_rollover(&C,&pl).unwrap(),None),Err(Error::Stale)));
    assert_eq!(old.head().unwrap(),h);
}

#[test]
fn failed_staging_does_not_retire_old_generation() {
    let f=F::new(); let (mut old,h)=setup(&f); let pl=plan(h);
    std::fs::write(f.path("a2"),b"existing").unwrap();
    assert!(f.roll(&pl,&sign_rollover(&C,&pl).unwrap(),None).is_err());
    assert_eq!(old.head().unwrap(),h);
    assert_eq!(std::fs::read(f.path("a2")).unwrap(),b"existing");
}

#[test]
fn full_journal_pending_revocation_is_carried_forward() {
    let f=F::new(); drop(f.create());
    // Trusted fixture seeds repeated revokes to exhaust events without
    // exhausting the number of distinct fingerprints.
    let mut raw=AnchoredStore::open(&f.path("j"),J,ID,SqliteAnchor::open(&f.path("a")).unwrap()).unwrap();
    let h=raw.head().unwrap(); let mut h=raw.approve(h,"s",p()).unwrap();
    for _ in 1..MAX_EVENTS { h=raw.revoke(h,d()).unwrap(); } drop(raw);
    let mut old=f.old().unwrap(); let r=command(h,Operation::Revoke{digest:p()});
    let rt=sign_command(&R,&r).unwrap();
    assert!(matches!(old.submit(&r,&rt),Err(Error::Capacity)));
    assert!(matches!(old.head(),Err(Error::Halted)));
    let pl=RolloverPlan{pending_tag:Some(rt),..plan(h)};
    let auth=sign_rollover(&C,&pl).unwrap();
    assert!(matches!(f.roll(&pl,&auth,None),Err(Error::Unauthorized)));
    let wrong=command(h,Operation::Revoke{digest:d()});
    assert!(f.roll(&pl,&auth,Some((&wrong,&rt))).is_err());
    let mut new=f.roll(&pl,&auth,Some((&r,&rt))).unwrap();
    assert_eq!(new.evaluate("s",b"approved",None).unwrap().reason,Reason::Revoked);
    assert_eq!(new.evaluate("alias",b"revoked",None).unwrap().reason,Reason::Revoked);
    assert!(old.head().is_err());
}

#[test]
fn excess_distinct_revocations_refuse_rollover_without_dropping_any() {
    let f=F::new(); drop(f.create());
    let mut raw=AnchoredStore::open(&f.path("j"),J,ID,SqliteAnchor::open(&f.path("a")).unwrap()).unwrap();
    let mut h=raw.head().unwrap();
    for i in 0..MAX_EVENTS-REVOCATION_RESERVE {h=raw.revoke(h,Fingerprint::of(&i.to_be_bytes())).unwrap();}
    drop(raw);
    let pl=plan(h);
    assert!(matches!(f.roll(&pl,&sign_rollover(&C,&pl).unwrap(),None),Err(Error::Capacity)));
    assert!(!f.path("j2").exists()); assert_eq!(f.old().unwrap().head().unwrap(),h);
}

#[test]
fn retired_generation_id_cannot_be_reused() {
    let f=F::new(); let (_old,h)=setup(&f); let pl=plan(h);
    let mut new=f.roll(&pl,&sign_rollover(&C,&pl).unwrap(),None).unwrap();
    let nh=new.head().unwrap(); drop(new);
    let raw=OperatorStore::attach(AnchoredStore::open(&f.path("j2"),N,NEW,SqliteAnchor::open(&f.path("a2")).unwrap()).unwrap(),keys());
    let back=RolloverPlan{old_id:NEW,old_head:nh,new_id:ID,pending_tag:None};
    assert!(matches!(GuardedStore::rollover_local(raw,DenialGate::open(&f.path("g")).unwrap(),&back,&sign_rollover(&C,&back).unwrap(),None,&f.path("j3"),&f.path("a3"),[88;32]),Err(Error::Invalid)));
    assert!(!f.path("j3").exists());
}

#[test]
fn committed_pending_revocation_can_be_carried_without_reapplying() {
    let f=F::new(); let mut old=f.create(); let prev=old.head().unwrap();
    let r=command(prev,Operation::Revoke{digest:d()}); let rt=sign_command(&R,&r).unwrap();
    let h=old.submit(&r,&rt).unwrap(); drop(old);
    // Simulate interruption after journal+anchor commit but before marker clear.
    let c=rusqlite::Connection::open(f.path("g")).unwrap();
    c.execute("UPDATE denial SET pending=?1",[&rt[..]]).unwrap(); drop(c);
    let pl=RolloverPlan{pending_tag:Some(rt),..plan(h)};
    let mut new=f.roll(&pl,&sign_rollover(&C,&pl).unwrap(),Some((&r,&rt))).unwrap();
    assert_eq!(new.evaluate("s",b"revoked",None).unwrap().reason,Reason::Revoked);
}
