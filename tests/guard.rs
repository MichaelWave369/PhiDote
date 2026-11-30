use phidote::{durable::{AnchoredStore, Command, DenialGate, Error, GuardedStore, Head, Operation, OperatorKeys, OperatorStore, Result, Scope, SqliteAnchor, TrustedAnchor, MAX_EVENTS, REVOCATION_RESERVE, sign_command}, Fingerprint, Outcome, Reason};
use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}};
const J: [u8;32] = [21;32];
const ID: [u8;32] = [22;32];
const Q: [u8;32] = [23;32];
const A: [u8;32] = [24;32];
const R: [u8;32] = [25;32];
const C: [u8;32] = [26;32];
static COUNT: AtomicU64 = AtomicU64::new(0);
fn keys() -> OperatorKeys { OperatorKeys::new(Q,A,R,C).unwrap() }
fn d() -> Fingerprint { Fingerprint::of(b"fixture") }
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("phidote-guard-{}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(), COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap(); Self(p)
    }
    fn journal(&self) -> PathBuf { self.0.join("journal.sqlite") }
    fn anchor(&self) -> PathBuf { self.0.join("anchor.sqlite") }
    fn gate(&self) -> PathBuf { self.0.join("gate.sqlite") }
    fn create(&self) -> GuardedStore<SqliteAnchor> {
        GuardedStore::create_local(&self.journal(), &self.anchor(), &self.gate(), J, ID, keys()).unwrap()
    }
    fn raw(&self) -> AnchoredStore<SqliteAnchor> {
        AnchoredStore::open(&self.journal(),J,ID,SqliteAnchor::open(&self.anchor()).unwrap()).unwrap()
    }
    fn open(&self) -> Result<GuardedStore<SqliteAnchor>> {
        GuardedStore::attach(OperatorStore::attach(self.raw(),keys()),DenialGate::open(&self.gate())?)
    }
    fn seed(&self, count:u64) -> Head {
        // Trusted-only synthetic setup. Never bypass the guard in deployment.
        drop(self.create());
        let mut s=self.raw(); let h=s.head().unwrap();
        let mut h=s.approve(h,"source",d()).unwrap();
        for _ in 1..count { h=s.revoke(h,Fingerprint::of(b"other")).unwrap(); }
        h
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _=std::fs::remove_dir_all(&self.0); } }
fn approve(previous:Head)->Command<'static>{Command{store_id:ID,previous,scope:Scope::Apply,operation:Operation::Approve{source:"source",digest:d()}}}
fn revoke(previous:Head)->Command<'static>{Command{operation:Operation::Revoke{digest:d()},..approve(previous)}}

#[test]
fn normal_revoke_clears_marker_and_survives_restart() {
    let f=Fixture::new(); let mut s=f.create();
    let a=approve(s.head().unwrap()); let h=s.submit(&a,&sign_command(&A,&a).unwrap()).unwrap();
    let r=revoke(h); let next=s.submit(&r,&sign_command(&R,&r).unwrap()).unwrap();
    drop(s); let mut s=f.open().unwrap();
    assert_eq!(s.head().unwrap(),next);
    assert_eq!(s.evaluate("source",b"fixture",None).unwrap().reason,Reason::Revoked);
}
#[test]
fn reserve_blocks_approval_and_quarantine_but_allows_revocation() {
    let f=Fixture::new(); let h=f.seed(MAX_EVENTS-REVOCATION_RESERVE);
    let mut s=f.open().unwrap(); let a=approve(h);
    assert!(matches!(s.submit(&a,&sign_command(&A,&a).unwrap()),Err(Error::Capacity)));
    let q=Command{operation:Operation::Quarantine{source:"source",bytes:b"new"},..a};
    assert!(matches!(s.submit(&q,&sign_command(&Q,&q).unwrap()),Err(Error::Capacity)));
    assert_eq!(s.head().unwrap(),h);
    let r=revoke(h); s.submit(&r,&sign_command(&R,&r).unwrap()).unwrap();
    assert_eq!(s.evaluate("source",b"fixture",None).unwrap().reason,Reason::Revoked);
}
#[test]
fn completely_full_journal_persists_denial() {
    let f=Fixture::new(); let h=f.seed(MAX_EVENTS); let mut s=f.open().unwrap();
    assert_eq!(s.evaluate("source",b"fixture",None).unwrap().outcome,Outcome::Admit);
    let r=revoke(h); let tag=sign_command(&R,&r).unwrap();
    assert!(matches!(s.submit(&r,&tag),Err(Error::Capacity)));
    assert!(matches!(s.evaluate("source",b"fixture",None),Err(Error::Halted)));
    drop(s); assert!(matches!(f.open(),Err(Error::Halted)));
}
#[test]
fn forged_and_wrong_role_revoke_cannot_halt() {
    let f=Fixture::new(); let mut s=f.create(); let h=s.head().unwrap(); let r=revoke(h);
    for tag in [[0;32],sign_command(&A,&r).unwrap()] {
        assert!(matches!(s.submit(&r,&tag),Err(Error::Unauthorized)));
    }
    assert_eq!(s.head().unwrap(),h);
}
#[test]
fn stale_revoke_cannot_halt() {
    let f=Fixture::new(); let mut s=f.create(); let h=s.head().unwrap(); let r=revoke(h);
    let a=approve(h); let next=s.submit(&a,&sign_command(&A,&a).unwrap()).unwrap();
    assert!(matches!(s.submit(&r,&sign_command(&R,&r).unwrap()),Err(Error::Stale)));
    assert_eq!(s.head().unwrap(),next);
}
#[test]
fn missing_gate_is_not_recreated() {
    let f=Fixture::new(); drop(f.create()); std::fs::remove_file(f.gate()).unwrap();
    assert!(f.open().is_err()); assert!(!f.gate().exists());
}
#[test]
fn wrong_store_gate_is_denied() {
    let f=Fixture::new(); let g=Fixture::new(); drop(f.create());
    let gate=DenialGate::create(&g.gate(),&[33;32]).unwrap();
    assert!(GuardedStore::attach(OperatorStore::attach(f.raw(),keys()),gate).is_err());
}
struct Refuse(SqliteAnchor);
impl TrustedAnchor for Refuse {
    fn load(&mut self,id:&[u8;32])->Result<Head>{self.0.load(id)}
    fn advance(&mut self,_:&[u8;32],_:Head,_:Head)->Result<()>{Err(Error::Invalid)}
}
#[test]
fn anchor_failure_halts_other_handles_and_restart() {
    let f=Fixture::new(); let mut a=f.create(); let h=a.head().unwrap();
    let store=AnchoredStore::open(&f.journal(),J,ID,Refuse(SqliteAnchor::open(&f.anchor()).unwrap())).unwrap();
    let mut b=GuardedStore::attach(OperatorStore::attach(store,keys()),DenialGate::open(&f.gate()).unwrap()).unwrap();
    let r=revoke(h); assert!(b.submit(&r,&sign_command(&R,&r).unwrap()).is_err());
    assert!(matches!(a.head(),Err(Error::Halted))); drop(a); drop(b);
    assert!(matches!(f.open(),Err(Error::Halted)));
}
#[test]
fn interrupted_pending_marker_denies_all_guarded_actions() {
    let f=Fixture::new(); let mut s=f.create(); let h=s.head().unwrap();
    // Simulate loss of process after the intent commit, before journal write.
    let r=revoke(h); let tag=sign_command(&R,&r).unwrap();
    let c=rusqlite::Connection::open(f.gate()).unwrap();
    c.execute("UPDATE denial SET pending=?1", [&tag[..]]).unwrap();
    let a=approve(h);
    assert!(matches!(s.submit(&a,&sign_command(&A,&a).unwrap()),Err(Error::Halted)));
    assert!(matches!(s.submit(&r,&tag),Err(Error::Halted)));
    assert!(matches!(s.evaluate("source",b"fixture",None),Err(Error::Halted)));
    drop(s); assert!(matches!(f.open(),Err(Error::Halted)));
}
#[test]
fn gate_creation_never_overwrites_existing_marker() {
    let f=Fixture::new(); drop(f.create());
    let c=rusqlite::Connection::open(f.gate()).unwrap();
    c.execute("UPDATE denial SET pending=?1", [&[99u8;32][..]]).unwrap();
    assert!(DenialGate::create(&f.gate(),&ID).is_err());
    assert!(matches!(f.open(),Err(Error::Halted)));
}
