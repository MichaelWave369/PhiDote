use phidote::{durable::{AnchoredStore, Command, DurableStore, Error, Head, Operation, OperatorKeys, OperatorStore, Result, Scope, SqliteAnchor, TrustedAnchor, sign_command}, Fingerprint, Outcome, Reason};
use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}};
const J: [u8;32] = [11;32];
const ID: [u8;32] = [12;32];
const Q: [u8;32] = [13;32];
const A: [u8;32] = [14;32];
const R: [u8;32] = [15;32];
const C: [u8;32] = [16;32];
static COUNT: AtomicU64 = AtomicU64::new(0);
fn keys() -> OperatorKeys { OperatorKeys::new(Q,A,R,C).unwrap() }
fn digest() -> Fingerprint { Fingerprint::of(b"fixture") }
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("phidote-op-{}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(), COUNT.fetch_add(1,Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap(); Self(p)
    }
    fn journal(&self) -> PathBuf { self.0.join("journal.sqlite") }
    fn anchor(&self) -> PathBuf { self.0.join("anchor.sqlite") }
    fn create(&self) -> OperatorStore<SqliteAnchor> {
        OperatorStore::attach(AnchoredStore::create_local(&self.journal(), &self.anchor(), J, ID).unwrap(), keys())
    }
    fn authority(&self) -> SqliteAnchor { SqliteAnchor::open(&self.anchor()).unwrap() }
    fn recover(&self, c: &Command<'_>, tag: &[u8;32]) -> Result<OperatorStore<SqliteAnchor>> {
        OperatorStore::recover(&self.journal(),J,ID,self.authority(),keys(),c,tag)
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
fn apply(previous: Head, operation: Operation<'_>) -> Command<'_> {
    Command { store_id: ID, previous, scope: Scope::Apply, operation }
}
fn approve(previous: Head) -> Command<'static> {
    apply(previous, Operation::Approve { source: "source", digest: digest() })
}
fn revoke(previous: Head) -> Command<'static> { apply(previous, Operation::Revoke { digest: digest() }) }

#[test]
fn role_separation_and_zero_keys() {
    assert!(OperatorKeys::new(Q,Q,R,C).is_err());
    assert!(OperatorKeys::new(Q,A,R,[0;32]).is_err());
}
#[test]
fn signed_workflow_preserves_existing_policy() {
    let f = Fixture::new(); let mut s = f.create();
    let q = apply(s.head().unwrap(), Operation::Quarantine { source:"source", bytes:b"fixture" });
    let h = s.submit(&q,&sign_command(&Q,&q).unwrap()).unwrap();
    let a = approve(h);
    let h = s.submit(&a,&sign_command(&A,&a).unwrap()).unwrap();
    assert_eq!(s.evaluate("source",b"fixture",None).unwrap().outcome,Outcome::Admit);
    let r = revoke(h);
    s.submit(&r,&sign_command(&R,&r).unwrap()).unwrap();
    assert_eq!(s.evaluate("source",b"fixture",None).unwrap().reason,Reason::Revoked);
}
#[test]
fn wrong_role_and_forged_tag_fail_without_mutation() {
    let f = Fixture::new(); let mut s = f.create();
    let h = s.head().unwrap(); let a = approve(h);
    for k in [Q,R,C] {
        assert!(matches!(s.submit(&a,&sign_command(&k,&a).unwrap()),Err(Error::Unauthorized)));
    }
    assert!(matches!(s.submit(&a,&[0;32]),Err(Error::Unauthorized)));
    assert_eq!(s.head().unwrap(),h);
}
#[test]
fn changed_source_digest_and_store_are_denied() {
    let f = Fixture::new(); let mut s = f.create(); let h = s.head().unwrap();
    let a = approve(h); let tag = sign_command(&A,&a).unwrap();
    let changed_source = apply(h,Operation::Approve{source:"alias",digest:digest()});
    let changed_digest = apply(h,Operation::Approve{source:"source",digest:Fingerprint::of(b"other")});
    let wrong_store = Command{store_id:[77;32],..a};
    for c in [changed_source,changed_digest,wrong_store] {
        assert!(matches!(s.submit(&c,&tag),Err(Error::Unauthorized)));
    }
    assert_eq!(s.head().unwrap(),h);
}
#[test]
fn changed_quarantine_payload_is_denied() {
    let f = Fixture::new(); let mut s = f.create(); let h = s.head().unwrap();
    let q = apply(h,Operation::Quarantine{source:"source",bytes:b"one"});
    let other = apply(h,Operation::Quarantine{source:"source",bytes:b"two"});
    assert!(matches!(s.submit(&other,&sign_command(&Q,&q).unwrap()),Err(Error::Unauthorized)));
    assert_eq!(s.head().unwrap(),h);
}
#[test]
fn command_replay_fails_after_restart() {
    let f = Fixture::new(); let mut s = f.create(); let a = approve(s.head().unwrap());
    let tag = sign_command(&A,&a).unwrap(); let next = s.submit(&a,&tag).unwrap(); drop(s);
    let mut s = OperatorStore::attach(AnchoredStore::open(&f.journal(),J,ID,f.authority()).unwrap(),keys());
    assert!(s.submit(&a,&tag).is_err());
    assert_eq!(s.head().unwrap(),next);
}
struct LostAck(SqliteAnchor);
impl TrustedAnchor for LostAck {
    fn load(&mut self,id:&[u8;32])->Result<Head>{self.0.load(id)}
    fn advance(&mut self,id:&[u8;32],old:Head,next:Head)->Result<()>{
        self.0.advance(id,old,next)?; Err(Error::Invalid)
    }
}
fn interrupted_revocation(f:&Fixture)->(Head,Head) {
    let mut s=f.create(); let a=approve(s.head().unwrap());
    let previous=s.submit(&a,&sign_command(&A,&a).unwrap()).unwrap(); drop(s);
    let mut s=OperatorStore::attach(AnchoredStore::open(&f.journal(),J,ID,LostAck(f.authority())).unwrap(),keys());
    let r=revoke(previous);
    assert!(s.submit(&r,&sign_command(&R,&r).unwrap()).is_err());
    assert!(s.evaluate("source",b"fixture",None).is_err()); drop(s);
    let target=f.authority().load(&ID).unwrap();
    (previous,target)
}
fn recovery(previous:Head,target:Head)->Command<'static>{
    Command{scope:Scope::Recover{target},..revoke(previous)}
}
#[test]
fn exact_anchored_revocation_can_be_recovered_without_anchor_reset() {
    let f=Fixture::new(); let (previous,target)=interrupted_revocation(&f);
    let c=recovery(previous,target); let tag=sign_command(&C,&c).unwrap();
    let mut s=f.recover(&c,&tag).unwrap();
    assert_eq!(s.head().unwrap(),target);
    assert_eq!(s.evaluate("source",b"fixture",None).unwrap().reason,Reason::Revoked);
    drop(s); assert_eq!(f.authority().load(&ID).unwrap(),target);
    assert!(f.recover(&c,&tag).is_err());
}
#[test]
fn recovery_role_cannot_be_replaced_by_normal_revoker() {
    let f=Fixture::new(); let (previous,target)=interrupted_revocation(&f);
    let c=recovery(previous,target);
    assert!(matches!(f.recover(&c,&sign_command(&R,&c).unwrap()),Err(Error::Unauthorized)));
    assert_eq!(DurableStore::open(&f.journal(),J,ID).unwrap().head().unwrap(),previous);
}
#[test]
fn signed_but_wrong_recovery_event_cannot_match_anchor() {
    let f=Fixture::new(); let (previous,target)=interrupted_revocation(&f);
    let c=Command{operation:Operation::Revoke{digest:Fingerprint::of(b"wrong")},..recovery(previous,target)};
    assert!(matches!(f.recover(&c,&sign_command(&C,&c).unwrap()),Err(Error::AnchorMismatch)));
    assert_eq!(DurableStore::open(&f.journal(),J,ID).unwrap().head().unwrap(),previous);
    assert_eq!(f.authority().load(&ID).unwrap(),target);
}
#[test]
fn recovery_cannot_advance_healthy_anchor_or_be_used_as_apply() {
    let f=Fixture::new(); let mut s=f.create(); let previous=s.head().unwrap();
    let target=Head{sequence:previous.sequence+1,tag:[99;32]};
    let c=recovery(previous,target); let tag=sign_command(&C,&c).unwrap();
    assert!(matches!(s.submit(&c,&tag),Err(Error::Unauthorized))); drop(s);
    assert!(f.recover(&c,&tag).is_err());
    assert_eq!(f.authority().load(&ID).unwrap(),previous);
}
