use phidote::{durable::{DurableStore, Error, MAX_EVENTS, MAX_QUARANTINE_BYTES}, Fingerprint, Outcome, Reason, MAX_ARTIFACT_BYTES};
use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}};

const KEY: [u8; 32] = [17; 32];
const ID: [u8; 32] = [29; 32];
static COUNT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("phidote-{}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(), COUNT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> PathBuf { self.0.join("journal.sqlite") }
    fn create(&self) -> DurableStore { DurableStore::create(&self.path(), KEY, ID).unwrap() }
    fn open(&self) -> DurableStore { DurableStore::open(&self.path(), KEY, ID).unwrap() }
}
impl Drop for Fixture {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}

#[test]
fn quarantine_and_approval_survive_restart() {
    let f = Fixture::new();
    let data = b"benign fixture";
    let mut s = f.create();
    let h = s.head().unwrap();
    let h = s.quarantine(h, "source", data).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(s.head().unwrap(), h);
    assert_eq!(s.evaluate("source", data, None).unwrap().outcome, Outcome::Quarantine);
    let h = s.approve(h, "source", Fingerprint::of(data)).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(s.head().unwrap(), h);
    assert_eq!(s.evaluate("source", data, None).unwrap().outcome, Outcome::Admit);
    assert_eq!(s.evaluate("alias", data, None).unwrap().outcome, Outcome::Quarantine);
    let c = rusqlite::Connection::open(f.path()).unwrap();
    let payload: Vec<u8> = c.query_row("SELECT payload FROM events WHERE seq=1", [], |r| r.get(0)).unwrap();
    assert_eq!(payload.as_slice(), data);
}
#[test]
fn revocation_survives_restart_and_blocks_reapproval() {
    let f = Fixture::new();
    let mut s = f.create();
    let d = Fingerprint::of(b"fixture");
    let h = s.head().unwrap();
    let h = s.approve(h, "source", d).unwrap();
    let h = s.approve(h, "alias", d).unwrap();
    let h = s.revoke(h, d).unwrap();
    drop(s);
    let mut s = f.open();
    assert_eq!(s.evaluate("alias", b"fixture", None).unwrap().reason, Reason::Revoked);
    assert!(s.approve(h, "source", d).is_err());
    assert_eq!(s.head().unwrap(), h);
}
#[test]
fn stale_replay_and_concurrent_writer_are_rejected() {
    let f = Fixture::new();
    let mut a = f.create();
    let mut b = f.open();
    let h = a.head().unwrap();
    let next = a.quarantine(h, "source", b"one").unwrap();
    assert!(matches!(b.approve(h, "source", Fingerprint::of(b"one")), Err(Error::Stale)));
    assert_eq!(b.head().unwrap(), next);
    assert!(matches!(a.quarantine(h, "source", b"one"), Err(Error::Stale)));
}
#[test]
fn wrong_key_and_store_id_fail_even_when_empty() {
    let f = Fixture::new();
    drop(f.create());
    assert!(DurableStore::open(&f.path(), [19; 32], ID).is_err());
    assert!(DurableStore::open(&f.path(), KEY, [21; 32]).is_err());
}
#[test]
fn missing_store_never_implicitly_created_and_existing_never_overwritten() {
    let f = Fixture::new();
    assert!(DurableStore::open(&f.path(), KEY, ID).is_err());
    assert!(!f.path().exists());
    let mut s = f.create();
    let head = s.head().unwrap();
    assert!(DurableStore::create(&f.path(), KEY, ID).is_err());
    assert_eq!(s.head().unwrap(), head);
}
#[test]
fn modified_payload_blocks_evaluation_and_open() {
    let f = Fixture::new();
    let mut s = f.create();
    let h = s.head().unwrap();
    s.quarantine(h, "source", b"one").unwrap();
    let c = rusqlite::Connection::open(f.path()).unwrap();
    c.execute("UPDATE events SET payload=?1 WHERE seq=1", [&b"two"[..]]).unwrap();
    assert!(s.evaluate("source", b"one", None).is_err());
    drop(s);
    assert!(DurableStore::open(&f.path(), KEY, ID).is_err());
}
#[test]
fn modified_approval_or_gap_is_rejected() {
    let f = Fixture::new();
    let mut s = f.create();
    let h = s.head().unwrap();
    let h = s.approve(h, "source", Fingerprint::of(b"one")).unwrap();
    s.revoke(h, Fingerprint::of(b"two")).unwrap();
    drop(s);
    let c = rusqlite::Connection::open(f.path()).unwrap();
    c.execute("UPDATE events SET source='forged' WHERE seq=1", []).unwrap();
    assert!(DurableStore::open(&f.path(), KEY, ID).is_err());
    c.execute("DELETE FROM events WHERE seq=1", []).unwrap();
    assert!(DurableStore::open(&f.path(), KEY, ID).is_err());
}
#[test]
fn invalid_inputs_and_non_quarantine_never_append() {
    let f = Fixture::new();
    let mut s = f.create();
    let h = s.head().unwrap();
    assert!(matches!(s.quarantine(h, "", b"one"), Err(Error::Invalid)));
    assert!(matches!(s.quarantine(h, "source", &vec![0; MAX_ARTIFACT_BYTES+1]), Err(Error::Invalid)));
    let h = s.approve(h, "source", Fingerprint::of(b"one")).unwrap();
    assert!(matches!(s.quarantine(h, "source", b"one"), Err(Error::NotQuarantined)));
    assert_eq!(s.head().unwrap(), h);
}
#[test]
fn quarantine_byte_budget_is_enforced_without_state_change() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut h = s.head().unwrap();
    let data = vec![1; MAX_ARTIFACT_BYTES];
    for _ in 0..MAX_QUARANTINE_BYTES / MAX_ARTIFACT_BYTES {
        h = s.quarantine(h, "source", &data).unwrap();
    }
    assert!(matches!(s.quarantine(h, "source", b"x"), Err(Error::Capacity)));
    assert_eq!(s.head().unwrap(), h);
}
#[test]
fn event_budget_is_enforced_without_silent_eviction() {
    let f = Fixture::new();
    let mut s = f.create();
    let mut h = s.head().unwrap();
    for _ in 0..MAX_EVENTS {
        h = s.revoke(h, Fingerprint::of(b"fixture")).unwrap();
    }
    assert!(matches!(s.revoke(h, Fingerprint::of(b"other")), Err(Error::Capacity)));
    drop(s);
    let mut s = f.open();
    assert_eq!(s.head().unwrap(), h);
    assert_eq!(s.evaluate("source", b"fixture", None).unwrap().reason, Reason::Revoked);
}
