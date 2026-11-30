use phidote::{durable::{AnchoredStore, DurableStore, Error, Head, Result, SqliteAnchor, TrustedAnchor}, Fingerprint, Outcome, Reason};
use std::{path::PathBuf, sync::atomic::{AtomicU64, Ordering}};
const KEY: [u8; 32] = [31; 32];
const ID: [u8; 32] = [42; 32];
static COUNT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("phidote-anchor-{}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(), COUNT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn journal(&self) -> PathBuf { self.0.join("journal.sqlite") }
    fn anchor(&self) -> PathBuf { self.0.join("anchor.sqlite") }
    fn create(&self) -> AnchoredStore<SqliteAnchor> { AnchoredStore::create_local(&self.journal(), &self.anchor(), KEY, ID).unwrap() }
    fn open(&self) -> Result<AnchoredStore<SqliteAnchor>> { AnchoredStore::open(&self.journal(), KEY, ID, SqliteAnchor::open(&self.anchor())?) }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

#[test]
fn anchored_revocation_survives_reopen() {
    let f = Fixture::new();
    let mut s = f.create();
    let d = Fingerprint::of(b"fixture");
    let h = s.head().unwrap();
    let h = s.quarantine(h, "source", b"fixture").unwrap();
    let h = s.approve(h, "source", d).unwrap();
    assert_eq!(s.evaluate("source", b"fixture", None).unwrap().outcome, Outcome::Admit);
    let h = s.revoke(h, d).unwrap();
    drop(s);
    let mut s = f.open().unwrap();
    assert_eq!(s.head().unwrap(), h);
    assert_eq!(s.evaluate("source", b"fixture", None).unwrap().reason, Reason::Revoked);
}
#[test]
fn restored_valid_old_journal_is_denied() {
    let f = Fixture::new();
    let mut s = f.create();
    let d = Fingerprint::of(b"fixture");
    let h = s.head().unwrap();
    let h = s.approve(h, "source", d).unwrap();
    drop(s);
    let old = f.0.join("old.sqlite");
    std::fs::copy(f.journal(), &old).unwrap();
    let mut s = f.open().unwrap();
    s.revoke(h, d).unwrap();
    drop(s);
    std::fs::copy(old, f.journal()).unwrap();
    assert!(matches!(f.open(), Err(Error::AnchorMismatch)));
}
#[test]
fn suffix_deletion_denies_existing_handle_and_reopen() {
    let f = Fixture::new();
    let mut s = f.create();
    let d = Fingerprint::of(b"fixture");
    let h = s.head().unwrap();
    let h = s.approve(h, "source", d).unwrap();
    s.revoke(h, d).unwrap();
    let c = rusqlite::Connection::open(f.journal()).unwrap();
    c.execute("DELETE FROM events WHERE seq=2", []).unwrap();
    assert!(matches!(s.evaluate("source", b"fixture", None), Err(Error::AnchorMismatch)));
    assert!(matches!(f.open(), Err(Error::AnchorMismatch)));
}
#[test]
fn missing_anchor_is_not_recreated() {
    let f = Fixture::new();
    drop(f.create());
    std::fs::remove_file(f.anchor()).unwrap();
    assert!(f.open().is_err());
    assert!(!f.anchor().exists());
}
#[test]
fn wrong_store_anchor_is_denied() {
    let f = Fixture::new();
    let g = Fixture::new();
    drop(f.create());
    drop(AnchoredStore::create_local(&g.journal(), &g.anchor(), KEY, [43;32]).unwrap());
    assert!(AnchoredStore::open(&f.journal(), KEY, ID, SqliteAnchor::open(&g.anchor()).unwrap()).is_err());
}
#[test]
fn stale_writer_cannot_advance_anchor() {
    let f = Fixture::new();
    let mut a = f.create();
    let mut b = f.open().unwrap();
    let h = a.head().unwrap();
    let next = a.quarantine(h, "source", b"fixture").unwrap();
    assert!(matches!(b.approve(h, "source", Fingerprint::of(b"fixture")), Err(Error::AnchorMismatch)));
    assert_eq!(b.head().unwrap(), next);
}
#[test]
fn unanchored_journal_advance_is_denied() {
    let f = Fixture::new();
    drop(f.create());
    let mut s = DurableStore::open(&f.journal(), KEY, ID).unwrap();
    let h = s.head().unwrap();
    s.approve(h, "source", Fingerprint::of(b"fixture")).unwrap();
    drop(s);
    assert!(matches!(f.open(), Err(Error::AnchorMismatch)));
}
#[test]
fn invalid_operation_does_not_advance_checkpoint() {
    let f = Fixture::new();
    let mut s = f.create();
    let h = s.head().unwrap();
    assert!(s.quarantine(h, "", b"fixture").is_err());
    assert_eq!(s.head().unwrap(), h);
    let d = Fingerprint::of(b"fixture");
    let h = s.revoke(h, d).unwrap();
    assert!(s.approve(h, "source", d).is_err());
    assert_eq!(s.head().unwrap(), h);
}

// Simulate authority commit followed by loss of acknowledgement. The journal
// transaction must roll back, but the advanced checkpoint must deny reads.
struct LostAck(SqliteAnchor);
impl TrustedAnchor for LostAck {
    fn load(&mut self, id: &[u8;32]) -> Result<Head> { self.0.load(id) }
    fn advance(&mut self, id: &[u8;32], expected: Head, next: Head) -> Result<()> {
        self.0.advance(id, expected, next)?;
        Err(Error::Invalid)
    }
}
#[test]
fn anchor_commit_without_journal_commit_locks_out() {
    let f = Fixture::new();
    let mut s = f.create();
    let h = s.head().unwrap();
    let h = s.approve(h, "source", Fingerprint::of(b"fixture")).unwrap();
    drop(s);
    let mut s = AnchoredStore::open(&f.journal(), KEY, ID, LostAck(SqliteAnchor::open(&f.anchor()).unwrap())).unwrap();
    assert!(s.revoke(h, Fingerprint::of(b"fixture")).is_err());
    assert!(matches!(s.evaluate("source", b"fixture", None), Err(Error::AnchorMismatch)));
    drop(s);
    assert!(matches!(f.open(), Err(Error::AnchorMismatch)));
}
struct Denied(SqliteAnchor);
impl TrustedAnchor for Denied {
    fn load(&mut self, id: &[u8;32]) -> Result<Head> { self.0.load(id) }
    fn advance(&mut self, _: &[u8;32], _: Head, _: Head) -> Result<()> { Err(Error::Invalid) }
}
#[test]
fn anchor_refusal_rolls_back_journal() {
    let f = Fixture::new();
    drop(f.create());
    let mut s = AnchoredStore::open(&f.journal(), KEY, ID, Denied(SqliteAnchor::open(&f.anchor()).unwrap())).unwrap();
    let h = s.head().unwrap();
    assert!(s.approve(h, "source", Fingerprint::of(b"fixture")).is_err());
    assert_eq!(s.head().unwrap(), h);
    assert_eq!(s.evaluate("source", b"fixture", None).unwrap().outcome, Outcome::Quarantine);
}
