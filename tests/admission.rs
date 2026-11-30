use phidote::{Fingerprint, Outcome, Policy, Reason, MAX_ARTIFACT_BYTES, MAX_SOURCE_BYTES};

const DATA: &[u8] = b"synthetic evidence fixture";
const SOURCE: &str = "fixture:original";

#[test]
fn sha256_known_vector() {
    assert_eq!(Fingerprint::of(b"abc").hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[test]
fn default_quarantines() {
    assert_eq!(Policy::default().evaluate(SOURCE, DATA, None).outcome, Outcome::Quarantine);
}

#[test]
fn self_declared_hash_cannot_admit() {
    let result = Policy::default().evaluate(SOURCE, DATA, Some(Fingerprint::of(DATA)));
    assert_eq!(result.reason, Reason::MissingApproval);
}

#[test]
fn explicit_approval_admits_exact_artifact() {
    let mut policy = Policy::default();
    let digest = Fingerprint::of(DATA);
    assert!(policy.approve(SOURCE, digest));
    let result = policy.evaluate(SOURCE, DATA, Some(digest));
    assert_eq!(result.outcome, Outcome::Admit);
    assert_eq!(result.observed, Some(digest));
}

#[test]
fn source_alias_does_not_inherit_approval() {
    let mut policy = Policy::default();
    policy.approve(SOURCE, Fingerprint::of(DATA));
    assert_eq!(policy.evaluate("fixture:other", DATA, None).outcome, Outcome::Quarantine);
}

#[test]
fn changed_bytes_without_expected_digest_quarantine() {
    let mut policy = Policy::default();
    policy.approve(SOURCE, Fingerprint::of(DATA));
    assert_eq!(policy.evaluate(SOURCE, b"changed", None).outcome, Outcome::Quarantine);
}

#[test]
fn changed_bytes_with_expected_digest_reject() {
    let result = Policy::default().evaluate(SOURCE, b"changed", Some(Fingerprint::of(DATA)));
    assert_eq!(result.reason, Reason::DigestMismatch);
    assert_eq!(result.outcome, Outcome::Reject);
}

#[test]
fn revocation_overrides_all_approvals_and_cannot_be_reapproved() {
    let mut policy = Policy::default();
    let digest = Fingerprint::of(DATA);
    policy.approve(SOURCE, digest);
    policy.approve("fixture:alias", digest);
    policy.revoke(digest);
    assert!(!policy.approve(SOURCE, digest));
    for source in [SOURCE, "fixture:alias", "fixture:new"] {
        assert_eq!(policy.evaluate(source, DATA, None).reason, Reason::Revoked);
    }
}

#[test]
fn invalid_and_oversized_sources_reject() {
    let mut policy = Policy::default();
    let oversized = "x".repeat(MAX_SOURCE_BYTES + 1);
    for source in ["", " fixture", "fixture\nother", oversized.as_str()] {
        assert!(!policy.approve(source, Fingerprint::of(DATA)));
        let result = policy.evaluate(source, DATA, None);
        assert_eq!(result.reason, Reason::InvalidSource);
        assert_eq!(result.observed, None);
    }
}

#[test]
fn artifact_size_boundary() {
    let policy = Policy::default();
    let bytes = vec![0; MAX_ARTIFACT_BYTES + 1];
    assert_eq!(policy.evaluate(SOURCE, &bytes[..MAX_ARTIFACT_BYTES], None).outcome, Outcome::Quarantine);
    let result = policy.evaluate(SOURCE, &bytes, None);
    assert_eq!(result.reason, Reason::Oversized);
    assert_eq!(result.observed, None);
}
