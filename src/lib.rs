//! PhiDote Mission 01: explicit, fail-closed admission of bounded artifacts.
//! A matching hash proves byte integrity, not correctness or authenticity.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub const MAX_ARTIFACT_BYTES: usize = 1024 * 1024;
pub const MAX_SOURCE_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub fn hex(self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join("")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Admit,
    Quarantine,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    ApprovedExactArtifact,
    MissingApproval,
    InvalidSource,
    Oversized,
    DigestMismatch,
    Revoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub outcome: Outcome,
    pub reason: Reason,
    pub observed: Option<Fingerprint>,
}

fn valid_source(source: &str) -> bool {
    !source.is_empty()
        && source.len() <= MAX_SOURCE_BYTES
        && source.trim() == source
        && !source.chars().any(char::is_control)
}

fn decision(outcome: Outcome, reason: Reason, observed: Option<Fingerprint>) -> Decision {
    Decision { outcome, reason, observed }
}

/// Owned by a trusted caller; never populate approvals from untrusted input.
/// This is an in-memory prototype, not an authorization or durable audit service.
#[derive(Default)]
pub struct Policy {
    approvals: HashSet<(String, Fingerprint)>,
    revoked: HashSet<Fingerprint>,
}

impl Policy {
    pub fn approve(&mut self, source: &str, digest: Fingerprint) -> bool {
        if !valid_source(source) || self.revoked.contains(&digest) {
            return false;
        }
        self.approvals.insert((source.to_owned(), digest));
        true
    }

    /// Revocation applies to all source aliases for these exact bytes.
    pub fn revoke(&mut self, digest: Fingerprint) {
        self.revoked.insert(digest);
        self.approvals.retain(|(_, approved)| *approved != digest);
    }

    /// External metadata is not authoritative. Only exact trusted approvals admit.
    /// Supply a trusted expected digest if one exists; a caller-supplied digest
    /// alone cannot cause admission.
    pub fn evaluate(&self, source: &str, bytes: &[u8], expected: Option<Fingerprint>) -> Decision {
        if !valid_source(source) {
            return decision(Outcome::Reject, Reason::InvalidSource, None);
        }
        if bytes.len() > MAX_ARTIFACT_BYTES {
            return decision(Outcome::Reject, Reason::Oversized, None);
        }
        let observed = Fingerprint::of(bytes);
        if self.revoked.contains(&observed) {
            return decision(Outcome::Reject, Reason::Revoked, Some(observed));
        }
        if expected.is_some_and(|digest| digest != observed) {
            return decision(Outcome::Reject, Reason::DigestMismatch, Some(observed));
        }
        if self.approvals.contains(&(source.to_owned(), observed)) {
            return decision(Outcome::Admit, Reason::ApprovedExactArtifact, Some(observed));
        }
        decision(Outcome::Quarantine, Reason::MissingApproval, Some(observed))
    }
}

pub mod durable;

pub mod artifact;

pub mod semantic;

pub mod behavior;
