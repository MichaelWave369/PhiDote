//! Role-scoped authenticated commands and exact single-event recovery.
use super::*;

/// Separate symmetric keys for each role. Provision with independent random
/// bytes in the trusted host; this is not public-key identity or nonrepudiation.
pub struct OperatorKeys {
    quarantine: [u8; 32],
    approve: [u8; 32],
    revoke: [u8; 32],
    recover: [u8; 32],
}
impl OperatorKeys {
    pub fn new(quarantine: [u8; 32], approve: [u8; 32], revoke: [u8; 32], recover: [u8; 32]) -> Result<Self> {
        let keys = [quarantine, approve, revoke, recover];
        for (i, key) in keys.iter().enumerate() {
            if *key == [0; 32] || keys[..i].contains(key) { return Err(Error::Invalid); }
        }
        Ok(Self { quarantine, approve, revoke, recover })
    }

    fn key(&self, command: &Command<'_>) -> &[u8; 32] {
        match command.scope {
            Scope::Recover { .. } => &self.recover,
            Scope::Apply => match command.operation {
                Operation::Quarantine { .. } => &self.quarantine,
                Operation::Approve { .. } => &self.approve,
                Operation::Revoke { .. } => &self.revoke,
            }
        }
    }

    fn verify(&self, command: &Command<'_>, tag: &[u8; 32]) -> Result<()> {
        command_mac(self.key(command), command)?.verify_slice(tag).map_err(|_| Error::Unauthorized)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Apply,
    Recover { target: Head },
}

#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Quarantine { source: &'a str, bytes: &'a [u8] },
    Approve { source: &'a str, digest: Fingerprint },
    Revoke { digest: Fingerprint },
}

impl<'a> Operation<'a> {
    fn event(self) -> Result<Event<'a>> {
        match self {
            Self::Quarantine { source, bytes } => {
                if !valid_source(source) || bytes.len() > MAX_ARTIFACT_BYTES { return Err(Error::Invalid); }
                Ok(Event { kind: Kind::Quarantine, source, digest: Fingerprint::of(bytes), payload: bytes })
            }
            Self::Approve { source, digest } => {
                if !valid_source(source) { return Err(Error::Invalid); }
                Ok(Event { kind: Kind::Approve, source, digest, payload: &[] })
            }
            Self::Revoke { digest } => Ok(Event { kind: Kind::Revoke, source: "", digest, payload: &[] }),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Command<'a> {
    pub store_id: [u8; 32],
    pub previous: Head,
    pub scope: Scope,
    pub operation: Operation<'a>,
}

fn command_mac(key: &[u8; 32], command: &Command<'_>) -> Result<HmacSha256> {
    if command.previous.sequence > MAX_EVENTS
        || (command.previous.sequence == MAX_EVENTS
            && !(command.scope == Scope::Apply && matches!(command.operation, Operation::Revoke { .. }))) {
        return Err(Error::Invalid);
    }
    let event = command.operation.event()?;
    let mut m = mac(key);
    m.update(b"PhiDote/operator-command/v1");
    m.update(&command.store_id);
    m.update(&command.previous.sequence.to_be_bytes());
    m.update(&command.previous.tag);
    match command.scope {
        Scope::Apply => m.update(&[0]),
        Scope::Recover { target } => {
            if target.sequence != command.previous.sequence + 1 { return Err(Error::Invalid); }
            m.update(&[1]);
            m.update(&target.sequence.to_be_bytes());
            m.update(&target.tag);
        }
    }
    m.update(&[event.kind as u8]);
    m.update(&(event.source.len() as u64).to_be_bytes());
    m.update(event.source.as_bytes());
    m.update(&event.digest.0);
    m.update(&(event.payload.len() as u64).to_be_bytes());
    m.update(event.payload);
    Ok(m)
}

/// For a trusted signer holding only its designated role key.
pub fn sign_command(key: &[u8; 32], command: &Command<'_>) -> Result<[u8; 32]> {
    if *key == [0; 32] { return Err(Error::Invalid); }
    Ok(command_mac(key, command)?.finalize().into_bytes().into())
}

/// Host boundary: agents get only narrow command submission and read access,
/// never the journal, anchor or verifier keys. Legacy APIs remain available to
/// trusted callers; they are not covered by this authorization boundary.
pub struct OperatorStore<A: TrustedAnchor> {
    store: AnchoredStore<A>,
    keys: OperatorKeys,
}
impl<A: TrustedAnchor> OperatorStore<A> {
    pub fn attach(store: AnchoredStore<A>, keys: OperatorKeys) -> Self {
        Self { store, keys }
    }

    pub fn head(&mut self) -> Result<Head> { self.store.head() }
    pub fn evaluate(&mut self, source: &str, bytes: &[u8], expected: Option<Fingerprint>) -> Result<Decision> {
        self.store.evaluate(source, bytes, expected)
    }
    pub fn submit(&mut self, command: &Command<'_>, tag: &[u8; 32]) -> Result<Head> {
        if command.store_id != self.store.journal.id || command.scope != Scope::Apply {
            return Err(Error::Unauthorized);
        }
        self.keys.verify(command, tag)?;
        self.store.append(command.previous, command.operation.event()?)
    }

    /// Explicitly reconstruct exactly one missing event already committed by
    /// the anchor. Never changes the anchor or accepts an arbitrary new head.
    /// Requires the original event data and a separate recovery-role signature.
    pub fn recover(
        path: &Path, journal_key: [u8; 32], id: [u8; 32], mut anchor: A,
        keys: OperatorKeys, command: &Command<'_>, tag: &[u8; 32],
    ) -> Result<Self> {
        let Scope::Recover { target } = command.scope else { return Err(Error::Unauthorized); };
        if command.store_id != id { return Err(Error::Unauthorized); }
        keys.verify(command, tag)?;
        let mut journal = DurableStore::open(path, journal_key, id)?;
        let event = command.operation.event()?;
        journal.append_with(command.previous, event, |_, next| {
            if next != target || anchor.load(&id)? != target {
                return Err(Error::AnchorMismatch);
            }
            Ok(())
        })?;
        Ok(Self::attach(AnchoredStore::attach(journal, anchor)?, keys))
    }
}

mod guard;
pub use guard::{DenialGate, GuardedStore, REVOCATION_RESERVE, RolloverPlan, sign_rollover, MAX_GENERATIONS};

mod index;
pub use index::{IndexedStore, RevocationIndex, IndexHead, IndexRevoke, IndexRollover, sign_index_revoke, sign_index_rollover, MAX_INDEX_REVOKED};
