# Mission 02C | Operator authentication and exact recovery

## Boundary
Provision four independent random 32-byte HMAC keys for quarantine, approval, revocation and recovery, distinct also from the journal key. The host retains the verifier keys and supplies narrow interfaces to signers/agents. The prototype rejects zero or duplicate role keys but cannot establish randomness, separation from the journal key, protected key storage, human identity, or key rotation. HMAC authenticates possession, not individual identity or nonrepudiation. No network service or key distribution is provided. Legacy Policy, DurableStore and AnchoredStore remain trusted-only APIs and can bypass this wrapper if exposed.

Commands use domain-separated, length-framed HMAC-SHA-256 over store ID, previous head, scope, recovery target (if any), event kind, source, digest and payload. Role selection is determined by operation/scope, not caller text. The head is a one-use state token after a successful commit, not a wall-clock expiration. A signed but unconsumed command can be used while its head remains current; secure signer transport and cancellation policy are host responsibilities. Command authentication is checked before mutation. Journal receipts authenticate the resulting event but do not preserve signer identity or the command tag.

## Recovery
If anchor advanced but journal commit failed, retain both stores, the exact event data and the trusted anchor. A recovery signer authorizes the original previous head, target and exact event. Under the journal write transaction, the normal event validator reconstructs history and stages the event; its computed next head must equal both the signed target and the independently loaded anchor. Only then commit the journal. Never advance, lower, recreate or overwrite the anchor during recovery. A healthy store, wrong event, wrong role, mismatched target, stale head or missing data cannot be repaired via this path. Recovery cannot fix multiple missing events, lost keys or a lost anchor. No automatic recovery or real data migration.

Failed revoke before anchor commit is still a failure requiring host denial; a snapshot decision must not be reused after revocation. Capacity rollover, an external persistent deny mechanism, key lifecycle, hardware/remote anchor qualification, audit of individual operator identities, dependency locking and physical crash qualification remain held. The original event must be retained securely by the host; no outbox is implemented.

## Tests
Ten benign integration tests exercise valid role workflow, key separation, forged tags, wrong role/store/source/digest/payload, replay across restart, exact recovery after simulated lost acknowledgement, wrong event, wrong recovery role and healthy-anchor refusal. Existing 30 tests remain.

Mission 02D1 adds a separate [guarded interlock](PERSISTENT_DENIAL.md). Exact journal recovery does not clear a pending denial marker. Guarded consumers must never use the legacy API as a fallback.
