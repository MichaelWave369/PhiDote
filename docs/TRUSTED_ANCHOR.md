# Mission 02B | Trusted checkpoint boundary

## Threat model and API
The journal attacker may restore a valid old SQLite copy, delete a valid suffix or replace the journal with another authenticated history. The host, HMAC key and independently maintained anchor are trusted. The anchor must provide durable monotonic compare-and-swap, including across crashes; store IDs are unique and never reused. A separate SQLite reference backend is provided for a host that can independently protect it. Two files on the same attacker-controlled volume do not establish separate trust domains. No hardware-backed or remote authority is qualified.

Fresh stores only: create_local provisions journal and checkpoint explicitly. Existing stores require both files; never recreate an anchor or adopt the journal's current head as a trusted checkpoint. No migration from Mission 02A is implemented. The caller may implement TrustedAnchor for an independently managed service. Restrict write access to both the authority and the journal; do not expose unanchored DurableStore or Policy to production consumers.

## Transaction ordering
1. Reconstruct and verify the journal in a SQLite transaction.
2. Verify expected head and validate mutation; stage the journal event.
3. Atomically advance the external anchor from old head to next head.
4. Commit the journal transaction. Return success only after both commits.
Reads verify both heads in the same journal read snapshot. Missing, unavailable or mismatched anchors deny evaluation. An anchor advance may commit even if its caller receives an error; in that case the journal rolls back and subsequent anchored reads fail. Anchor-first ordering prevents a journal rollback from reviving an approval after an anchor-committed revocation. Before anchor commit a failed revocation is not durable; host must stop relying on that store when revocation fails.

No automatic reconciliation: crash between commits can cause availability loss. Do not reset, truncate, or blindly repair either file. Recovery, storage rollover, operator auth, protected keys, physical power-loss qualification and authenticated migrations remain open. Concurrent decisions are snapshot-scoped; consuming a decision after subsequent revocation is a host-level TOCTOU risk. No encryption. No dependency lockfile yet.

## Synthetic acceptance
Ten tests cover restart, old-copy restoration, suffix deletion on a live handle, missing/wrong anchor, stale writers, unanchored mutation, invalid operations, injected acknowledgement loss after authority commit and authority refusal before commit. Acknowledgement loss is a controlled fault simulation, not physical power-loss testing.

Mission 02C adds explicit [exact single-event recovery](OPERATOR_RECOVERY.md) under a separate recovery role. No automatic reconciliation or anchor reset is introduced.
