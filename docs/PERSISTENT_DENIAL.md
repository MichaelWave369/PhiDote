# Mission 02D1 | Revocation capacity and persistent denial

## Contract
A trusted host provisions a fresh journal, anchor and denial gate with a unique store ID. The independently protected gate file must be shared by all guarded handles and must not be reset, replaced or rolled back. Existing stores are not automatically migrated. Only GuardedStore may be exposed to consumers. Privileged legacy APIs bypass the guard.

Non-revocation commands stop at 240 events, leaving 16 slots reserved for revocations. All guarded operations serialize on the gate SQLite write transaction. A current, valid, role-authenticated revocation first commits a persistent pending command tag, then attempts the anchored journal mutation. All other guarded operations see Halted while the marker exists. Successful mutation and verification of the new head permit clearing that exact marker. Failure, process interruption or uncertain acknowledgement leaves it set if its commit succeeded. A full journal still accepts a signed revocation *request* to establish the halt, but cannot append another event. A halt is global denial of evaluation, not a claim that the particular digest has been recorded as revoked.

The API deliberately has no unlock operation. If storage cannot commit the pending marker, it cannot guarantee persistence of the denial; the host must stop dependent consumers and not restart into admission until independently resolved. Missing, malformed, unavailable or wrong-ID gate errors also deny access. If both the anchor and gate can be rolled back by an attacker, the security claim does not hold. Snapshots/decisions already handed out cannot be withdrawn by this API. Host must not reuse stale decisions. SQLite is not a sandbox; logical quotas are not physical disk reservations.

## Held gates
Authenticated rollover to a new bounded journal while preserving revoked state, explicit authorized halt release, key lifecycle, safe migration, independently protected storage qualification, crash/power-loss evidence and dependency lockfile. No direct file editing for recovery in deployment. No production integration.

## Tests
Ten new synthetic tests cover successful revoke/restart, reserved capacity, full-journal persistent halt, wrong-role/forged and stale requests, missing/wrong gate, authority refusal with another live handle, interrupted intent and no overwrite. The two capacity tests use trusted-only synthetic setup to populate the journal. Existing tests remain.

Mission 02D2 adds [authenticated rollover](ROLLOVER.md), not a general unlock. The original pending request must be supplied and verified; the old store remains archived.
