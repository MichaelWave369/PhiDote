# Mission 02A | Durable quarantine and provenance

## Contract

Trusted host generates and securely stores a unique random 32-byte key and store ID. The same values must be supplied across restarts. Use explicit create once and open thereafter. Never recreate on error. Keep the database in a private directory. No raw keys or live content in test fixtures.

Every event is authenticated with HMAC-SHA-256 over a domain-separated, length-framed message including store ID, previous tag, sequence, kind, source label, digest and payload. The genesis receipt verifies the key and ID even for an empty journal. The database does not store the key. The head token is a compare-and-append token, not a credential. An immediate SQLite transaction serializes writers; stale tokens fail. Read transactions verify and replay the full journal. Any validation error must stop downstream admission. A trusted host must handle all errors, including capacity, as no permission to proceed.

Quarantine retains exact plaintext bytes; approval and revocation are metadata events. Approval may precede quarantine if explicitly supplied by a trusted caller. Revocation applies to all source aliases; data is retained for evidence, not automatically deleted. No implicit promotion or eviction. Per artifact cap 1 MiB; 8 MiB cumulative quarantine payload, 256 events per store, 512 bytes per source label. These are logical limits, not disk quota enforcement.

## Remaining gates

- An HMAC authenticates receipts relative to the host key, not external sources or human operators. Host authorization is required and is not implemented.
- Deleting a valid suffix or replacing the database with an old valid copy is not detected without a separately trusted last-head anchor. Replay denial is scoped to the current verified history; it does not defeat rollback. Do not treat this prototype as a complete durable revocation guarantee against malicious storage.
- SQLite transactions support ordinary restart recovery; abrupt power-loss and hostile database testing are not qualified. A database path must be controlled by the host, not an untrusted user; SQLite is not a parser sandbox.
- Keys and payloads are not encrypted or zeroized by this API. No network exposure, automatic training, real-store migration, or production adapters.
- Capacity fails closed, including revocation writes; the host must stop relying on a store whose revocation cannot be recorded. An authenticated rollover and persistent external denial mechanism are follow-up gates.
- No Cargo.lock yet; exact direct dependency versions do not lock transitive dependencies.

## Verification

Ten synthetic integration tests exercise restart, exact source scoping, digest-wide revocation, stale heads, wrong key/ID, create/open separation, payload/metadata tampering, sequence gaps, invalid inputs and capacity. Existing Mission 01 tests remain unchanged. No live poisoning or model training.

Mission 02B adds a separate [anchored interface](TRUSTED_ANCHOR.md); the above limitations continue to apply to unanchored DurableStore.
