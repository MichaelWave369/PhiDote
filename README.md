# ΦDote | PhiDote

**Learn without surrendering integrity.**

An MIT-licensed, local-first defensive knowledge admission research engine from PHI369 Labs. Operation Antidote is the mission; PhiDote is the project.

## Mission 01: Admission Core

A small Rust library separates untrusted artifacts from explicit trusted policy. Default outcome is quarantine. Exact source plus SHA-256 approval can admit bytes; mismatched expected digests, revoked content, invalid source labels and oversize artifacts reject. Revocation covers all aliases of the same digest. Decisions expose reason codes and observed hashes without storing payloads.

Admission means only that the local policy permits the exact bytes. It does **not** certify truth, safety, origin, semantic correctness or absence of model backdoors.

```sh
cargo test --all-targets
cargo test --doc
```

No crawler, model training, network service, persistent memory writes, or production adapters. Tests use harmless synthetic fixtures. The trusted caller is responsible for authenticated approval and for actually enforcing the decision before any downstream use. Input is already in memory; ingestion must separately enforce streaming and allocation limits.

See [threat model](docs/THREAT_MODEL.md) and [nine-phase roadmap](docs/ROADMAP.md).

**Truth Above Slop. Evidence Above Assumption. Integrity Above Velocity.**

## Mission 02A: durable quarantine and authenticated journal

The optional host-controlled Rust API `phidote::durable::DurableStore` stores bounded quarantine bytes, approvals and revocations in a local SQLite journal. HMAC-SHA-256 receipts bind event sequence, predecessor, store ID and event content; explicit creation and existing-only reopen avoid accidental resets. Stale head tokens reject replay against the current history. Every read and write reconstructs and authenticates the journal in a transaction. See [Mission 02A contract](docs/DURABLE_QUARANTINE.md).

This is not production-ready: whole-store rollback and tail truncation require a separately trusted anchor; the host must authenticate operators, protect keys and enforce decisions. Payloads are plaintext. No automatic training or downstream memory writes.

## Mission 02B: independently anchored admission

`AnchoredStore` adds a trusted monotonic checkpoint authority. It checks journal identity and head before returning decisions, advances the checkpoint before committing mutations, and refuses mismatches, missing anchors and stale writes. A separate SQLite reference anchor is supplied; it is secure against journal rollback only when the anchor is independently protected. See [anchor contract](docs/TRUSTED_ANCHOR.md). Legacy DurableStore remains unanchored; no automatic migration or reconciliation.

## Mission 02C: authenticated operator boundary and exact recovery

`OperatorStore` verifies role-specific HMAC commands bound to the store, previous head, operation and payload. A distinct recovery role can reconstruct one missing event only when its computed journal receipt exactly matches the independently trusted checkpoint. No checkpoint reset, arbitrary recovery or automatic repair. See [operator and recovery contract](docs/OPERATOR_RECOVERY.md).

## Mission 02D1: revocation reserve and persistent denial

`GuardedStore` reserves 16 of 256 journal events for revocations and durably records a denial marker before attempting a current, authenticated revocation. Successful revocation clears that marker only after the anchored journal commit is verified; failure or interruption leaves guarded admission halted across restarts. The independent gate must be protected from rollback just like the anchor. Fresh provisioning only; no public unlock, migration, or rollover yet. See [guard contract](docs/PERSISTENT_DENIAL.md).

## Mission 02D2: authenticated generation rollover

A recovery-role command can stage a new journal and anchor, copy all distinct revoked fingerprints (including an exact pending revocation), drop old approvals, then atomically switch the independently protected gate to the new store ID. Old guarded handles are denied. Old files remain evidence. Capacity, missing pending evidence, or any mismatch refuses the transition. See [rollover contract](docs/ROLLOVER.md).

## Mission 02E: indexed revocation

The new opt-in IndexedStore uses an independent protected SQLite revocation index with up to 65,536 distinct fingerprints. Signed indexed revocations consume no journal events; authenticated rollover retains the index in place and starts an empty journal. The earlier GuardedStore remains unchanged. Fresh provisioning only: no legacy migration or automatic unlock. See [index contract](docs/REVOCATION_INDEX.md).

## Mission 03A: signed artifact manifests

`artifact::authenticate` checks an Ed25519 signature against a host-pinned public key, canonical manifest bytes, artifact identity and an optional externally trusted version/digest checkpoint. The resulting private verified-manifest type validates individual SHA-256 chunks or a complete bounded-memory stream, rejecting truncation, extra bytes and altered chunks. See [artifact contract](docs/ARTIFACT_INTEGRITY.md). No automatic checkpoint advancement, model loading or revocation-index integration yet.

## Mission 03B: durable artifact version authority

`VersionAuthority` is an independently protected SQLite policy store with explicit publisher registration, global signer revocation, compare-and-swap key rotation and transactional full-stream verification before checkpoint advancement. Versions and exact manifest/content digests persist across restart. See [authority contract](docs/VERSION_AUTHORITY.md). This is not a model execution permission or proof of semantic safety; storage rollback protection and privileged operator isolation are host prerequisites.

## Mission 03C1: bounded owned artifact staging

The trusted host can stage up to 16 MiB of privately owned artifact bytes using VersionAuthority and IndexedStore together. Stage checks signed geometry, complete bytes, live publisher/version and manifest/content revocations before advancing the checkpoint. Admission consumes the opaque stage, rechecks current policy and releases only those owned bytes. No filename-based trust or automatic execution. See [staging contract](docs/STAGED_ADMISSION.md).

## Mission 03C2: verified selective chunk streaming

`VersionAuthority::begin_stream` verifies a complete signed artifact with bounded memory, checks every chunk fingerprint plus manifest and content fingerprints against the live index, then commits the version and issues an opaque process-local session. `admit_chunk` verifies freshly read exact bytes and live policy for each requested chunk, releasing only private owned bytes. Supports the existing 256 GiB manifest geometry and 4 MiB chunk cap without retaining the complete artifact. See [streaming contract](docs/CHUNK_STREAMING.md). No file-backed immutable storage, model loading or recall of previously released bytes.

## Mission 04A: deterministic structured-claim checks

The new `semantic::Validator` checks bounded typed integer claims against host-configured reference facts and exact postfix rules. Reports distinguish consistency, inconsistency and uncertainty, and flag contradictory assertions in identical context/subject/property/unit scopes. Empty, conflicted or uncertain batches never pass. No arbitrary code execution, automatic admission, natural-language extraction or truth certification. See [semantic contract](docs/SEMANTIC_VALIDATION.md).

## Mission 04B: evidence-linked semantic receipts

`semantic::EvidenceValidator` requires exact source labels and content fingerprints for reference facts, commits the complete configured policy and ordered claims with canonical SHA-256 transcripts, records rule fingerprints and declared fact dependencies, and supports deterministic receipt replay. A bounded labeled corpus evaluator reports correct passes/holds, false passes/holds and invalid cases separately. These are synthetic policy outcomes, not calibrated truth estimates. See [receipt contract](docs/SEMANTIC_RECEIPTS.md).

## Mission 05A: declared source lineage and corroboration

`semantic::lineage::Lineage` validates a bounded source ancestry DAG and conservatively groups connected sources through ancestry, exact byte fingerprints and reviewed correlation domains. Unknown ancestry cannot count as independent support. A scoped assessment requires at least two reviewed nonconflicting groups, with any relevant contradiction or unresolved group holding for review. See [lineage contract](docs/SOURCE_LINEAGE.md). This is conditional on host-reviewed provenance, not automatic discovery or proof of truth.

## Mission 05B: lineage-bound semantic evidence

`semantic::corroboration::EvidenceBoundary` binds semantic receipts to the exact reviewed source graph, observations and corroboration threshold, requiring both semantic and lineage checks. Live replay checks all registered source fingerprints and receipt commitments against the current protected IndexedStore. Revoking a registered ancestor blocks its derived evidence snapshot; no silently discarded evidence. See [bound evidence contract](docs/BOUND_EVIDENCE.md). This is snapshot eligibility, not truth or a runtime lease.

## Mission 06A: offline behavioral regression accounting

`behavior::Suite` commits a bounded host-reviewed fixture suite, checks exact reply/abstention expectations and recorded boundary violations, counts missing/failed trials, and compares baseline and candidate under identical declared configuration. No regression can be offset by improvements. Both runs must pass all planned slots. See [behavior contract](docs/BEHAVIOR_REGRESSION.md). No model execution, automatic safety certification or admission.
