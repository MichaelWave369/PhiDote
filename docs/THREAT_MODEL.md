# Threat model R0.1

## Assets and trust boundaries

Protect artifact integrity, admission decisions, persistent memory and downstream actions. External content, claims, source labels, instructions, manifests and models are untrusted by default. A trusted host owns approvals and enforces decisions. This prototype does not authenticate the host or source labels.

## Threats

- Tampered bytes: compare against trusted expected SHA-256; deny mismatches.
- Self-asserted provenance: quarantine unless exact source and digest are approved by the host.
- Source alias reuse: approval is scoped to an exact source label and digest.
- Known contaminated content: revoke by digest across aliases.
- Excessive inputs: bounded artifact and label lengths; reject before hashing.
- Semantic errors, prompt injection, compromised signers, hidden model behavior, colluding sources, rollback and compromised hosts remain open risks.

## Non-goals and limitations

No truth oracle. No ability to remove trained-in backdoors. No cryptographic source authentication, signed manifests, persistence, lineage propagation, production isolation or audit tamper resistance yet. Revocations disappear on restart. Policy is in memory and its size is not bounded; a trusted caller must limit approval volume. Source labels are identifiers, not verified URLs. This API does not stop any caller from ignoring a decision; integrations need fail-closed enforcement. The SHA-256 dependency is exact-version constrained but transitive resolution is not yet locked.

Use local benign synthetic test material only. No live poisoning or external target testing.

## R0.2A durable extension

The preceding limitations describe the original in-memory API. The separate DurableStore adds SQLite persistence, bounded quarantine payloads and HMAC event receipts, with replay denial against the current head. It does not authenticate operators or external source identity. Whole-store rollback, suffix deletion, key compromise, direct hostile SQLite files, physical disk exhaustion and compromised hosts remain outside its security guarantee. See [durable contract](DURABLE_QUARANTINE.md).

## R0.2B anchored extension

AnchoredStore denies a valid old journal when the independently trusted checkpoint differs. It uses anchor-first commit ordering; interrupted writes may lock out the store. The SQLite reference anchor is not itself tamper-proof or rollback-resistant if the attacker controls both files. Legacy APIs do not enforce anchoring. See [anchor contract](TRUSTED_ANCHOR.md).
