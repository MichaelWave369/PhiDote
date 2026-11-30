# Mission 03A | Signed artifact integrity

## Canonical manifest v1
The signer signs the exact binary transcript: ASCII domain PhiDote/artifact-manifest/v1 followed by NUL; u32 ID byte count; case-sensitive ASCII ID; u64 version; u64 total bytes; u32 chunk size; u32 chunk count; ordered raw 32-byte SHA-256 fingerprints. All integers big endian. IDs are 1..128 ASCII bytes, start alphanumeric, and otherwise allow alphanumeric, period, underscore and hyphen. IDs are opaque names, never paths. Nonempty artifact, positive version, 1..4 MiB chunk size (minimum one byte), at most 65,536 chunks; last chunk length derived from total bytes. Maximum 256 GiB. Input structs are already allocated by callers; an untrusted wire parser must enforce limits before allocating. No wire decoder yet. SHA-256 manifest digest covers the transcript, not the signature.

## Trust and verification
Use Ed25519 strict verification against an independently configured public key for the exact artifact ID. Never adopt a public key supplied by an untrusted manifest. A trusted optional checkpoint pins the minimum version and exact transcript digest at that version; lower versions and alternate manifests at the same version fail. A higher valid version is only a candidate. No checkpoint update occurs here. None means bootstrap without rollback history and must not be used as fallback after losing state.

Only authenticated manifests produce VerifiedManifest. Verify one indexed chunk against its signed expected size and digest, or verify a whole stream in order with one reusable buffer no larger than 4 MiB and an EOF check. Whole receipt contains manifest checkpoint, byte length and full content digest. No output bytes released by stream verification. A receipt describes the bytes read, not a path or later load; use immutable staged content or reverify exact consumed bytes to avoid TOCTOU. Reader timeouts/cancellation and source access controls are caller responsibilities. Untrusted Read implementations must obey the Rust Read contract. No executable loading or training.

## Held gates
A correct signature does not prove factual correctness, absence of backdoors or safety. Signer compromise, key rotation and revocation, durable checkpoint/rollback authority, explicit artifact admission, index integration, immutable staging and external format parser remain future work. No dependency lockfile or physical crash qualification. Do not treat the result as a production security certification.

Twelve benign tests exercise stream receipts, signer and identity rejection, weak keys, tampered fields/signatures, rollback/equivocation, bounded geometry, damaged/reordered chunks, short/trailing streams, random-access validation, fragmented I/O, I/O errors and canonical transcript stability. Existing 67 tests unchanged.

Mission 03B adds an opt-in [durable version authority](VERSION_AUTHORITY.md). The original standalone verifier remains unchanged and must not be exposed as a substitute for the authority policy.
