# Implementation Decisions

Decisions and deviations made while implementing `IMPLEMENTATION_SPEC.md`.
Each entry: **decision** — reason. Grouped by phase.

## Process

- **Phased delivery P0–P7** (spec milestones, with M2 split into P2a/P2b), one branch and PR per phase, merged only on green CI — see `docs/superpowers/specs/2026-11-28-phased-implementation-design.md`.
- **CI tiers:** unit tests inside the images on every push; short Docker Compose integration runs on pull requests (from P1). The full 10–30 repetition matrix runs only on the authors' machine, because CI runners are too noisy to measure on.
- **S3 expected rejection reasons:** modified `seq`/`kid` header → `bad_signature` (both are covered by the signature); message re-signed with the rogue's own CA-issued key → `unknown_publisher`; valid message moved to another topic → `decrypt_failed`; replayed message → `replay`.
- **Line endings:** `.gitattributes` forces LF, because files copied into Linux images must not carry CRLF from a Windows checkout.

## P0 — M0 spike

- **Python 3.12 (`python:3.12-slim-bookworm`) for all images.** charm-crypto v0.63 supports Python 3.8–3.14, and 3.10 reached end of life in October 2026. The spec requires 3.10+ and one pinned version (fairness rule 3). The version is a single `ARG PYTHON_IMAGE` in each Dockerfile.
- **charm-crypto pinned to release v0.63, commit `1ff5c05e60b6b19e8d9344620b84bce6c161fe56`**, built from GitHub source in the `charm-build` stage. **PBC 1.0.0** from source, as charm's README requires; GMP and OpenSSL from Debian.
- **Build dependency `libfl-dev`:** PBC's configure needs flex's `yywrap`, which `--no-install-recommends` leaves out.
- **CP-ABE scheme AC17** (`charm.schemes.abenc.ac17.AC17CPABE`, assumption size 2) works. The BSW07 fallback was not needed.
- **Pairing group `BN254`** (charm's recommended curve; current estimates after exTNFS put it at about 100–110-bit security, not 128), rather than the older MNT224. Security level is not a variable in this study; state the estimate correctly in the report.
- **AC17 with an unsatisfied policy:** `decrypt` prints `Policy not satisfied.` to stdout and returns `None`; it does not raise. P4 must turn `None` into a `KeyDenied`/`decrypt_failed` rejection (fail closed) and keep that library print off the hot path (fairness rule 4). It only happens for unauthorized subscribers. Pinned by `test_ac17_unsatisfied_policy_returns_none_and_prints`.
- **Do not trust a policy string from the wire.** If the policy string carried with the ciphertext is relaxed (e.g. `(TELEMETRY or MV1)`), AC17 `decrypt` returns a *wrong* GT element with no error, and the failure only surfaces later at AES-GCM. P4 must rebuild the policy from the kid's `member_version`. Pinned by `test_ac17_tampered_wire_policy_yields_wrong_element_silently`.
- **AC17 ciphertext serialization:** `objectToBytes` cannot serialize the ciphertext's parsed `policy` tree (`BinNode`). The ciphertext is serialized without it, the policy travels as its source string, and the receiver re-parses it with `cpabe.util.createPolicy`. The user key serializes directly. Pinned by `tests/spike/test_abe_spike.py::test_ac17_serialization_roundtrip`.
- **DEK derivation:** `SHA-256(group.serialize(gt_element))` gives the same 32 bytes on both sides.
- **pycose 1.1.0, with `cbor2` pinned to 5.6.5.** cbor2 6.x decodes CBOR arrays as tuples, and pycose 1.1.0's `CoseMessage.decode` rejects them ("Bytes cannot be decoded as COSE message").
- **COSE header labels:** `publisher_id`, `seq` and `ts_ns` use text-string labels in the Sign1 protected header; pycose accepts them. `kid` uses the standard COSE `kid` label (4), holding the UTF-8 bytes of the kid string. Pinned by `test_kid_uses_standard_cose_kid_label`. Do not name a module constant `KID`: it shadows `pycose.headers.KID` and silently turns the kid into a custom label. `seq = 2**64 - 1` round-trips.
- **How tampering surfaces in pycose:** a bad signature makes `verify_signature()` return `False`; it does not raise. The envelope must check the return value, and must also treat any exception as a failure. A wrong AES key or wrong external AAD (topic) makes `decrypt()` raise. The P2a envelope maps both to logged rejections.
- **For P2a:** `CoseMessage.decode` failures, an unexpected message type (not `Sign1Message`/`Enc0Message`) or an unexpected `alg` must all map to `malformed`.
- **Spike code lives only in `tests/spike/`.** The production envelope (`common/envelope.py`) is built in P2a from these findings.
