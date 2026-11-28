# Phased Implementation — Design

Date: 2026-11-28. Status: approved.

The binding technical spec is `IMPLEMENTATION_SPEC.md`; project context is the README.
This document only decides **how the work is phased and gated**.

## Intent
Build the Zero-Trust Telemetry testbed in small, reviewable phases so the authors understand
every part before the next one starts. The code exists to produce reproducible, comparable
numbers for an IEEE report.

## Goals / non-goals
- Goal: each phase is one branch + one PR, merged only when CI is green, ending with updated
  `README.md` "How to run" and `DECISIONS.md` entries.
- Non-goal: per-phase walkthrough docs (code, tests and `DECISIONS.md` are enough).
- Non-goal: running the full 10–30 repetition matrix in CI (CI runners are too noisy).
- Anti-goal: any shortcut that breaks the spec's fairness rules (§3) to make CI pass.

## Approaches considered
1. **Spec milestones as phases, M2 split in two (chosen).** M2 bundles envelope, KeyProvider,
   rejection logic and the GK service; splitting it keeps PRs reviewable.
2. Spec milestones unchanged (M0–M7). Rejected: M2 is too large to review at once.
3. Vertical slices per approach end to end. Rejected: conflicts with the spec's "implement in
   order" rule and duplicates shared-pipeline work.

## Phases

| Phase | Content | CI gate |
|---|---|---|
| P0 | M0 spike: charm-crypto AC17 + pycose in the services image; pin Python for all images; CI skeleton | pytest in image: AC17 keygen/encrypt/decrypt; Sign1(Encrypt0) round trip |
| P1 | M1: PKI, Mosquitto mTLS, `tls_only` baseline, JSONL logging, stats sampler, controller single run | unit tests + short compose run: non-mTLS refused, messages flow, logs present, broker secrets-isolation test |
| P2a | Envelope, KeyProvider protocol, replay window, pending-key buffer, all rejection reasons | unit tests per rejection reason, fail-closed tests |
| P2b | GK server + providers, periodic rotation | unit + short `gk` run across ≥2 rotations, all post-warm-up messages accepted |
| P3 | KAS: cache, both `rotate_on_revoke` modes | as P2b + denied-request tests |
| P4 | CP-ABE: retained key topics, two counters | as P2b + no user-key reissue on periodic rotation |
| P5 | E1 revocation for all three approaches | short E1 run per approach asserting `sub-revoked` behaviour |
| P6 | S-suite | S1–S3 pass for gk/abe/kas; S1 detects canary in `tls_only` |
| P7 | Matrix + analysis | analysis tested on fixture logs; 1-rep tiny matrix smoke run |

## CI (GitHub Actions)
- **Tier 1, every push:** unit tests run inside the client/services images. The charm-crypto
  build stage is cached (buildx GHA cache) so it is not rebuilt every run.
- **Tier 2, pull requests:** short Docker Compose integration runs (~30–60 s) that assert on
  the produced `results/` files.
- The full matrix runs only on the authors' machine.

## Implementer calls (recorded in DECISIONS.md as they land)
- Python 3.10 for all images if charm-crypto fails on newer versions (decided in P0).
- S3 expected reasons: header (`seq`/`kid`) tamper → `bad_signature`; rogue re-sign →
  `unknown_publisher`; topic move → `decrypt_failed`; replay → `replay`.

## Left to the builder
Everything technical not covered above follows `IMPLEMENTATION_SPEC.md`; gaps are resolved
with the simplest fairness-preserving option and logged in `DECISIONS.md`.
