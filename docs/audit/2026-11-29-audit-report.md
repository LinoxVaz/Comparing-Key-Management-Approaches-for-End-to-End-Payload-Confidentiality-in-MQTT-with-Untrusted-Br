# Whole-project audit — 2026-11-29

Audited commit: `64e0776` (`phase-7-analysis`). The review was done by four independent, read-only reviewers; nothing was changed during the audit. The detailed reports, with file:line references, reproductions and the full tables, are:

| Report | Scope |
|---|---|
| [A-conformance.md](A-conformance.md) | Every requirement of `IMPLEMENTATION_SPEC.md` §1–§15 (262 rows) |
| [B-security.md](B-security.md) | Whole-system security and threat model |
| [C-measurement.md](C-measurement.md) | Fairness and measurement validity, recomputed by hand from raw logs |
| [D-robustness.md](D-robustness.md) | Deferred-items triage, the unattended run, reproducibility, CI |

## Bottom line

- **The system is correct and secure for what it claims.**
  - No path gives the broker, the rogue, or an unauthorized or revoked subject a key or plaintext.
  - Every endpoint authorizes by certificate CN.
  - The message format fails closed on every adversarial input tried.
  - The pipeline is identical across approaches (fairness rule 1).
  - Hand recomputation of the metrics matched the analysis output exactly.
- **Spec conformance:** 207 requirements implemented, 31 deviated with documentation, 6 deviated without documentation, 15 partial, 2 missing, 1 left for E2.
- **But several measurement choices would make the report's headline comparisons wrong or unfair.** The unattended matrix also has failure modes that would lose or corrupt a night's data. **These must be fixed before data collection.**

## Must fix before data collection

### Measurement (would make reported numbers wrong or unfair)

| # | Finding | Source | Proposed fix |
|---|---|---|---|
| M1 | **Post-rotation P95 hides the effect it exists to show.** At 10 Hz a 2 s window has 20 messages per member and only the first waits (exactly 5 %), so the nearest-rank P95 lands on a non-waiting message. With full windows (the default matrix), KAS 10→5 ms and ABE 31→5 ms: the difference vanishes. `buffered.wait_ns`, which spec §6 says to measure, is never analysed. | C-C1 | Primary metric: **latency of the first message with the new key, per member**, plus `buffered` wait statistics. Add P99, max and mean. |
| M2 | **KAS key-generation cost is not like-for-like with GK.** KAS counts only DEK generation (0.004 ms); GK counts DEK generation plus N+1 wraps (0.41 ms). KAS does the same N+1 wraps on demand, plus registry calls. | C-C2 | Report **service work per rotation** for every approach (KAS: sum of its on-demand wraps and request handling). |
| M3 | **E1 "time to new key state" stops at different points per approach.** KAS rotate stops at the publisher (6 ms), while members hold the key at 58 ms. ABE stops at user keys (88 ms), while members hold the new DEK at 178–201 ms. Revocation crypto and bytes are cut at the same early points. | C-C3 | Three milestones per approach: **publisher switched**, **credential held**, **all remaining members hold the new data key**. The cost windows run to the last one. |
| M4 | **At N = 20 and 50 the numbers measure the subscriber pool, not the approach.** One asyncio loop serves N members: latency grows with a member's position, and the pool nears saturation (GK at 500 member-messages/s uses 76 % of its 1-CPU limit). ABE decapsulations queue at about 22 ms × N, about 1.1 s at N = 50. | C-C4 | **Your decision** (see below). |
| M5 | **Distribution lag is mostly a schedule artefact.** Rotation ticks coincide with publish ticks, so about 95 of KAS's 105 ms (and about 72 of ABE's 150 ms) is waiting for the next message. | C-I1 | Offset the rotation phase by half a publish interval, and split the lag into its components. |
| M6 | **Control-plane byte counting is inconsistent.** ABE's key-message upload to the broker is not counted (17 % low); empty 204 responses count as messages while GETs and MQTT subscribes do not. | C-I2 | Consistent counting rules, and add wire bytes per container from `docker stats` network counters. |
| M7 | **Run order is fixed inside each repetition** (tls_only → gk → kas → abe), so approach is confounded with position. | C-I3, D | Seeded shuffle of run order per repetition. |
| M8 | **Spec metrics logged but missing from `runs.csv`:** KAS request count (granted and denied), GK ack-confirmed completion, ABE ciphertext and user-key sizes, unwrap cost, E0 rejection counts. | A-8/9, C-I4 | Add the columns. |
| M9 | **Per-client CPU and memory = container ÷ N** includes the fixed interpreter baseline, so it falls roughly as 1/N. | C-I6 | Also report the slope across N (marginal cost per subscriber). |

### Run integrity (would lose or corrupt data unattended)

| # | Finding | Source | Proposed fix |
|---|---|---|---|
| R1 | **The machine sleeps and hibernates after 15 min** on AC, and Docker Desktop does not auto-start. | D-C1 | The controller keeps Windows awake during a matrix (`SetThreadExecutionState`), plus an operator checklist. |
| R2 | **Disturbed runs are aggregated as `ok`:** skipped publishes, late `subscribed`/`connected`, timeouts, mid-run disconnects or stream reconnects, and losses are not checked. | D-C2 | Mark such runs `incomplete` with a reason, and retry them. |
| R3 | **Key-service logs are never flushed at shutdown.** No `stopped` event in gk-server, kas or abe-authority logs: uvicorn waits on open SSE streams and Docker kills it after 10 s. The completeness check never looks at service logs. | A-F1 | Graceful shutdown that ends the SSE streams; check service logs for completeness. |
| R4 | **No per-run code identity:** no git commit and no image label, and resume does not check them, so a rebuild between invocations silently mixes versions. | D-I1 | Record the git commit, a dirty flag and the image id per run, and resume only on a match. |
| R5 | **No subprocess timeouts, no preflight checks, no stop after repeated failures.** One hung compose stalls the night; a missing image or full disk burns all runs in minutes. | D-I2/I3 | Timeouts on every docker call, a preflight (image, disk, Docker), and a stop after K consecutive failures. |
| R6 | **Matrix `ok` ≠ analysis `ok`,** and retries hide failed attempts (`_superseded` is skipped, so `n_runs_total` undercounts). | D-I4/I5 | The matrix asks the analysis whether a run is complete; failed attempts are counted per configuration. |
| R7 | **Compose stderr is lost on failure;** the benchmark is fatal and re-runs on resume. | D-I7/I8 | Capture stderr in the status file; make the benchmark non-fatal, run it once, and record its metadata. |
| R8 | **Metadata cannot describe the setup for the report:** no host CPU model or RAM, no Docker Desktop, compose or WSL versions, no host↔VM clock offset. | D-I6/I11 | Record them. |
| R9 | **One compose project `ztt` with no lock:** a pilot, integration tests and the matrix collide. | D-I13 | A lock file per repo; refuse to start if it is held. |

### Security evidence (S-suite could pass while a property is violated)

| # | Finding | Source | Proposed fix |
|---|---|---|---|
| S1 | **S1 only looks for the canary,** so a DEK in clear on the broker would still pass (reproduced). | B-I1 | Key services write their DEKs to a private oracle file at shutdown (never mounted into the broker). S1 also scans the capture and db for each DEK in raw, hex and base64 form. |
| S2 | **S2 refusal evidence for ABE matches any `HTTPStatusError`,** so a 503 ("unreachable") passes (reproduced). The AC17 attribute check itself is never exercised against `sub-unauthorized`. | B-I2 | Require 403 specifically; add the AC17 bypass probe (relabelled key, colluding keys → wrong DEK) as a unit test. |
| S3 | **`S3_injections` passes with 1 of 8 injections** (reproduced). | B-M3 | Require every planned mutation. |
| S4 | **The rogue mounts the shared results directory read-write,** so it can append to logs that S2 and S3 trust. | B-M5 | Mount per-container results directories. |

## Needs your decision

1. **The subscriber pool at N = 20 and 50 (M4).**
   - **(a) Split the pool across several containers** (for example, up to 10 members per container, each with the same CPU limit). This gives a closer per-client picture but changes the "N logical subscribers in one container" design in spec §5.3, and the per-client CPU accounting becomes more complex.
   - **(b) Keep one container and caveat it.** Report member 0 (first in the loop) as the per-client latency, treat higher-N latency as a scalability-of-one-process result, and run N = 50 in the pilot to check feasibility.
2. **Which groups to apply.** My recommendation: all of M1–M9 (except M4, which depends on decision 1), R1–R9 and S1–S4, plus the documentation cleanup.

### Decisions taken (user, 2026-11-29)

1. **Pool at N = 20 and 50: keep one pool container and caveat it.**
   - The spec §5.3 design is unchanged.
   - Report member 0 as the per-client latency; present higher-N latency as scalability of a single process.
   - N = 50 is part of the pilot.
2. **Scope of P8: all groups:** measurement M1–M9 (M4 handled as in decision 1), run integrity R1–R9, security evidence S1–S4, and the documentation cleanup.

## Fix the documentation (no code)

- P0 cites spike tests that no longer exist. Two raw-charm behaviours are no longer pinned by any test: "decrypt prints and returns None", and "a relaxed policy yields a wrong element" (B-M9, A). Re-pin them in `tests/unit/test_abe.py`.
- README says `--bench`; the flag is `--no-bench`. `security_summary.csv` vs the spec's `security.csv` (§15).
- Undocumented deviations: E1 exposure uses the publish timestamp; GK history access is decided by gk-server, not the registry; ABE passes `member_version` as the registry epoch; ABE keeps epoch history only as retained broker messages; there is no `keyproviders/null.py`; clients apply no client-side scenario events (none exist).
- Missing tests for claims: the broker is on data-net only (a compose-file test); client-container isolation.
- DECISIONS P1 says every service gets `cpus`; `init-pki`, `archive` and `late-joiner` do not (harmless).

## Report only (threats to validity and design notes, no fix)

- **Security:**
  - Exposure is measured for an *honest* revoked client; a malicious one keeps a KAS DEK until the epoch ends whatever the TTL (B-I3).
  - Replay protection has no freshness or persistence: fine with fresh PKI per run, latent for E2 (B-I4).
  - The broker can deny ABE keys by overwriting retained key topics (DoS, out of scope).
  - The attacking clients run the honest code.
  - mTLS identities are never revoked.
  - The broker sees metadata, including revocation timing.
- **Measurement:**
  - single host
  - Python crypto stacks
  - MNT224 (about 112-bit) against 128-bit elsewhere
  - on-demand lag includes the next-message wait, if not offset (M5)
  - pool queueing (M4)
  - clock domains
  - seeds only change payload content, so repetitions are identical workloads
  - no `cpuset` pinning
  - no memory limits (equal across approaches)
- **Operator checklist** (D):
  - power and Windows Update off for the night; Docker Desktop auto-update and Resource Saver off; restart Docker before starting
  - nothing else using Docker
  - **C: is 98 % full: free at least 10 GB** (the matrix needs about 3.5 GB)
  - clean git tree, and `docker save` the image
  - pilot including N = 50
  - when the matrix finishes, re-invoke it once to retry failed runs, then analyse

## Proposed order

1. **Fix phase (P8):** the items you approve, each with a test that fails first. Then a review, as before.
2. **Pilot:** 2 repetitions including N = 50 and KAS TTL 15, with explicit pass criteria (all runs `ok`, startup within the margin, no losses, KAS `false` exposure about 5 s at TTL 15 and about 20 s at TTL 30, run time per configuration). We look at the numbers together.
3. **Data collection:** on your go.
