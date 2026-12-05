# Audit C: measurement methodology and fairness (commit 64e0776, branch phase-7-analysis)

Read-only audit. I modified nothing in the repo and ran no `docker compose`.

## What I ran (evidence base)

| Action | Result |
|---|---|
| `analysis/analyze.py --results results --out <scratch>/audit/C/summary` | 126 runs: 15 `ok`, 111 `incomplete` (109 pre-P7 runs without `result.json`). The ok runs include one E0 run each for abe, gk and kas (N=3, 25 s, period 8 s), four E1 runs (N=2) and the S/smoke runs. |
| Independent recomputation from raw JSONL (scratch `recompute.py`, `e1check.py`, `ctrl.py`) | Every value I recomputed matches `runs.csv`: KAS post-rotation P95 10.011 ms, all-message P95 3.746 ms, lags 1.96 / 105.8 / 150.1 ms, E1 completion 5.67 / 88.18 / 5.99 ms, KAS `false` exposure 6.9495 s with 70 messages. The code computes what it says. The findings below concern **what it chooses to compute**. |
| Unit tests | Venv `test_metrics`, `test_analyze`, `test_run_matrix`: 35 passed. Full suite inside `ztt-app:test`: 317 passed, 82 deselected. |
| `bench.crypto_bench` in `ztt-app:test --cpus 1`, 100 iterations, N = 5/20/50 | pipeline about 422–425 µs for gk/kas/abe and 4.3 µs for tls_only. gk_rotation 0.44 / 1.79 / 4.48 ms. KAS wrap 0.087 ms. abe encap 24.5 ms, decap 21.9 ms, keygen 27.5 ms. abe_revocation 110 ms / 523 ms / 1365 ms. |
| `run_matrix.py --dry-run` | 220 runs, about 8.7 h (E0 120 runs / 5.4 h, E1 60 / 2.2 h, S 40 / 1.1 h). |
| Image check | The md5 of every source file in `ztt-app:latest` and `ztt-app:test` matches the checkout, so the matrix image is not stale today. |
| Host vs Docker VM clock | Three `docker run` probes put the VM clock between about −340 ms and +130 ms of the host clock. The probe cannot resolve it any tighter. |

---

## Severity summary

| ID | Grade | Finding |
|---|---|---|
| C1 | **Critical** | The post-rotation P95 (the spec's main E0 differentiator) sits on a 5 % knife-edge. With the default matrix's full 2 s windows it **hides** the KAS wait, and at small N also the ABE wait. The pipeline's `buffered.wait_ns` is never analysed. |
| C2 | **Critical** | `keygen_cost_ms` for KAS is `dek_gen` only (about 0.004 ms). For GK it is `dek_gen` plus N+1 wraps (about 0.41 ms). KAS performs the same N+1 wraps lazily (0.52 ms per rotation, measured), plus N+1 registry calls. The plot compares unlike quantities. |
| C3 | **Critical** | E1 "time to new key state" uses a different completion point per approach. KAS `rotate=true` counts the publisher only (6 ms), while all remaining members hold the key at 58.6 ms. GK counts every member. ABE counts user keys, not DEKs. Revocation crypto and bytes inherit the same asymmetry. The spec says "complete for **all remaining members**". |
| C4 | **Critical** (for the N=20/50 numbers) | Pool artefacts grow with N: per-member serialisation on one asyncio loop, ABE decapsulations queued serially (about 1.1 s at N=50), and a pool already at 76 % of its 1-CPU/GIL budget at 500 msg/s with GK. At N=50, E0 latency and lag measure the pool, not the approach. |
| I1 | Important | The distribution lag for on-demand approaches is mostly a schedule artefact: rotation ticks coincide with publish ticks, so the wait is about 95 ms of KAS's 105 ms. The reference point (the publisher's `key_update`) hides GK's N wraps and ABE's encapsulation. DECISIONS wrongly says only GK has `rotation_started`. |
| I2 | Important | Control-plane bytes and messages follow inconsistent conventions. The ABE upload to the broker is excluded. Empty HTTP 204 responses count as messages, GET requests do not, and MQTT SUB/UNSUB do not. Framing is excluded, which favours REST (KAS) relative to push. |
| I3 | Important | Run order inside each repetition is fixed (tls_only → gk → kas → abe, N ascending, then E1, then S). Approach is therefore confounded with position, for example drift and heat after `e0-abe-n50`. |
| I4 | Important | Spec metrics missing from `runs.csv`: KAS request count, GK ack-confirmed completion, ABE ciphertext and user-key sizes, subscriber unwrap cost, E0 rejection counts, `buffered` wait. "KAS CPU" from `docker stats` is dominated by idle time. |
| I5 | Important | N=20/50 have never been run. There is no recorded run above N=5. The 12 s start-up margin and pool saturation are unverified, and the pilot needs explicit acceptance criteria. |
| I6 | Important | Per-client CPU and memory are the container value ÷ N, which includes the fixed interpreter and runtime baseline, so per-client figures fall artificially as N grows. |
| M1–M11 | Minor | Clocks, seeds, benchmark details, quantised exposure, TTL sweep, provenance, plots and more (see below). |
| R1–R14 | Note-for-report | Threats to validity to state in the report (last section). |

---

## Q1. Fairness rules 1–6

| Rule | In code | In the matrix plan | Verdict |
|---|---|---|---|
| 1 One pipeline | `common/pipeline.py` is shared. Factories differ only by provider. `key_*` and `buffered` instrumentation sits in the pipeline. The benchmark shows identical pipeline cost (422–425 µs). There is no approach-only cache: the KAS wraps every request and GK wraps per member per rotation. | n/a | **Upheld.** The ABE-only *uncompressed* point serialisation (DECISIONS P4) is an approach-specific tuning: about 1450 B ciphertext and 2024 B key push, in exchange for about 40 ms less parsing. It is defensible but must be reported (R7). |
| 2 Same inputs and limits | `compose_env` sets `CPUS_*` = 1.0 for every service. No memory limits for anyone (equal). `RunConfig` defaults are shared. | `plan()` uses one `base(exp)` for every approach. E1/S N=5. Durations per experiment are equal. | **Upheld formally.** The pool gets 1 CPU for any N. With the GIL, extra CPUs would not help a single process. This is fair, but it turns N=50 into a pool-saturation test (C4). |
| 3 Same image | `x-app` uses `ztt-app:latest` for every client and service. | Same | Upheld. |
| 4 No hot-path I/O | `EventLog.emit` only appends. A flush thread runs every 2 s. No `print` or `logging` on the path (grep). | n/a | **Upheld.** Logging volume per message is equal across gk/kas/abe: subscriber 4 events (received, verify, decrypt, accepted), publisher 3. tls_only logs 2 and 1. That is inherent, since there is no crypto to log. The flush thread's `json.dumps` holds the GIL. At N=50 that means 50 flush threads plus 50 paho threads in one process (feeds C4). |
| 5 Warm-up | Messages, key costs, ctrl bytes and resources are all windowed on `[t0+warmup, t0+duration]`. Epoch 0 is excluded. | 10 s for every experiment | Upheld. KAS's cold first request (about 58 ms, TLS handshake) and GK's pre-t0 push both fall outside the window, so this asymmetry does not reach the metrics. |
| 6 Seeded randomness | The seed only drives `msg_id` and the sensor `value` (`common/telemetry.py:607-612`). Keys, IVs, ephemeral X25519 keys and the ABE GT element use OS randomness (DECISIONS P1, justified). There are no other random timing choices, so the **rotation phase is deterministic**. | `seed = rep` | **Formally upheld but nearly vacuous.** Repetitions differ only in payload bytes, so repetition variance is system noise only. That is fine, but the report should say so (M2). The deterministic phase causes I1. |

### Asymmetries: inherent (report them) vs testbed artefacts (fix or caveat)

| Asymmetry | Evidence | Classification |
|---|---|---|
| GK push arrives about 1–2 ms after the tick. KAS/ABE fetch on the first new-kid message. | First new-kid latency: GK 1.8–3.6 ms, KAS 9.3–13.0 ms, ABE 30–85 ms (E0 N=3 runs) | **Inherent** (push vs pull). Report it. |
| ABE decapsulations run serially in the pool | ABE first-new-kid latency by member 31 / 55 / 80 ms, about 23 ms per position | **Artefact** of pooling (user decision, P4). In a deployment each device decapsulates in parallel. Caveat it, and report member 0 (unqueued) as the per-client figure (C4). |
| KAS server serialises N concurrent requests at the burst | N/A at N=3. Expect about N × 3.5 ms at N=50. | **Inherent** (one central KAS gets a burst of N requests). Report it. |
| On-demand lag includes waiting for the next publish tick, about 95 ms | `recompute.py`: the first new-kid message is published 91.9–94.4 ms (KAS) and 68.8–71.2 ms (ABE) after the publisher switch | Partly inherent (pull needs a message). The **≈1/rate magnitude is an artefact** of rotation ticks aligned with publish ticks (I1). |
| `ctrl_bytes` 'in' only: ABE's upload to the broker is not counted | `e0-abe` publisher `out keys/...` 4833 B over 3 rotations, absent from the 4833 B/rotation total | **Artefact** of the counting convention (I2) |
| Revocation completion: publisher only (KAS) vs all members (GK) | `e1-kas-…kas1`: publisher 5.99 ms, members 57.7 / 58.6 ms | **Artefact** of the definition (C3) |
| ABE publisher does the encapsulation, GK/KAS publishers only unwrap | Encapsulation starts 3.8–5.1 ms after the tick. Publish jitter at the rotation ticks is 0.24–0.29 ms, the same as elsewhere, so the publish loop is **not** disturbed. | Inherent. No artefact found. |
| Security level: MNT224 (nominal ≈112-bit, less under exTNFS) vs 128-bit X25519/AES-256 | DECISIONS P4 | Inherent to the parameter choice. Report it (R6). |
| tls_only has no rotation and no crypto events | `runs.csv` NaN for post-rotation, lag, ctrl | Inherent. Its post-rotation baseline is absent (M7). |

---

## Q2. §10.3 metrics vs `analysis/metrics.py`

| Spec metric | Implementation | Correct per spec? | Issues |
|---|---|---|---|
| E0 latency median/P95, all messages | `published.ts` → first `accepted.ts` per member, joined on `msg_id`, publish time in the window (`metrics.py:174-206`) | Yes (verified by hand) | The pool serialises the members' copies. Per-member medians in the GK N=3 run are 2.03 / 2.87 / 3.08 ms, against 1.06 / 1.09 ms for tls_only. At 100 Hz N=5: 2.45 → 5.17 ms. This grows with N (C4). |
| E0 latency, 2 s after each rotation | Windows `[publisher key_update, +2 s)`, cut at the next rotation and the run end. `_p95` = nearest rank `round(0.95·(n−1))`. | Literally yes | **C1**: knife-edge. |
| Crypto throughput (bench) | `bench/crypto_bench.py` pipeline rows | Yes | Identical by construction (fairness check, not a result). tls_only's 4 µs excludes TLS, which is present on every approach's wire (R10). |
| Key generation / encapsulation per rotation: `dek_gen`, wrap×N, `abe_encap`, KAS request handling | GK `dek_gen + Σwrap`, KAS `dek_gen`, ABE `encap` (`metrics.py:249-253`). `kas_request_ms` = median per request. | **No for KAS** | **C2.** |
| Key-update overhead: bytes, messages, time until the last subscriber holds the key | `ctrl_bytes` 'in' in the window ÷ rotations. Lag = latest member's first `key_update`/`key_received` − the publisher's `key_update`. | Approximately | **I1, I2.** GK's ack-confirmed `rotation_completed` (spec §6.1) is not reported (I4). |
| E1 exposure | `revoked` → publish time of sub-revoked's last accepted message, plus the count published after `revoked` (`metrics.py:313-321`) | Yes (verified: 6.9495 s / 70, 0.050 s / 1). Using publish time rather than accept time differs by about 2 ms. | Quantised by 1/rate and the fixed revocation phase (M4). |
| E1 revocation cost: time + bytes + CPU at the key service | Per-approach completion points (`metrics.py:325-357`) | **No for KAS `true`, partly for ABE** | **C3.** ABE excludes the publisher's re-encapsulation (about 26 ms) from "crypto" (M11). |
| E1 cached-key effect | Matrix: KAS × {false, true} × TTL {15, 30} | Yes | TTL 30 = epoch end, so only TTL 15 shows the TTL effect (M5) |
| CPU and memory per container (÷ N for the pool) | Mean `cpu_pct` and max `mem_bytes` in the window | Yes | I6, M1 |

### Missing or under-reported spec metrics (I4)

- **KAS request count** (§6.3): not in `runs.csv`. It is computable from `kas_request` events (granted / denied per rotation).
- **"KAS CPU"** (§6.3): `cpu_kas_pct` from `docker stats` is about 0.27 %, mostly idle Python. Use the Σ`kas_request.duration_ns` per rotation as the comparable "service work per rotation", next to GK's Σ(dek + wraps) and ABE's encap.
- **GK "time until the last member acknowledges"** (§6.1): `rotation_completed.duration_ns` is logged and never reported.
- **ABE ciphertext size and user-key push size** (§6.2): available in `crypto_op abe_encap.bytes` and the user-key `ctrl_bytes`, but not in `runs.csv` (the benchmark has `bytes`).
- **User-key generation × (N−1)** (§6.2): measured as the E1 `revocation_crypto_ms` for ABE (pool of N=5, so 5 keygens, not N−1) and as the benchmark's `abe_revocation`, which does n−1. The labelling is inconsistent (M3).
- **Pending-buffer waiting time** (§6: "measure it, don't hide it"): `buffered.wait_ns` is logged per message and **never analysed** (C1).
- **Subscriber-side key cost:** `decap_ms` is reported for ABE, but there is no `unwrap_ms` for GK/KAS (logged as `crypto_op unwrap`).
- **E0 rejections:** there is no count of `rejected` events per reason in E0. Any non-zero count would be a red flag, and `lost` only partially covers it.

---

## Critical findings

### C1. The post-rotation P95 hides the effect it exists to show; `buffered.wait_ns` is unused

**Evidence.** At 10 Hz, a 2 s window holds 20 messages per member. For KAS, and for ABE at small N, only the first message per member per window waits for the key, which is exactly 5 %. `_p95` takes index `round(0.95·(n−1))`. With 3 full windows (the default matrix: rotations at 30/60/90 s, none truncated) and N=5, that gives n = 300 and index 284, while the 15 delayed values occupy indices 285–299. **P95 lands on the largest undelayed value.**

Reproduced on recorded data (`recompute.py`, keeping only the full windows of the N=3 runs):

| Run | `runs.csv` post-rotation P95 (last window truncated by the run end) | Full windows only (the default-matrix situation) | Real first-new-kid latency |
|---|---|---|---|
| gk | 3.54 ms | 3.49 ms | 1.8–3.6 ms |
| kas | **10.01 ms** | **5.05 ms** | 9.3–13.0 ms |
| abe | **31.0 ms** | **5.07 ms** | 30–85 ms |

The recorded runs show the effect only because their third window was cut to 1 s, which shifts the share above 5 %. In the planned matrix, KAS and ABE (N=5) post-rotation P95 will look almost like GK. That is exactly the failure README §6 warns about ("If two approaches give identical numbers, the measurement is probably in the wrong place"). The post-rotation **median** is uninformative by construction.

**Fix.** Keep the spec's figure, but make the primary post-rotation metrics:
1. the latency of the **first message with the new kid** per member per rotation (median and max over members × rotations), and
2. statistics of `buffered.wait_ns` with outcome `released` (count, median, max per rotation).

Also add the post-rotation mean and P99/max. Optionally use a window of "until each member's first accepted new-kid message + k messages". Test it with a synthetic run where exactly 1 in 20 messages is delayed.

### C2. The KAS key-generation cost is not comparable to GK

**Evidence.** `metrics.py:249-253`: `"kas": row["dek_gen_ms"]`. Recorded `e0-kas`: `keygen_cost_ms` = 0.0037 ms while `wrap_per_rotation_ms` = 0.523 ms (4 wraps). GK: `keygen_cost_ms` = 0.413 ms (`dek_gen` plus 4 wraps). The E0 plot `e0_keygen_cost_ms_n*.png` puts them side by side, so KAS looks about 100× cheaper. In fact KAS does the same N+1 wraps per rotation, only lazily, plus N+1 registry round trips (`kas_request` median 3.47 ms each). The spec explicitly lists "KAS request handling, per rotation".

**Fix.** Report a like-for-like "service work per rotation":
- GK: `dek_gen` + Σwrap (+ the `/members` call)
- KAS: `dek_gen` + Σwrap for that epoch, **and** Σ`kas_request.duration_ns` for that epoch's kid
- ABE: `abe_encap` (+ 0 at the authority)

Report the per-request KAS median separately. Plot the comparable figure only.

### C3. E1 revocation cost uses different end points per approach

**Evidence** (`e1check.py`, all times after `revoked`):

| Approach | `revocation_complete_ms` | Publisher on new key | All remaining members hold the new **DEK** |
|---|---|---|---|
| GK | 5.67 (all members) | 4.96 | 5.67 |
| KAS `true` | **5.99 (publisher only)** | 5.99 | **57.7 / 58.6** (waits for the next tick at +50 ms, then fetches) |
| ABE | 88.18 (members' user keys + publisher's new kid) | 88.18 | **177.9 / 201.4** (fetch + decapsulation) |
| KAS `false` | 0 (by definition) | n/a | n/a |

The spec says "until the new key state is complete for all remaining members". The KAS `true` figure measures something weaker than GK's, and the plot `e1_revocation_complete_ms.png` puts them together (KAS ≈ GK). `revocation_crypto_ms` and `revocation_ctrl_bytes` are cut at the same, earlier point. KAS `true` therefore excludes the N re-requests (wraps, registry calls and bytes) that the revocation epoch causes. ABE excludes the key-message upload and fetches and the publisher's re-encapsulation. GK includes all its wraps and pushes.

**Fix.** For every approach, compute three points:
- (a) publisher switched
- (b) all remaining members hold the credential (user key for ABE, which equals (c) for GK)
- (c) all remaining members hold the new DEK (first `key_update`/`key_received` for the new kid)

Report crypto and bytes up to (c). Keep KAS `false` as "no key change" (not plotted as 0 ms next to the others, or annotated). State that (c) for on-demand approaches includes waiting for the next message.

### C4. Pool artefacts dominate at N=20/50

**Evidence.**
- **Serialisation:** per-member median latency rises with the member's processing position (GK N=3: 2.03 / 2.87 / 3.08 ms; GK 100 Hz N=5: 2.45 → 5.17 ms; tls_only N=2: 1.06 / 1.09 ms). Protected processing costs about 0.4–0.8 ms per member copy, so at N=50 the last member's copy waits about 20–40 ms on every message. The protected-vs-tls_only gap then grows linearly with N purely from pooling.
- **Saturation:** GK at 100 Hz × N=5 (500 member-messages/s, the same load as N=50 at 10 Hz) ran the pool at **76.3 % mean / 79.5 % max** of its 1-CPU limit (`e0-gk-20261128t191049/resources.jsonl`). At N=50 there are also 50 TLS sessions, 50 paho threads and 50 flush threads. Because of the GIL, raising `CPUS_SUB_AUTHORIZED` would not help.
- **ABE:** decapsulations queue at about 22 ms × N, so about 1.1 s of 100 % CPU at N=50, on top of a ≈75 % base load. The backlog then drains with about 25 % headroom, which plausibly takes several seconds and can spill beyond the 2 s window into the all-message P95.

**Fix.**
1. Pilot N=50 for tls_only/gk/abe before the matrix. Accept it only if pool CPU stays below about 60 %, `lost` = 0 and there are no `publish_skipped` or `subscribe_timeout` events.
2. Otherwise split the pool into k containers of ≤10 members (same image, same per-container CPU limit; analysis divides by members per container), or drop N=50, or lower the rate for the N sweep.
3. Report member 0's latency and decapsulation (unqueued) as the per-client figure, and the cross-member spread as pool queueing (DECISIONS P4 already requires the latter caveat).

---

## Important findings

### I1. Distribution lag: phase artefact and reference point

- **Phase.** Rotation ticks are `t0 + k·period` (`services/rotation.py:266`) and publish deadlines are `t0 + k/rate` (`clients/publisher.py:66-72`). With period 30 s and rate 10 Hz, every rotation tick *is* a publish tick. The tick message still uses the old key, because the switch comes 4–29 ms later. The first new-kid message therefore always follows about 1/rate − δ later.
  - Measured: KAS lag 104.8–105.8 ms, of which 94.9–96.3 ms is "first `key_requested` − publisher switch". The actual request is about 6–7 ms.
  - ABE lag 148–153 ms, of which about 72 ms is waiting and about 75–81 ms is fetch plus queued decapsulation.
  - With a random phase the wait would average about 1/(2·rate), so the reported lag is biased about 2× upwards by the schedule.
- **Reference.** Measuring from the publisher's `key_update` hides the server-side generation time: GK's `/members` + N wraps (4.5 ms at N=50) and ABE's encapsulation (25 ms). DECISIONS P7 says the `rotation_started` reference "only GK has". That is **false**: `kas.jsonl` logs `rotation_started` and `epoch_created`, and the ABE publisher logs `rotation_started` (`keyproviders/abe.py:85`).

**Fix.**
1. Decompose the lag into (i) rotation start → publisher switch, (ii) switch → first new-kid publish (schedule; inherent only for pull), and (iii) first new-kid reception → last member holds it.
2. Report (i)+(iii) and the full lag, measured from `rotation_started`.
3. Offset rotation ticks by half a publish period (for example `t0 + k·period + 0.5/rate`) or seed-randomise the phase per repetition. That also gives fairness rule 6 something to control.

### I2. Control-plane byte and message conventions

`e0-*` breakdown (`ctrl.py`, 3 rotations):

- **ABE:** the counted 'in' total is 14499 B (the members' fetches). The publisher's `out keys/...` 4833 B to the broker is **not counted**, an undercount of 1/(N+1): 25 % at N=3, 17 % at N=5. MQTT SUBSCRIBE/UNSUBSCRIBE (and their acks) used for each per-kid fetch are not counted as messages, so ABE shows "3 messages/rotation".
- **GK:** 13 messages/rotation at N=3 = 4 pushes + 4 ack bodies + **4 empty 204 ack responses** (`services/http.py:102` logs `in` with 0 bytes) + 1 `/members` response. The GET `/members` *request* is not counted.
- **KAS:** 13 messages/rotation: the N+1 GET `/authorized` *requests* are not counted, but their responses are.
- **Framing excluded** (DECISIONS P3): each KAS key fetch is a full HTTP request/response with headers (typically a few hundred bytes), while GK and ABE pushes are SSE or MQTT frames. "Payload only" therefore understates KAS relative to the push approaches.

**Fix.**
1. Count each application message once at the receiver, including the broker as a receiver of ABE key messages (i.e. also count `out` events with `peer = broker`).
2. Do not count zero-length bodies as messages. Count an HTTP exchange as request + response consistently, and count MQTT SUB/UNSUB for ABE.
3. Additionally record wire bytes from `docker stats` `networks.*.rx_bytes/tx_bytes` per container on control-net and data-net (already in the stats stream the sampler reads, `controller/stats_sampler.py:330`) and report them as a secondary, framing-inclusive figure.

### I3. Fixed run order within each repetition

`run_matrix.plan` (lines 108–133) always runs, inside each repetition: tls_only n5, n20, n50 → gk → kas → abe n50 → E1 (gk first) → S. Interleaving by repetition protects against slow drift across the matrix, but an approach's position inside the block is fixed. Heat, Docker VM page cache or memory growth, and results-directory growth on the Windows bind mount are therefore confounded with approach. For example, `e1-gk` always follows the heaviest run (`e0-abe-n50`).

**Fix.** Seeded shuffle of the run order inside each repetition (seed = repetition), or reverse the order on alternate repetitions. Record the planned position in metadata and check that position has no effect.

### I4. Missing spec metrics

See the list under Q2. All are computable from events already logged; none needs a re-run.

### I5. N=20/50 never piloted

There is no recorded run with N > 5 (the highest is N=5 at 100 Hz).

**Risks:**
- Start-up: the 12 s margin includes `compose up`. Pool members start **sequentially** (`clients/subscriber.py:205-207`), each awaiting its provider's first key. For ABE at N=50 that includes 50 `/params` fetches and the authority issuing 50 user keys first (about 1.4 s).
- KAS at N=50 gets 51 cold handshakes at t0 (inside the warm-up).
- C4 saturation.

**Fix.** Pilot one repetition of each N=50 configuration. Gate it on: no `publish_skipped`, no `subscribe_timeout`, no `provider_start_timeout`, `lost` = 0, `rotations` = 3, `rotations_not_fully_distributed` = 0, pool CPU below about 60 %.

### I6. Per-client CPU and memory = container ÷ N

Pool memory is mostly the shared interpreter (charm, cryptography, pycose): 12–21 MB *per member* at N=2–3, so about 35–42 MB per container. Dividing by N makes per-client memory and CPU fall roughly as 1/N because of the fixed baseline (tls_only at N=2 already shows 0.69 %/member at 10 msg/s, i.e. 0.69 ms of CPU per message per member, mostly runtime).

**Fix.** Report the container totals and the **marginal** per-client cost: the slope of the container value across N ∈ {5, 20, 50}, or (container − tls_only container at the same N) ÷ N. Keep "÷ N" only because the spec asks for it, with a caveat.

---

## Minor findings

- **M1. Clocks.**
  - Event `ts_ns` come from the Docker VM clock, shared by all containers, so cross-container latencies are valid. `t0` (`run_experiment.py:173`) and `resources.jsonl` timestamps (`stats_sampler.py:337`) come from the Windows host clock.
  - The offset is unrecorded. I bounded it today at about −340 / +130 ms, which is negligible for 1 Hz CPU means over a 110 s window, but WSL2 time can step after host sleep or resume.
  - Fix: record the offset at start and end of each run (an in-container `time.time_ns()` probe with the minimum round trip over several tries), disable host sleep for the 8.7 h, and flag runs with any negative latency or with an offset change above 50 ms.
- **M2. Seeds.** The seed varies only the payload content and `msg_id`. Repetitions are identical workloads, so the CI reflects system noise only. State this. Rule 6 is satisfied, but the rotation and revocation phase are not seed-driven (see I1).
- **M3. Benchmark details.**
  - `abe_revocation` does n−1 keygens, while E1 re-issues N (pool of 5 remain after revoking the separate `sub-revoked`). Label the benchmark with "members re-issued".
  - With the matrix's 200 iterations, ABE rows have 20 samples and `abe_revocation` 6, so its P95 is effectively the maximum.
  - `_row` P95 uses `int(0.95·len)`, unlike `metrics._p95`.
  - There is no warm-up iteration (the median is robust, the P95 less so).
- **M4. Exposure quantisation.** Revocation at x.05 s with 10 Hz publishing means `exposure_s` ∈ {0, 0.05, 0.15, …}. ABE's exposed-message count steps from 1 to 2 when re-issue plus re-encapsulation crosses 50 ms → 150 ms (about 170 ms expected at N=5). Use `revocation_complete` (continuous) as the primary measure and exposure as the user-visible quantised consequence.
- **M5. TTL sweep.**
  - TTL ∈ {15, 30}. TTL 30 coincides with the epoch end (expected exposure about 20 s for both TTL 30 and TTL ≥ 30), so the sweep has a single informative point. Consider adding TTL 5 and 10.
  - KAS `true` × two TTLs is redundant (exposure is 0 either way): 20 runs, about 45 min. Keep one as a control, or reuse the time for more TTL values.
- **M6. Provenance.** `metadata.json` has image ids but no git commit or dirty flag. The matrix uses `--no-build` with `ztt-app:latest` and does not check that the image matches the checkout (it matches today, verified by md5). Record `git rev-parse HEAD` and `git status --porcelain`, and refuse a dirty tree for matrix runs.
- **M7. tls_only has no post-rotation baseline.** Compute its "post-rotation" windows at the same `t0 + k·period` ticks, so the post-rotation figures have a no-key-management reference.
- **M8. KAS `false`** shows `revocation_complete_ms` = 0 and zero bytes or CPU, but the revoked client's refused requests (about 1/s, held back by the backoff) do load KAS and the registry. Report "post-revocation refused-request load" for KAS `false`.
- **M9. Plots group only by approach (and N)** (`plots.py:202-217`), not by every `CONFIG_KEYS` field. A prefix that mixes configurations (pilot runs at other durations) would be pooled in the figures while the CSVs stay separate. Group the plots from `e0_summary.csv` rows.
- **M10. Host isolation.** No `cpuset` pinning. The host is shared, including other auditors today. CPU limits are CFS quotas inside a 12-vCPU WSL2 VM. Record host load (for example the VM `loadavg` at run start) and run the matrix on an otherwise idle machine on a high-performance power plan.
- **M11. ABE revocation "crypto at the key service"** excludes the publisher's re-encapsulation (about 26 ms). GK's server-side figure includes the publisher's wrap. Add the publisher-side crypto to every approach's revocation cost, or report it separately.

---

## Q3. Statistical validity

- **10 repetitions × 3 rotations:** adequate for per-run medians and means, giving 30 rotation samples per configuration for lag and first-message latency. For tail metrics, per-run P95 over about 1100·N messages is fine. Post-rotation tails are not (C1). 10 repetitions is at the low end of the spec's 10–30. Use 20 for the headline E0 rows if time allows (see the time estimate).
- **CI method:** a t-interval on per-run statistics (`analyze.ci95`; the df indexing checks out). It is reasonable for means of per-run medians. For skewed per-run P95s, add the median and IQR, or a bootstrap CI.
- **Independence:** the same host, back-to-back, with a fixed order inside each repetition (I3). There is no cooldown and no check for drift. Add a per-repetition sentinel (for example the tls_only N=5 latency per repetition) and test for a trend.
- **Seeds:** see M2.
- **Warm-up:** 10 s is adequate. The first rotation is at 30 s, cold epoch 0 and KAS's cold TLS fall inside the warm-up, and Python has no JIT. At N=50, also check that the first members did not start late (I5).
- **Clocks:** see M1. They are fine for latencies (one VM clock). The host clock is used only for `t0` and resource samples.
- **1 Hz `docker stats`:** fine for steady-state means over ~110 samples. It cannot resolve rotation bursts of 1–1000 ms. The per-rotation work figures (C2) should come from `crypto_op`/`kas_request` durations, as DECISIONS P5 already does for E1.
- **Pool CPU ÷ N:** see I6.

## Q4. Matrix defaults

| Item | Check | Verdict |
|---|---|---|
| E0 rotations | 30 / 60 / 90 s in `[10, 120]`, windows all full | 3 per run as intended. Full windows trigger C1. |
| E0 metrics that come out NaN | tls_only: post-rotation, lag, keygen, ctrl (no rotations). KAS: encap/decap. GK: `kas_request`. ABE: `dek_gen`. | Expected; document it. `keygen_cost` for KAS is "valid" but wrong (C2). |
| E1 revocation at 40.05 s | Phase 0.335, epoch end 60 < 85 | Good. Expected KAS `false` exposure about 5.05 s (TTL 15) and about 19.95 s (TTL 30). Not censored. GK's revoked subscriber times out after 10 s. All buffers stay within 1000. |
| E1 with N=5 | ABE re-issue about 5 × 27 ms + encapsulation 25 ms ≈ 170 ms | Fine. Exposure quantised (M4). |
| N=50 with ABE pool queueing at 1 CPU | Decapsulation queue about 1.1 s per rotation; pool near saturation | **At risk (C4, I5)** |
| S at 60 s, N=5 | Injections start at t0+10 s | Fine |
| 8.7 h estimate | Formula `12 + duration + 5 + 25` s per run. Measured smoke runs: 47–50 s for 15–20 s runs (≈32 s overhead vs 42 s assumed), so the real total is about 8.1 h plus N=50 start-up. | Realistic (8–9 h), if the host does not sleep and Docker Desktop stays up. Doubling to 20 repetitions for E0 only would add about 5 h. |

## Q5. Threats to validity the report must state

- **R1.** One host, Docker Desktop/WSL2 VM (12 vCPU); CFS `cpus = 1.0` per service; no pinning; no memory limits. The broker, key services and clients share the physical CPUs. Absolute latencies are LAN-free, single-host numbers.
- **R2.** The subscriber pool: N logical subscribers on one asyncio loop, one GIL and one CPU. Cross-member serialisation and ABE decapsulation queueing are testbed artefacts. Report member 0 or per-member figures. Per-client CPU and memory are container ÷ N, including a fixed baseline.
- **R3.** On-demand approaches (KAS, ABE) only learn of a new key from the first message that uses it. Distribution lag includes the wait for that message, which is about 1/rate under the aligned rotation/publish schedule (I1).
- **R4.** Revocation-cost definitions per approach (C3). KAS `false` has no key change by design. Its cost is the exposure (TTL- or epoch-bounded).
- **R5.** Control-plane bytes are application payload only, without TLS, HTTP or MQTT framing. Wire bytes favour push approaches more than the payload count suggests (I2).
- **R6.** Security-level mismatch: ABE on MNT224 (nominal ≈112-bit, lower under exTNFS estimates) vs 128-bit X25519/Ed25519/AES-256 elsewhere. The MNT224 vs BN254 choice changes ABE decapsulation by about 6× (DECISIONS P4).
- **R7.** ABE serialisation is uncompressed (larger ciphertext and keys, faster parsing). `abe_decap` times decryption only, not parsing.
- **R8.** Python implementations (pycose, charm/PBC, `cryptography`). Absolute crypto costs are not representative of C/embedded stacks. Ratios are more robust than absolute values.
- **R9.** Repetitions differ only in payload content (seed). Keys and nonces use OS randomness. The run order inside each repetition is fixed unless I3 is fixed.
- **R10.** The "crypto throughput" benchmark is identical for gk/kas/abe by design. tls_only's 4 µs excludes TLS record protection, which every approach also pays.
- **R11.** One topic, one publisher, QoS 1, 256 B, 10 Hz, period 30 s: results scale with rate and N in ways the sweep covers only for N.
- **R12.** Clock domains: host vs VM clock offset unrecorded (M1). It is used only for `t0` and resource windows.
- **R13.** GK revoked-subscriber rejection is `key_unavailable` after `key_wait_timeout_s` (it waits for a push that never comes). KAS and ABE refuse explicitly. This is a property of each approach, not a measurement difference.
- **R14.** Uncensored exposure requires the epoch end within the run (true for the defaults). KAS exposure with TTL ≥ period equals "until the epoch end".
