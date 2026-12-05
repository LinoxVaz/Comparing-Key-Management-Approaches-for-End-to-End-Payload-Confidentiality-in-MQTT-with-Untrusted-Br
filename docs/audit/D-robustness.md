# Audit D: Reliability, unattended-run robustness, reproducibility, CI health

Repo `CyberLab_FinalProject`, branch `phase-7-analysis`, commit `64e0776`. Read-only audit: nothing in the repo was modified, and docker compose was not run.

## What I checked and ran

- I read `controller/run_experiment.py`, `run_matrix.py`, `stats_sampler.py` and `security.py`; `analysis/metrics.py` and `analyze.py`; `bench/crypto_bench.py`; `docker-compose.yml`; `docker/Dockerfile`; `requirements/*`; `.github/workflows/ci.yml`; the integration `conftest.py`; `DECISIONS.md`; the Review Focus sections of all 9 plans; the phased design spec; and the git history (including `git log -p` of DECISIONS.md).
- **Host tests:** `.venv/Scripts/python -m pytest tests/unit/test_metrics.py tests/unit/test_analyze.py tests/unit/test_run_matrix.py -q` gave **35 passed**.
- **Image tests:** `docker run --rm ztt-app:test pytest -q` gave **317 passed, 82 deselected**. I ran it 4 more times with `--cpus 1` and all were green. With `--cpus 0.3` there was **1 failure** (`test_uncompressed_serialization_parses_fast`, a 5 ms wall-clock threshold).
- **Dry run:** `run_matrix.py --experiments E0 E1 S --reps 10 --dry-run` gave 220 runs, about 8.7 h.
- **Image vs code:** I hashed every `.py` file in `ztt-app:latest` (`f22b65b01aa8`, built 2026-11-29 20:05Z). All of `common/ pki/ clients/ keyproviders/ services/ bench/` are **byte-identical to the 64e0776 working tree**. The image in use matches the code, but nothing records that link (see I1).
- **Environment found:**
  - Host: AMD Ryzen 5 3600X (6 cores / 12 threads), 15.9 GB RAM, power plan "AMD Ryzen Balanced".
  - **Sleep and hibernate are both set to 900 s (15 min) on AC.**
  - Docker VM: Docker Desktop 4.99.0 (engine 29.9.3, compose v5.7.0), WSL 3.0.5.0, kernel 6.18.58.1, with 12 CPUs and 7.7 GB. It uses the containerd snapshotter. Docker Desktop AutoStart is off.
  - **Disk: C: is 98 % full, 25 GB free.**
- **Host vs VM clock, measured now:** offset −2 ms ± 5 ms (from `docker info` SystemTime bracketed by host time, RTT 10 ms).

---

## 1. Deferred-items triage

Every item that DECISIONS.md, the plans or the commit history defer. I found no extra deferred items in the git history beyond DECISIONS.md: commit bodies have none. The plans' Review Focus sections contain only items pinned by tests. Their pins exist, except 11 test names that were retired with `tests/spike` (see M10); each has a renamed equivalent in `tests/unit/`.

| # | Item | Phase | Still open? (evidence) | Fix before data collection? | Suggested fix |
|---|---|---|---|---|---|
| 1 | "The offset between the host and VM clocks is not recorded yet" | P1 | **Open.** `_metadata()` (run_experiment.py:114-130) has no offset. t0 comes from the **Windows** clock (`time.time_ns()` at :173), but containers read it on the **VM** clock. `resources.jsonl` `ts_ns` is host time (stats_sampler.py:91), and metrics.py filters it with the VM-anchored window. Spec line 210 ("all containers share the host clock") is false for the controller on Docker Desktop. | **Yes.** It is cheap, and it is the only way to detect or reject runs after a VM clock jump (sleep, Docker restart). It also keeps the CPU/memory window honest. | Record `{host_before, vm_SystemTime, host_after}` from `client.info()["SystemTime"]` at t0 and at the end of the run (RTT is about 10 ms). Flag a run when \|offset\| > 100 ms. Either take t0 as `host_now + offset + margin`, or take sampler timestamps from the stats JSON `read` field (VM clock). |
| 2 | "Open for P6": S1(b) `tls_only` canary in `mosquitto.db` needs a persistent session | P1 | **Closed.** Parked `rogue-store` session; `security.py:76-85` requires `store_session_parked` and queued ≥ published. | No | — |
| 3 | "Deferred to the phases that use them": registry and key services (P2b–P4), `sub-revoked` (P5), `sub-unauthorized` and `rogue` (P6), e2 stubs (P6) | P1 | **Closed.** All are in docker-compose.yml; `ROLE=stub` is handled in clients/main.py:30. | No | — |
| 4 | P2a deferred items: `protect()` raising before the first key, atomic `(kid, key)` swap, `BackgroundLoop.stop()` cancelling tasks, provider start failure logged | P2a→P2b | **Closed.** publisher.py:79-83 (`except KeyUnavailable` → `publish_skipped(no_key)`); aio.py:24-36. | No | — |
| 5 | P0 → P4: AC17 returns `None` on an unsatisfied policy; must become `KeyDenied` with no stdout print | P0 | **Closed.** `util.prune` runs first; `test_unsatisfied_policy_is_denied_without_print`. | No | — |
| 6 | P0 → P4: never trust the wire policy string | P0 | **Closed.** `test_policy_rebuilt_from_mv_not_wire`. | No | — |
| 7 | P0 → P2a: decode, type or alg failures → `malformed` | P0 | **Closed.** `test_alg_confusion_is_malformed`, `test_encrypt0_at_top_level_is_malformed`. | No | — |
| 8 | Process (P2a review): P6 must test topic binding with a fresh receiver; S3 must expect `replay` for live moved copies | P2a | **Closed.** `test_moved_topic_is_decrypt_failed`; `MUTATIONS["moved_topic"]="replay"`. | No | — |
| 9 | P3/P4: "the registry side that sends notifications is P5" | P3/P4 | **Closed** (P5 `Notifier`, `test_table_updated_before_notify`). | No | — |
| 10 | P0: "state the [BN254] estimate correctly in the report" | P0 | **Superseded:** P4 moved ABE to MNT224, and the report still has to state its estimate. DECISIONS P4 says MNT224 is "nominally about 112-bit" and rejects SS512 for "about 80 bits". Check that MNT224's post-exTNFS estimate does not undercut that rationale. | No (report item) | Check against the current pairing-security literature and word it in the report. |
| 11 | P3: cold first KAS request (50–60 ms, TLS handshake) falls in warm-up; shorter warm-ups must account for it | P3 | **Satisfied by config** (matrix `warmup_s=10`). Nothing guards it if `--warmup` is lowered. | No | Optional: `plan()` refuses `warmup_s < 5`. |
| 12 | P4: report must state that `abe_decap` times decryption only, and that pool queueing is not per-client latency | P4 | Report item. | No | Report text. |
| 13 | P2a: "Analysis must ignore `disconnected` at shutdown" | P2a | **Over-satisfied.** analysis/ never reads `disconnected` (grep), so **mid-run** disconnects are ignored too. | **Yes, as part of C2.** | Count `disconnected`, `stream_reconnect` and `connect_failed` events between t0 and t0+duration, and flag or mark the run incomplete. |
| 14 | P6 review: S3 correlates by `(publisher_id, seq)`; a QoS 1 redelivery could match a `replay` row | P6 | **Open** (security.py:119-123). | No. Pool members use clean sessions, so the broker does not redeliver after a reconnect. The risk is theoretical; document it. | Optional: log `sha256(payload)[:8]` in `injected` and in `rejected`, and match on it. |
| 15 | P6 review: rogue moved-topic and key-message targets are fixed to `telemetry/s1` / `telemetry/s0` (rogue.py:29, :85) | P6 | **Open.** | No. The matrix always uses the default `telemetry/s0`. | Derive them from `cfg.topic`, or have `plan()` assert `topic == "telemetry/s0"` for S. |
| 16 | P6 review: `evaluate` crashes on a truncated log or capture; "P7 must treat a missing security.csv as a failed run" | P6 | **Mostly closed.** `security._jsonl` (:36-39) and `read_capture` still raise. The exception escapes `run()`, so the matrix records `error` (retryable), no `result.json` is written, and metrics `_completeness` marks the run incomplete ("security.csv"). This fails safe. | No, but see I4 (retries hide attempts). | Optional: tolerant `_jsonl` and a row `S_evidence: fail (truncated)`. |
| 17 | P6: `sub-unauthorized` (gk/abe) connects late and sees about 150/207 messages and no injections | P6 | Limitation. | No | Document. |
| 18 | P7: "about 8.7 h … to be confirmed at the pilot" | P7 | **Open.** No pilot prefix under `results/summary/` (only `smoke`). The README pilot command uses `--n 5`, so **N = 50 is never piloted** (I9). | **Yes** | Pilot `--reps 1 --n 5 50` (or full N, 1 rep, about 52 min). Check timing, startup, logs, disk and lost counts. |
| 19 | P7: on-demand distribution lag includes waiting for the first message using the kid ("report must say so") | P7 | Report item. | No | Report text; optionally also a variant measured from the first `published` with the kid. |
| 20 | P7: 1 Hz sampling needs runs ≥ 60 s | P7 | **Satisfied** (E0 120 s, E1 90 s; S has no CPU metric). | No | — |
| 21 | P7: "data collection after the whole-project audit and a pilot" | P7 | **Open** (process). | **Yes** (this audit, then the pilot) | — |
| 22 | P1: mosquitto 2.1.4 warns about the ACL; future versions may refuse | P1 | Pinned by digest. | No | — |
| 23 | P1: a publisher not connected by t0 queues in paho and bursts later | P1 | Behaviour unchanged, and not flagged by the analysis. | **Yes, as part of C2.** | Flag a run if any client's `connected` / `subscribed` is later than t0, or any `subscribe_timeout` / `connect_timeout` occurs. |
| 24 | Spec/README: E2 "later" (stubs only) | spec | Open by design. | No | Document. |
| 25 | Spec §14 (line 321): optional `cpuset` pinning, "record the host specs" | spec | No cpuset. Host specs are **partial**: no CPU model, no RAM, no Docker Desktop, compose or WSL version. | **Host specs: yes** (I11, cheap). cpuset: no. | Record them in metadata. Document 6C/12T SMT and the 1.0-CPU quotas. |
| 26 | P5: "P7 groups by `config.experiment`, never by name" | P5 | **Closed** (analyze `CONFIG_KEYS`). | No | — |
| 27 | P2b: epoch 0 excluded from rotation metrics; `rotation_started`-based lag superseded | P2b | **Closed** (metrics `epoch > 0`; publisher `key_update` reference). | No | — |

**Fix before data collection = yes:** #1 (clock offset), #13 + #23 (folded into C2: flag disturbed runs), #18 + #21 (pilot including N = 50), #25 (host specs in metadata).

---

## 2. Unattended-run risks (220 runs, about 9 h, Docker Desktop / Windows 11)

### CRITICAL

**C1. The machine will go to sleep about 15 minutes into the run.**

Evidence:
- `powercfg /query`: STANDBYIDLE AC = 0x384 (900 s) and HIBERNATEIDLE AC = 0x384 (900 s).
- Neither the controller nor `docker compose` holds a Windows power request (no `SetThreadExecutionState` anywhere), and WSL/Hyper-V VMs do not reliably block idle sleep.
- Sleep suspends the VM in the middle of a run. On wake, the WSL VM clock is known to drift or jump, and the host `time.monotonic()` deadline in `c.wait` may expire. The best case is an `error` run.
- The worst case is a run that resumes and finishes with exit code 0 and all `stopped` events. It is then **aggregated as ok** with skipped publishes and multi-second latencies (see C2).
- Hibernate at 15 min ends the matrix outright. Docker Desktop AutoStart is off, so nothing resumes after a reboot.

Fix:
- **Code:** in `run_matrix.main` on Windows, call `ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)` (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) for the whole run, and reset it at the end.
- **Operator:** `powercfg /change standby-timeout-ac 0`, `powercfg /change hibernate-timeout-ac 0`, use the High performance plan, keep the machine on AC. Lid-close action "Do nothing" if it is a laptop.

**C2. A run disturbed during the measured window is still counted `ok`. Nothing checks for that.**

Evidence:
- `_completeness` (metrics.py:129-150) checks only: `result.json`, exit codes, a `stopped` at the end of each client log, the pool log count, `security.csv`, and "something published".
- Grep of `analysis/` and `controller/`: no use of `publish_skipped`, `subscribe_timeout`, `connect_timeout`, `provider_start_timeout`, `disconnected` or `stream_reconnect`.
- `lost` is computed but never gates the status.
- So any of these still lands in the means and CIs as an `ok` repetition:
  - a run where `compose up` took longer than the 12 s margin (t0 passed: publish_skipped, bursts from paho's queue)
  - a host stall (sleep, Defender scan, Docker hiccup)
  - a key-stream reconnect mid-run
  - a pool member that subscribed after t0
- This directly affects the correctness of reported numbers, especially at N = 50, which was never piloted.

Fix: an anomaly gate in `run_metrics`. Mark the run `incomplete` (reason recorded) when any of these holds:
- `publish_skipped` in [t0, t0+duration]
- published count in the window < 0.99 × rate × (duration − warmup)
- any pool `subscribed` (or publisher `connected`) later than t0, or any `*_timeout` event
- `disconnected` / `stream_reconnect` between t0 and t0+duration
- `lost > 0` in E0 (or above a small threshold)
- the host↔VM offset (#1) changed by more than 100 ms between start and end of the run, or `result.json.finished_ns − t0` exceeds duration + drain + 60 s

Then retry such runs (I5). Report how many were excluded and why.

### IMPORTANT

**I2. `docker compose` and `docker run` subprocess calls have no timeout.**

Evidence:
- `compose()` (run_experiment.py:88-93) calls `subprocess.run(...)` with no timeout. So do `scan_db_in_container` (security.py:158) and `run_bench` (run_matrix.py:245).
- Only `docker_available()` has a timeout (30 s).
- Docker Desktop is known to occasionally hang `compose up/down` after engine hiccups. One hang stalls the matrix forever, and the operator finds a frozen terminal in the morning.

Fix: `timeout=` on every call (e.g. run/up/down 300 s, stop/logs 120 s, db scan 120 s, bench 1800 s). Map `TimeoutExpired` to `error` and kill the subprocess.

**I3. No circuit breaker and no preflight: a systematic fault burns all 220 runs in minutes.**

Evidence:
- `run_matrix` (run_matrix.py:216-234) records `error`/`failed` and moves on. `docker_ok()` checks only that the daemon answers.
- Examples of systematic faults:
  - `ztt-app:latest` removed: `--no-build` then tries a pull and every run errors in about 5 s
  - disk full
  - broken bind-mount sharing
  - leaked networks exhausting the address pools (M12)
- Each one produces 220 `error` rows and a "finished" matrix.

Fix:
- **Preflight** at start: both images exist, and `ztt-app:latest` id equals the expected or recorded id; free disk ≥ 10 GB on the results drive; git tree clean (I1); no running `ztt` containers.
- **Breaker:** stop with `aborted` after 3 consecutive non-ok runs, and re-check free disk before each run.

**I4. Retries erase failures from the counts (survivorship), contrary to "nothing disappears silently".**

Evidence:
- A re-run moves the previous attempt to `results/_superseded/` (excluded by `SKIP_DIRS`).
- `_with_unrecorded_runs` reads matrix_status.csv with `drop_duplicates("run_id", keep="last")` (analyze.py:109).
- So a configuration that failed 3 times before passing shows `n_runs_total = n_runs_ok`. If failures correlate with an approach (ABE at N = 50 is the likely one), the report silently hides that.

Fix:
- Add `n_attempts` and `n_failed_attempts` per run_id (count the matrix_status rows) to `runs.csv`, and per configuration to the summaries.
- Keep `_superseded` attempts listed in a `attempts.csv`.

**I5. Matrix "ok" is not the same as analysis "ok": incomplete runs are never retried.**

Evidence:
- The matrix sets `ok` from exit codes alone (run_matrix.py:221-227), and `FINAL_STATUSES` includes `ok`.
- A run the analysis marks `incomplete` (truncated log with no `stopped`, nothing in the window, E1 without `revoked`, and every C2 anomaly once added) is therefore final and is never re-run.
- Failed and errored runs are also retried only on a manual second invocation, and the README does not tell the operator to do that after the matrix finishes.

Fix:
- After each run, call `run_metrics(load_run(dir))`; record `incomplete` (retryable) when its status is not `ok`.
- Add `--retries 1`: a second pass over non-final runs at the end of the invocation.
- Document "re-invoke once to retry".

**I6. The host↔VM clock is unmonitored (#1).**

Today's offset is about −2 ms, so this is fine right now. After any sleep, Docker restart or WSL time-sync glitch it is not.

What depends on the offset:
- the 12 s startup margin (`t0 = host_now + 12 s`, interpreted on the VM clock)
- the `c.wait` deadline (host monotonic)
- the resources window (host timestamps vs VM-anchored window)

Fix as in #1. Cheap, since `client.info()` is already called in `_metadata`.

**I7. Failure diagnostics are lost.**

Evidence:
- `compose(..., check=True)` raises `CalledProcessError`. Its message (run_matrix.py:229, truncated to 300 chars) contains only the command and the exit status; the captured **stderr is dropped**.
- `compose.log` holds `compose logs` output, which is empty when `up`, `run init-pki` or a network creation failed.
- After 9 h unattended, the operator cannot tell why runs errored.

Fix:
- Write `exc.stderr`/`stdout` and the traceback to `results/<run_id>/controller_error.txt`, and put the last 200 chars of stderr in the `error` column.
- Also tee the matrix stdout to a log file (operator checklist).

**I8. The benchmark can abort the whole night, and it is not reproducible as recorded.**

Evidence:
- `run_bench` uses `check=True` (run_matrix.py:245-248) and runs **before** the matrix (:282-283). A bench failure exits `main` before any run.
- It re-runs on **every** resume invocation unless `--no-bench`, overwriting `results/bench/bench.csv` (crypto_bench.py:132, mode `"w"`) under whatever conditions apply at that moment.
- It records no metadata (image id, host, iterations, date).
- The controller's docker invocation of the bench has never run end to end on this host (`results/bench/` does not exist).

Fix:
- Catch the failure, log it and continue (or run the bench after the matrix).
- Write `bench_metadata.json` (image id, docker info, git commit, args).
- Skip the bench when `bench.csv` exists for the same image id; write to `results/bench/<prefix>/`.

**I9. The pilot command never exercises N = 50.**

The README pilot is `--reps 2 --prefix pilot --n 5`. N = 50 is the heaviest case on every axis:
- startup: 50 mTLS MQTT connects, 50 SSE streams and 50 ABE keygens (about 1.5 s) inside the 12 s margin
- log volume: about 49 MB per run, about 4000 events per 2 s flush, through the Windows bind mount
- ABE: post-rotation decap queue 50 × 22 ms ≈ 1.1 s
- KAS: 50 near-simultaneous on-demand requests

Fix: pilot `--reps 1 --n 5 50` (or full N, 1 rep). Then check:
- every N = 50 `subscribed` < t0
- no `publish_skipped`, `lost == 0`
- wall time per run vs `RUN_OVERHEAD_S = 25`
- disk growth per run

**I13. A shared compose project and image tag let other activity corrupt the matrix.**

Evidence:
- `PROJECT = "ztt"` is fixed (run_experiment.py:35) and used by the integration tests, the smoke matrix, any pilot and the main matrix.
- Each run starts with `compose down -v --remove-orphans` over **all** profiles (:163-165). Any concurrent `pytest -m integration`, pilot, or another auditor's compose run kills or collides with the matrix run.
- The integration conftest rebuilds and retags `ztt-app:latest` unless `ZTT_SKIP_BUILD=1` (conftest.py:42-45). That silently changes the image mid-matrix: metadata would show a different image id per run, but nothing checks it.

Fix:
- Exclusive lock file (e.g. `results/.ztt.lock` with PID, via `msvcrt.locking` or `O_EXCL`) taken by `run()` and the matrix.
- The matrix pins the image id at start and refuses runs whose `client.images.get("ztt-app:latest").id` differs.
- Operator: no other docker activity during the run.

### Disk, memory, logs (estimates from measured file sizes)

- **Per-member event log:** about 810 B per message (4 events: received, accepted, crypto_op verify, crypto_op decrypt). From `e1-kas-…-kas1`: 243 KB per 300 messages.
  - E0 120 s: about 1 MB per member per run, so N = 50 ≈ 49 MB, N = 20 ≈ 19 MB, N = 5 ≈ 5 MB.
  - E0 total: about 2.7–2.9 GB. E1: about 0.26 GB. S (incl. capture and db): about 0.16 GB. `runs/` PKI: well under 0.2 GB.
  - **Total about 3.5 GB** on C:, which has **25 GB free (98 % full)**. Fine, but no margin for a Windows update download plus VHDX growth. Operator: free ≥ 10 GB more; `docker builder prune` reclaims 1.3 GB of build cache.
- **Docker side:**
  - Containers, networks and anonymous volumes (mosquitto's `VOLUME /mosquitto/log`) are removed by `down -v` each run, and by the pre-run `down` after a crash. `docker system df` now: 0 volumes, 1 unrelated container.
  - `_superseded` grows only on re-runs.
  - Container json-file logs vanish with the containers. `compose.log` is small (about 3 KB at N = 2; mosquitto `log_type information` adds about 1 line per connect, around 60 lines at N = 50).
- **Memory:**
  - VM: 7.7 GB, ample (about 6–8 containers, pool < 0.5 GB at N = 50).
  - Host: the controller per run is small; a new `docker.from_env()` per run is never closed (M5).
  - The final `write_summary` parses each run's JSONL in turn. An N = 50 run is about 240 k dicts (around 300–500 MB peak), with about 3.5 GB of JSON parsed in total, so expect several minutes. With 16 GB on the host and 8 GB given to WSL, close other heavy apps.
- **Bind-mount I/O:**
  - Every pool member does open/append/close every 2 s on a Windows path served into WSL2 over 9P. At N = 50 that is about 25 file ops/s and about 1 MB/s.
  - Windows Defender scans each closed file on the host CPU, which the VM shares. Operator: add a Defender exclusion for the repo directory.
  - See M1 for the fairness side.

### Interrupt, kill and resume (verified by reading the code)

- **Ctrl+C during a run:** `KeyboardInterrupt` is not caught by `except Exception`. The `finally` block in `run()` runs `compose stop`, `logs` and `down`. No status row is written, so the run re-runs on resume, and its old directory is moved to `_superseded`. Correct.
  - On Windows, Ctrl+C during `c.wait` is delivered only when the pipe wait returns (npipe `WaitForSingleObject` with the remaining timeout, up to about 200 s). M11.
- **Controller killed** (window closed, VS Code restart, reboot):
  - No `finally` runs. Services (broker, registry, key service) keep running until the next start's `compose down` removes them. `result.json` is missing, so the run counts as incomplete and is re-run on resume. Correct.
  - A kill exactly while `metadata.json` or `result.json` is being written leaves partial JSON. `load_run` calls `json.loads` with no `try` (metrics.py:75, :82), so `analyze` crashes on the whole summary (M2).
  - A partial last row in `matrix_status.csv` is harmless (its status is not final, so the run re-runs).
- **Transient init-pki or `compose up` failure:**
  - `CalledProcessError` → `finally` cleanup → matrix `error` → the matrix continues. No retry in the same invocation (I5); stderr lost (I7).
  - A failure after `metadata.json` exists (`up` fails) leaves a directory without `result.json`, which shows as incomplete in `runs.csv`. Correct.
- **Docker Desktop restart or crash mid-run:**
  - `c.wait` raises → `error`. The next iteration's `docker_ok()` waits up to 10 min, then aborts. Good.
  - The WSL clock after a VM restart is unverified (I6).
  - Docker Desktop auto-update or **Resource Saver** can trigger this. Operator: disable auto-update and Resource Saver.
- **Windows Update:** a forced restart outside active hours, i.e. exactly overnight. Operator: pause updates and check there is no pending reboot.
- **Port and network exhaustion:**
  - No published ports. 2 internal networks per run, removed by `down`.
  - Only if `down` fails repeatedly do they leak toward address-pool exhaustion, after which every run fails. Covered by the I3 breaker and M12.
- **c.wait timeouts:** the deadline is margin + duration + drain + 60 s, generous. The npipe timeout works (docker-py `NpipeSocket.settimeout`, checked). A hung client becomes `error` and is retried on the next invocation.
- **t0 vs containers:** see I6. With an offset of a few ms the 12 s margin is ample at N ≤ 20. **Unverified at N = 50** (I9).

---

## 3. Reproducibility

**Pinned:**
- base image tag `python:3.12.16-slim-bookworm`
- charm commit `1ff5c05e…`
- PBC 1.0.0
- mosquitto by digest `sha256:fa1217…`
- direct pip dependencies in `requirements/*.txt` (`app.txt`: pycose, cbor2, cryptography, paho, PyYAML, fastapi, uvicorn, sse-starlette, httpx)
- seeds (`seed = rep`; they drive only `msg_id`, uuid5, and payload values; keys and IVs use OS randomness by design)
- the plan, which is deterministic (`plan()` order and ids are fixed and covered by tests)

**I10 (Important, for rebuilds and the report).** These are not pinned:
- **Transitive pip dependencies.** The image currently has, unpinned: starlette 1.10.0, pydantic 2.14.4 / pydantic_core 2.50.5, anyio 4.16.0, h11 0.16.0, httpcore 1.0.9, cffi 2.1.1, **pyparsing 3.3.3**, plus asn1crypto, certvalidator, oscrypto, ecdsa, opentelemetry-api and others.
  - pyparsing matters most: charm's policy parser depends on it and already emits deprecation warnings. pyparsing 4 would break ABE on a rebuild.
- charm's build dependencies (setuptools from the base image's pip).
- **Base image digest:** the tag can be re-pushed with Debian updates.
- apt packages: libgmp10, libssl3, build-essential.
- **PBC tarball:** downloaded over HTTPS from crypto.stanford.edu with **no checksum**.
- **Host side:** requests, urllib3, pywin32, contourpy, pillow and others are unpinned. The host Python is 3.13.14 (Microsoft Store build) vs 3.12 in CI and in the image.

Fix:
- `docker run ztt-app:latest pip freeze > requirements/app.lock` and install with `-c`, or `--require-hashes`.
- `ARG PYTHON_IMAGE=python:3.12.16-slim-bookworm@sha256:…`
- `echo "<sha256>  pbc-1.0.0.tar.gz" | sha256sum -c`
- a host `requirements/host.lock`
- **Archive the exact image** with the data: `docker save ztt-app:latest | gzip > ztt-app-f22b65b01aa8.tar.gz`, or push it to a registry by digest. Since the image id is recorded per run, this makes the dataset reproducible regardless of the lock files.

**I1 (Important).** No git commit is recorded; the image is not linked to the code; resume does not check code identity.

Evidence:
- `grep rev-parse|commit` over `controller/` and `analysis/` finds nothing. `metadata.json` has no commit, dirty flag or diff hash.
- The image has no labels (`Config.Labels = null`).
- `_same_config` compares only `RESUME_KEYS` (run_matrix.py:43-45, 169-176). Changing code or defaults (e.g. `key_wait_timeout_s`, `payload_bytes`, `denial_backoff_s`, which are not in `RESUME_KEYS`) and rebuilding between two invocations silently mixes versions. analyze would split groups only where `CONFIG_KEYS` differ, never for a code change.

Fix:
- Record `git rev-parse HEAD`, `git status --porcelain` (refuse to start the matrix when dirty, or record the diff hash) and the image id in metadata.
- Build with `--label org.opencontainers.image.revision=$(git rev-parse HEAD)` and check that the label equals HEAD at preflight.
- Add `git_commit` and `image_id` to `RESUME_KEYS`.

**I11 (Important, cheap). `metadata.json` is not enough to describe the setup in the report.**

What it records: `platform.platform()`, machine, `os.cpu_count()` (12), host Python, docker engine version, VM NCPU and memory, kernel, OS, cgroup version, image ids, t0, the full config and the scenario.

What is missing:
- host CPU model (AMD Ryzen 5 3600X, 6C/12T) and host RAM (15.9 GB)
- power plan
- **Docker Desktop version** (4.99.0, from `client.version()["Platform"]["Name"]`)
- compose version (v5.7.0) and WSL version (3.0.5.0)
- docker SDK version and host `pip freeze`
- git commit (I1) and clock offset (#1)
- startup margin (`startup_margin_s` is not in config)
- the MatrixSpec and command line
- image `RepoDigests` (with the containerd snapshotter the "id" is the index digest; on the classic store in CI it is the config digest: M14)

Fix: add these. Write them once per matrix in `results/summary/<prefix>/matrix_metadata.json`, and per run where they can change.

**Determinism:** planned runs are deterministic, and resume reuses ids. One caveat: the order within each repetition is fixed (`tls_only` n5 → n20 → n50 → gk … → abe, then E1, then S), so position effects such as thermal state after N = 50 or Defender backlog always hit the same configurations (M6).

---

## 4. CI and test health

- **CI vs code, dependencies:** consistent.
  - The unit job builds target `test` (installs `requirements/test`, `controller` and `analysis` reqs) and runs pytest inside it.
  - The integration job installs the same host deps as the README on Python 3.12 and builds target `app`.
  - `pytest -m integration` overrides the `addopts -m "not integration"`: the last `-m` wins.
- **Integration duration vs the 30 min timeout (I12, Important).** Fixtures:
  - tls_only, gk, kas, abe: 4 runs
  - E1 × 4
  - S × 4
  - matrix smoke × 3 runs
  - broker stack plus 3 key stacks

  At margin + duration + drain + about 20 s overhead each, that is about 960 s ≈ **16 min of testbed time**. Add the image build (a GHA cache hit takes 1–2 min; a **cache miss recompiles PBC and charm, several minutes**) and the pip install of pandas, numpy and matplotlib. ubuntu-latest has 4 vCPUs for public repos and **2 vCPUs for private ones**, with 6–8 containers each limited to `cpus: 1.0`, so runs are slower than the 14 min seen locally. I could not query run history (`gh` is not installed).

  Fix: `timeout-minutes: 45–60`, or split the integration tests into a job matrix per test module.
- **GHA cache (M9):** both jobs write `cache-to: type=gha,scope=app,mode=max` with different targets. The integration job's export overwrites the unit job's, so the test-stage layers rebuild on the next push. Use `scope=app-test` and `scope=app`, or make integration `cache-from` only.
- **Flaky tests (M7):** stable at `--cpus 1` (5/5 green). Under `--cpus 0.3`, `tests/unit/test_abe.py::test_uncompressed_serialization_parses_fast` (`< 0.005 s` per parse) **failed**. Other wall-clock thresholds that are fine on CI today but are flake candidates on noisy runners:
  - test_aio.py:30 (`< 1.0 s`)
  - test_receiver.py:163 (`< 0.9 s`)
  - test_registry.py:159 (`< 1.0 s`)
  - test_abe_provider.py:291 (`< 0.5 s`)
  - test_publisher.py:54 (`8 <= skipped <= 11`)

  Fix: relative thresholds (compressed vs uncompressed ratio), or generous margins.
- **Silently skipped tests (M8):** `tests/integration/conftest.py:31-37` skips every integration test when `docker info` fails. In CI that would turn into a green job with 0 tests run. Fix: fail when `CI=true` (or `ZTT_REQUIRE_DOCKER=1`).

  No `importorskip`, `xfail` or platform-conditional tests exist.
- **Windows-only / Linux-only behaviour:**
  - Unit tests run only on Linux (in the image). The three host-side test modules pass on Windows (35/35).
  - Windows-specific controller paths are **not covered in CI**: npipe client, `Path.rename` in `_supersede` (fails with `PermissionError` if Defender, the indexer or an editor holds a file), the cp1252 default in `subprocess(text=True)` (M4), and the Windows `-v C:\…` bind in `run_bench`.
  - Linux-specific: root- or uid-1883-owned files under `runs/` and `results/` (handled by the in-container db scan). The local Windows integration run covers Docker Desktop.

### MINOR

- **M1. Logging-cost asymmetry.** In the pool, `tls_only` logs 2 events per message per member while protected approaches log 4 (two extra `crypto_op`). The 2 s flush (`json.dumps` under the GIL, then append over 9P) is therefore about half as costly for the baseline, and grows with N. This can add periodic latency spikes to P95 at N = 50. The three protected approaches are equal among themselves. Measure it in the pilot (P95 at N = 50 with and without a named volume for `results/`) and document it.
- **M2.** Non-atomic writes of `metadata.json` and `result.json`, and strict `json.loads` in `load_run`. Fix: write a `.tmp` file then `os.replace`; on a parse error mark the run incomplete instead of crashing.
- **M3.** `security_summary` (analyze.py:85-100) counts S runs of any status, including incomplete and failed-exit runs, as long as `security.csv` exists. Fix: filter to runs with a final status, and report how many were excluded.
- **M4.** `subprocess.run(text=True)` uses the cp1252 locale on Windows (Python 3.13). Bytes 0x81/0x8D/0x8F/0x90/0x9D in compose output (e.g. U+201D) raise `UnicodeDecodeError`, which turns a good run into `error`. Fix: `encoding="utf-8", errors="replace"`.
- **M5.** `docker.from_env()` per run is never closed, and sampler stats generators are abandoned on `break`. These are handle or thread leaks over 220 runs; probably harmless. Fix: `client.close()` in `finally`.
- **M6.** Fixed configuration order within each repetition. Fix: a seeded shuffle per repetition (`random.Random(rep)`); ids and resume are unaffected.
- **M10. Docs drift:**
  - README says "bench_summary.csv with `--bench`", but the flag is `--no-bench` and the bench runs by default.
  - DECISIONS cites `tests/spike/test_abe_spike.py::test_ac17_serialization_roundtrip`, `test_ac17_unsatisfied_policy_returns_none_and_prints`, `test_ac17_tampered_wire_policy_yields_wrong_element_silently` and `test_kid_uses_standard_cose_kid_label`; the P0 and P1 plans cite `test_seq_uint64_max_roundtrip`, `test_verify_with_wrong_key_fails`, `test_wrong_topic_aad_fails`, `test_wrong_key_fails` and `test_plaintext_pipeline_rejects_garbage`. None exist any more. Renamed equivalents exist: `test_seq_uint64_bounds`, `test_wrong_key_bad_signature`, `test_wrong_topic_or_key_decrypt_failed`, `test_kid_under_cose_label_4`, `test_plaintext_rejects_garbage`, `test_policy_rebuilt_from_mv_not_wire`, `test_unsatisfied_policy_is_denied_without_print`.
  - Spec line 210 ("containers share the host clock") is not true for the controller on Docker Desktop.
- **M11.** Ctrl+C on Windows can take up to about 200 s to land during `c.wait`. A second Ctrl+C during `finally` leaves containers running; they are cleaned up at the next start.
- **M12.** Add `docker network prune -f --filter label=com.docker.compose.project=ztt` to the pre-run cleanup.
- **M13.** The 8.7 h estimate excludes the benchmark (`abe_iters = 20`, a few minutes), the per-run `docker info` check and the S db scan. Negligible.
- **M14.** Image-id semantics differ: under the containerd snapshotter the recorded mosquitto "id" equals the index digest; on the classic store it is the config digest. Record `RepoDigests` too.
- **M15.** Payload size: kids differ only by approach name (about 1–3 bytes difference; DECISIONS P7 says so). Fine; just state it.

---

## Operator checklist (before starting the 220-run matrix)

1. **Power:**
   - `powercfg /change standby-timeout-ac 0`
   - `powercfg /change hibernate-timeout-ac 0`
   - High performance plan; on AC; lid action "Do nothing"
   - verify with `powercfg /query SCHEME_CURRENT SUB_SLEEP`
2. **Windows Update:** pause updates (7 days); no pending restart; Delivery Optimization off.
3. **Docker Desktop:**
   - turn off "Automatically check for updates" / auto-download
   - turn off Resource Saver
   - do not change resources (keep 12 CPUs / 7.7 GB, which are recorded)
   - restart Docker Desktop **before** the run, so the VM clock is fresh
4. **Exclusive machine:**
   - no integration tests, `docker build`, `docker system prune -a`, other compose projects, or other auditors' docker activity during the run
   - close the browser, IDE indexing and similar heavy apps
5. **Defender:** add an exclusion for `C:\Users\Luis\Documents\Universidade\CyberLab_FinalProject\results` and `\runs`, and exclude them from Windows Search indexing.
6. **Disk:** C: is 98 % full (25 GB free). Free at least 10 GB more (e.g. `docker builder prune` frees 1.3 GB, then empty temp folders). The matrix needs about 3.5 GB.
7. **Code and image identity:**
   - `git status` clean at the intended commit; note the commit hash
   - `docker image inspect ztt-app:latest --format '{{.Id}}'` = `sha256:f22b65b01aa8…`, which I verified as byte-identical to 64e0776 sources
   - `docker save ztt-app:latest | gzip > ../ztt-app-f22b65b01aa8.tar.gz` for archival
8. **Pilot first** with N = 50 included (I9):
   - `python controller/run_matrix.py --experiments E0 E1 S --reps 1 --prefix pilot --n 5 50`
   - inspect `runs.csv`: `lost`, `publish_skipped`, every `subscribed` before t0, seconds per run vs plan, MB per run
9. **Terminal:**
   - run from a standalone PowerShell window, not the VS Code integrated terminal
   - tee the output: `… 2>&1 | Tee-Object -FilePath results\matrix-m.log`
   - record the clock offset before and after (`docker info` SystemTime against host time)
10. **After it finishes:** run the same command **once more** to retry `failed`/`error` runs (no automatic retry exists). Then run `python analysis/analyze.py --prefix m`, and check `matrix_status.csv` for repeated attempts per run id, since the summaries hide them (I4).
