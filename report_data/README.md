# Report data: tables and plot inputs

This folder holds the data the report uses for its tables and figures. It is generated from the two collected data sets, nothing here is edited by hand:

```
python analysis/report_data.py            # --hosts Luis Pedro --out report_data
```

The generator reads only files tracked in git:
- `results_<host>_version/summary/m/runs.csv`
- `results_<host>_version/bench/bench.csv`
- each run's `metadata.json`
- each S run's `security.csv`

The raw JSONL logs are not needed. The 95 % confidence intervals are computed exactly as in `analysis/analyze.py` (Student t, 10 repetitions, n − 1 = 9).

## Which data set to use

| Data set | Host | State | Use in the report |
|---|---|---|---|
| **Luis** | i7-13620H, Docker Desktop 28.4 / WSL2 5.15, cgroup v1, 15.5 GiB | 220/220 runs complete, no publish gaps, revocation at 40.07–40.30 s in every E1 run | **Primary**: every table and figure |
| **Pedro** | 16 logical CPUs, Docker Desktop 29.7 (containerized) / WSL2 6.18, cgroup v2, 7.6 GiB | 220/220 runs complete, but **the VM paused for about 11 s roughly every 33 s** (203/220 runs affected; on average about 6 % of the E0 publish schedule was skipped). E1 revocations fired at 40.05–53.3 s instead of 40.05 s. | **Replication only**: rankings, security results and microbenchmark ratios. Do not quote its wall-clock E1 exposure or its CPU %. |

The two data sets come from the same code (commit `03e44bf`) and the same configuration matrix. Absolute latencies differ by about 10× between the hosts: at N = 5, the TLS-only median is 10.1 ms on Luis's host and 1.2 ms on Pedro's. The microbenchmark shows Pedro's CPU is about 1.7× faster. **Report absolute values as properties of the testbed; the comparison between approaches is the result.**

Why Pedro's E1 still replicates: the KAS cached-key exposure follows min(fetch + TTL, epoch end) − revocation time in every run, to within one VM pause. With TTL 15 s, both hosts give 50–51 messages decrypted after revocation. (Checked against the raw logs in `raw_logs_Pedro_version.zip`.)

## Files

### Data quality and set-up
| File | Content | Report use |
|---|---|---|
| `data_quality.csv` | Per host: platform, Docker/VM, image, collection window, runs ok, lost messages, publish gaps, E1 revocation timing, censored exposures, measured deliveries | Methodology paragraph "Data quality"; the testbed table |
| `cross_host.csv` | Every E0/E1 metric mean for both hosts, with the Luis/Pedro ratio | Replication paragraph |

### E0-A: steady state (no membership change)
| File | Content | Report use |
|---|---|---|
| `tables/<host>/T_E0A_latency.csv` | End-to-end latency, median and P95 (ms), per approach × N | Table: latency |
| `tables/<host>/T_bench.csv` | Microbenchmark: `pipeline` rows give the crypto throughput (msg/s per core) | Table: crypto throughput |
| `tables/<host>/T_E0A_resources.csv` | Mean CPU % and peak memory (MB) per container; the pool is shown per logical subscriber | Table: resources (optional) |
| `long/e0a_latency.csv` | Same data as the latency table, in long format: `metric, mean, ci95_low, ci95_high, median, min, max, runs` | Latency figure |

### E0-B: periodic rotation
| File | Content | Report use |
|---|---|---|
| `tables/<host>/T_E0B_post_rotation_latency.csv` | Latency of messages published in the 2 s after a rotation | Table or figure: rotation latency |
| `tables/<host>/T_E0B_key_update_overhead.csv` | Distribution lag, control bytes and messages per rotation, key-generation cost, KAS request handling, ABE encapsulation and decapsulation | Table: key-update overhead |
| `long/e0b_rotation.csv` | Same data in long format | Figures: distribution lag vs N, control bytes vs N |
| `long/bench.csv` | `gk_rotation` (N = 5/20/50), `kas_request_wrap`, `abe_encap`, `abe_decap`, `abe_keygen`, `abe_revocation` (N = 5/20/50) | Figure: key-operation cost vs N |

### E1: revocation
| File | Content | Report use |
|---|---|---|
| `tables/<host>/T_E1_revocation.csv` | For each of the 6 modes: revocation time, exposure (s and messages), time to revocation complete, key-service crypto, control bytes, P95 latency of the other members, and how the revoked subscriber is refused | Table: revocation |
| `long/e1_revocation.csv` | Same data in long format | Figure: exposure per mode |
| `e1_runs.csv` | One row per E1 run, for strip or dot plots that show the run-to-run spread | Figure: exposure per mode (individual runs) |

### S: security validation
| File | Content | Report use |
|---|---|---|
| `s_main_measurements.csv` and `tables/<host>/T_S_main_measurements.csv` | The planned measurements as rates: S1 plaintext recovery %, S2 unauthorized-decryption %, S3 rejection rate with the expected reason % (member rejections / injections × members) | Table: security summary |
| `tables/<host>/T_S_security.csv` | Pass counts for each test × approach (10 runs each) | Table: detailed S results (or an appendix) |
| `long/s_tests_per_run.csv`, `long/s_pass_counts.csv` | Per run and per test, with the parsed counts | Traceability |

## Metric glossary (definitions in `analysis/metrics.py`)

| Column | Unit | Definition |
|---|---|---|
| `lat_median_ms`, `lat_p95_ms` | ms | `published` → `accepted` per pool member, joined on `msg_id`, for messages published after warm-up (10 s). Median and P95 are taken per run; the tables give the mean over runs. |
| `lat_post_rot_*` | ms | The same, restricted to messages published in the 2 s after each rotation. A rotation is the publisher's first use of a new epoch key. |
| `distribution_lag_ms` | ms | Per rotation: from the publisher's first use of the new key until the last member holds it. Median over the run's 3 rotations. |
| `ctrl_bytes_per_rotation`, `ctrl_msgs_per_rotation` | B, count | Incoming control-plane messages (every participant), in the measured window, divided by the number of rotations |
| `keygen_cost_ms` | ms | GK: DEK + N wraps at the key server. KAS: DEK only. CP-ABE: one encapsulation at the publisher. Not like-for-like (see Limitations). |
| `kas_request_ms` | ms | KAS server-side handling time per granted key request |
| `exposure_s`, `exposure_msgs` | s, count | From the registry's `revoked` event to the last message the revoked subscriber accepted (by publish time), and the number of messages it accepted that were published after revocation |
| `revocation_complete_ms` | ms | From `revoked` to the new key state. GK: the publisher and every remaining member hold the revocation epoch. CP-ABE: new user keys and the publisher's first kid with the new member version. KAS rotate: the publisher's first use of the revocation epoch. KAS cached: 0, because no key state changes. |
| `revocation_crypto_ms`, `revocation_ctrl_bytes` | ms, B | Key-service crypto and incoming control bytes between `revoked` and `revocation_complete` |
| `revoke_offset_s` | s | Revocation time after t0. The plan is 40.05 s. |
| `schedule_missing_msgs` | count | Messages of the 10 Hz schedule not published in the measured window (VM pauses) |

## Known metric limitations to state in the report

These come from the 2026-11-29 audit. The fixes were not implemented before the data was collected.

- **Post-rotation P95 understates the wait.** Only the first message under a new key waits for the key. The 2 s window holds 20 messages per member, so the P95 can land on a message that did not wait. The CP-ABE effect is still visible because its wait is long.
- **`keygen_cost_ms` is not like-for-like.** KAS does its N wraps on demand, inside `kas_request_ms`.
- **`revocation_complete_ms` uses a different milestone for each approach.** For KAS rotate, it stops when the publisher switches keys, before the members hold the new key. Compare exposure across approaches, and compare completion time with this caveat.
- **Distribution lag includes waiting for the next publish tick.** Rotation ticks coincide with publish ticks, so part of the lag of the pull-based approaches (KAS, CP-ABE) is the wait for the first message under the new kid.
- **N = 50 measures the subscriber emulator too.** N logical subscribers share one single-threaded process limited to 1 CPU, and on Luis's host it saturates at N = 50.
- **Run order is fixed within each repetition** (tls_only → gk → kas → abe).
- **Per-subscriber CPU is the container's CPU divided by N,** so it includes the interpreter's fixed baseline.
