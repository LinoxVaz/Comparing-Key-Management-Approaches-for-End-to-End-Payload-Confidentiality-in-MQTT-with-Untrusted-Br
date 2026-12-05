# A: spec conformance table (IMPLEMENTATION_SPEC.md §1–§15, README §4–§6)

Repo: `CyberLab_FinalProject`, branch `phase-7-analysis`, commit `64e0776` (read-only audit, 2026-11-29).

**Evidence base**
- Unit tests in the image: `MSYS_NO_PATHCONV=1 docker run --rm ztt-app:test pytest -q`. Result: **317 passed, 82 deselected** (the 82 are integration tests).
- Host analysis tests: `test_metrics.py`, `test_analyze.py` and `test_run_matrix.py`. Result: **35 passed**.
- Integration tests (82 collected) were **not re-run**, because docker compose was forbidden. Their evidence is the recorded run directories that the latest integration batch left under `results/` (2026-11-29, 20:41–20:55, all with `result.json` `ok: true`):
  - `e0-{tls_only,gk,kas,abe}-*`
  - `e1-{gk,kas,abe}-*`
  - `s-*-*`
  - `*-broker`
  - `*stack`
  - `smoke-*`

  I re-computed metrics from those runs with `analysis.metrics`.
- "Recorded run" below means one of those directories.

**Status legend**

| Status | Meaning |
|---|---|
| I | Implemented: a code location plus a test or a recorded run that shows it |
| DD | Deviated, and the deviation is documented in DECISIONS.md |
| DU | Deviated, and the deviation is not documented in DECISIONS.md |
| P | Partial |
| M | Missing |
| E2 | N/A, deferred to E2 |

Line numbers refer to the files at `64e0776`.

**Counts (262 rows):**

| Status | Rows |
|---|---|
| I | 207 |
| DD | 31 |
| DU | 6 |
| P | 15 |
| M | 2 |
| E2 | 1 |

---

## §1 Project goal

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 1 | Three approaches (gk, abe, kas) plus the tls_only baseline exist | I | `common/config.py:13`; factories `common/pipeline.py:325-372`; `test_factories_{tls_only,gk,kas,abe}`; recorded `e0-*-20261129t20*` runs ok | – | |
| 1 | Everything except key management constant (AES-256-GCM, COSE, Ed25519, seq replay, mTLS) | I | `common/envelope.py:78-101`, `common/replay.py`, `common/tls.py:12`; `test_seal_open_roundtrip`; bench pipeline rows equal for gk/kas/abe | P7 (bench) | |
| 1 | E0 mandatory | I | recorded `e0-*` runs; `analysis/metrics.py` E0 block | – | Only short integration runs so far; full repetitions: see §15 |
| 1 | E1 mandatory | I | recorded `e1-{gk,kas0,kas1,abe}` runs; `test_e1_run.py` (24 tests) | P5 | |
| 1 | S mandatory | I | recorded `s-*/security.csv` all pass; `test_s_suite.py` | P6 | |
| 1 | E2 later, hooks only | E2 | see §11 | P6 | |
| 1 | Out of scope not implemented (transport variants, metadata privacy, DoS, adversary proxy, multi-broker, HKDF ratchets, LKH/MLS, ABAC, OAuth/ACE, Prometheus/Grafana/cAdvisor) | I | Confirmed absent: `requirements/*.txt`; no such modules. HKDF appears only as the KEK derivation in `common/wrap.py:23-25`, which is not a ratchet | – | |

## §2 Threat model

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 2 | Broker untrusted; never receives key material | I | `docker-compose.yml:41` (data-net only), `:45` (mounts only its certs); `test_mosquitto_secrets_isolation`; S1a/S1b canary=0 (recorded) | P1 | The broker carries ABE key messages, but they are ABE ciphertext (allowed by §6.2) |
| 2 | Broker never attached to control-net | P | Config is correct: `docker-compose.yml:41` | – | **No test asserts it.** Only the rogue has one (`test_rogue_is_data_net_only`). Add a compose-parsing unit test |
| 2 | Rogue: records, injects altered, forged and replayed messages | I | `clients/rogue.py:211-300`, `clients/rogue_mutations.py`; `test_plan_injections_unique_correlation`, `test_each_mutation_yields_expected_reason`; S3 rows pass | P6 | |
| 2 | Trusted parties' compromise out of scope | I | scope statement; nothing to implement | – | |
| 2 | Access control cryptographic; ACLs permissive on purpose | I | `mosquitto/acl:2` (`pattern readwrite #`); S2/S3 pass with this ACL | P1 | |

## §3 Fairness rules

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 3.1 | One payload pipeline; approaches differ only by KeyProvider | I | `common/pipeline.py:113-284` shared; factories `:325-372`; `test_factories_*`; bench pipeline ≈430 µs for all three protected approaches | P2a, P3, P7 | |
| 3.2 | Same payload, rate, QoS, N, rotation, CPU/mem limits and duration per experiment | I | `controller/run_matrix.py:103-106` (`base()`), `:111-133`; `test_default_spec_covers_the_spec_sweeps`, `test_compose_env_cpu_limits` | P7 | No memory limit is configured for any service (equal, but unlimited). Worth stating in the report |
| 3.3 | Same client image for every role; role via env vars | I | `docker-compose.yml:10-20` (`x-app`, `ROLE`); `clients/main.py:14-37`; `metadata.json` records one `ztt-app` image id | P1 | Services use the same image as well |
| 3.4 | No debug logging, print or sync disk I/O on the hot path; buffer and flush async | I | `common/eventlog.py:257-285`; `test_emit_does_not_touch_disk`, `test_unsatisfied_policy_is_denied_without_print`; `services/http.py:113` (`access_log=False`) | P0, P4 | Shutdown flush is broken for the key services; see §10.1 finding F1 |
| 3.5 | Exclude warm-up (default 10 s) from all metrics | I | `common/config.py:37`; `analysis/metrics.py:170-174, 232, 246, 257, 276`; `test_warmup_excluded_and_losses_counted`, `test_key_costs_exclude_warmup_and_epoch0` | P7 | |
| 3.6 | Every random choice seeded from the run config | DD | Seeded: `common/telemetry.py:185-190`. Keys and IVs use OS randomness; `test_payload_deterministic`, `test_msg_id_depends_on_seed_and_seq_only` | P1, P2a | Rogue injection choice is deterministic (no RNG) |

## §4 Tech stack

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 4 | Python 3.10+, one pinned version for all images | DD | `docker/Dockerfile:5` (`python:3.12.16-slim-bookworm`) | P0, P1 | The host controller runs 3.13 (metadata). It is not an image, so this is fine |
| 4 | paho-mqtt 2.x, `CallbackAPIVersion.VERSION2` explicitly | I | `requirements/app.txt` (`paho-mqtt==2.1.0`); `clients/mqtt.py:25` (the only `Client()`); recorded runs connect | – | |
| 4 | `eclipse-mosquitto:2`, official and unmodified | DD | `docker-compose.yml:39`, pinned by digest (mosquitto 2.1.4) | P1 | |
| 4 | `cryptography` for AES-GCM, Ed25519, X25519, HKDF, X.509 | I | `common/wrap.py`, `common/envelope.py`, `pki/init_pki.py`; `test_wrap_roundtrip`, `test_certs_chain_to_ca` | – | |
| 4 | pycose 1.x `Enc0Message`(A256GCM) + `Sign1Message`(EdDSA) | I | `requirements/app.txt` (`pycose==1.1.0`, `cbor2==5.6.5`); `common/envelope.py:83-97`; `test_seal_open_roundtrip` | P0 | |
| 4 | charm-crypto AC17 from GitHub source in a dedicated stage; record the choice | DD | `docker/Dockerfile:10-37` (commit pinned); `common/abe.py:20,27`; `test_group_is_mnt224`, `test_encap_decap_roundtrip` | P0, P4 | MNT224 group; one image rather than a separate "services image (charm stage)" |
| 4 | FastAPI + uvicorn with TLS client-cert verification; SSE via sse-starlette | I | `services/http.py:93-122` (`CERT_REQUIRED`, `PeerCertH11`); `test_client_without_cert_refused`, `test_client_cn_reaches_handler` | P2b | |
| 4 | Compose profiles; host controller via the Docker SDK | DD | `controller/run_experiment.py:78-93` (compose CLI), `:158-188` (SDK); `test_compose_env_profiles` | P1 | Uses the compose CLI plus the SDK |
| 4 | pandas + matplotlib | I | `analysis/analyze.py`, `analysis/plots.py`; `test_write_summary_files` | – | |
| 4 | pytest | I | 317 + 35 passing | – | |

## §5.1 Networks

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 5.1 | Two networks, both `internal: true` | P | `docker-compose.yml:229-233` | P1 | Config only, no test |
| 5.1 | Membership: data-net = mosquitto + clients; control-net = registry, key service, clients; broker never on control | P | `docker-compose.yml:25,41,111,132,154,176,198` | – | Only the rogue's membership is tested (`test_s_suite.py:66`). Add a unit test over `docker-compose.yml` |
| 5.1 | Controller on the host, Docker API only, never joins a network | DD | `controller/run_experiment.py`; no `ports:` anywhere in compose | P1 | Uses the compose CLI, as documented |
| 5.1 | Timed events from the scenario file, not runtime commands | I | `services/registry/app.py:344-366`; `test_scheduler_applies_at_t0_and_skips_after_end` | P5 | |

## §5.2 Services and secrets isolation

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 5.2 | init-pki generates CA, X.509, Ed25519 and X25519 for every identity, one subdirectory each | I | `pki/init_pki.py:103-132`; `test_all_identities_created`, `test_sign_and_wrap_key_types`, `test_certs_chain_to_ca`, `test_cn_and_san` | P1 | |
| 5.2 | init-pki: client image, no network | I | `docker-compose.yml:28-35` (`network_mode: none`) | – | |
| 5.2 | init-pki profile "always"; writes to a volume | DD | profile `init`, run by the controller (`run_experiment.py:172`); bind mount `runs/<id>/pki` | P1 | |
| 5.2 | registry: control-net, CA trust anchor + authorization server, applies scheduled changes, notifies the key service | DD | `services/registry/app.py:249-413`; `test_table_updated_before_notify`, `test_validity_range`, `test_revoked_subject_not_authorized_nor_member`; recorded `registry.jsonl` `revoked` / `notified` | P1, P2b, P5 | The registry holds only `ca.crt`. The CA key is in `pki/ca-private`, mounted nowhere, and init-pki issues every certificate |
| 5.2 | gk-server: profile `gk`, control-net | I | `docker-compose.yml:62-74`; `test_compose_env_profiles`; recorded gk runs | – | |
| 5.2 | abe-authority: profile `abe`, "services image (charm stage)" | DD | `docker-compose.yml:90-102` (same `ztt-app` image) | P1 | |
| 5.2 | kas: profile `kas`, control-net | I | `docker-compose.yml:76-88`; recorded kas runs | – | |
| 5.2 | mosquitto: data-net, always | I | `docker-compose.yml:37-46` | – | |
| 5.2 | publisher: data + control, always | I | `docker-compose.yml:104-123` | – | |
| 5.2 | sub-authorized: data + control, pool of N | I | `docker-compose.yml:125-144`; `clients/subscriber.py:242-259` | – | |
| 5.2 | sub-revoked (E1): revoked at the scheduled time; keeps trying to decrypt | I | `docker-compose.yml:146-166` (profile `e1`); `test_table_e1_includes_revoked`, `test_revoked_rejections_after_revocation[*]`; recorded e1 runs | P5 | |
| 5.2 | sub-unauthorized (S): never authorized; tries to get keys and decrypt | I | `docker-compose.yml:168-188`; `test_never_authorized`; S2 rows pass | P6 | |
| 5.2 | rogue (S): data-net only | I | `docker-compose.yml:190-203`; `test_rogue_is_data_net_only[*]` | P6 | |
| 5.2 | archive, late-joiner: profile `e2` stubs; networks data (+control for late-joiner) | DD | `docker-compose.yml:205-227` (`network_mode: none`, `ROLE=stub`) | P6 | Stubs are allowed by §11 |
| 5.2 | Secrets isolation: each container mounts only its own identity dir (RO) + CA cert | DD | `docker-compose.yml:56,72,86,100,119,140,162,184,201` | P1, P2b | Extra read-only public mounts: `pki/public/publisher` on clients, `pki/public` on the registry. `test_services_hold_only_their_own_private_keys[gk,kas,abe]` covers the registry and key services; **client containers have no isolation test** |
| 5.2 | Broker gets only its server cert + key | I | `docker-compose.yml:45`; `test_mosquitto_has_server_san_and_no_extra_keys` | P1 | |
| 5.2 | **Test fails if any key file other than its own server key is reachable in mosquitto** | I | `tests/integration/test_broker.py:82-87` (`test_mosquitto_secrets_isolation`); recorded `e0-tls_only-*-broker` runs | P1 | It only matches `*.key` filenames. Also `grep -rl "PRIVATE KEY" /` would be stricter |

## §5.3 Subscriber pool

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 5.3 | N logical subscribers in one asyncio process | I | `clients/subscriber.py:178-263`; `test_message_from_network_thread_is_accepted`, `test_message_handed_off_during_stop_still_gets_a_result` | P2a | |
| 5.3 | Each has its own identity, certs, wrap key, MQTT client id and key cache | I | `clients/subscriber.py:179-193` (one receiver/provider each, `client_id=logical_id`); `pki/init_pki.py:38-41`; `test_identities_map` | P1 | |
| 5.3 | N from the run config (5, 20, 50) | I | `common/config.py:32`; `controller/run_matrix.py:53`; `test_default_spec_covers_the_spec_sweeps` | P7 | E1 and S use N=5 |
| 5.3 | Per-client CPU/mem = container figure / N | I | `analysis/metrics.py:273-282`; `test_resources_divided_by_n_for_pool` | P7 | ABE pool-CPU queueing is documented (P4) |
| 5.3 | Documented in DECISIONS | I | DECISIONS P2a ("Subscriber pool on asyncio"), P7 (CPU and memory) | P2a, P7 | |

## §5.4 Mosquitto configuration

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 5.4 | Single TLS listener on 8883 | I | `mosquitto/mosquitto.conf:7`; `test_no_plaintext_listener`, `test_mtls_client_connects` | P1 | |
| 5.4 | `require_certificate true` | I | `mosquitto.conf:11`; `test_client_without_cert_refused` | P1 | |
| 5.4 | `use_identity_as_username true` | I | `mosquitto.conf:12`; recorded `compose.log` shows `u'sub-revoked'` and similar | P1 | |
| 5.4 | TLS 1.3 | I | `mosquitto.conf:13`; `common/tls.py:12`; recorded `compose.log` "negotiated TLSv1.3" | P1 | No negative test that TLS 1.2 is refused |
| 5.4 | ACL allows everything | I | `mosquitto/acl:2` | P1 | |
| 5.4 | `persistence true` (S scans `mosquitto.db`) | I | `mosquitto.conf:18-19`; recorded S1b `queued=208 parked=True` | P1, P6 | |
| 5.4 | QoS 1 for all application traffic | I | `common/config.py:35`; `clients/publisher.py:127`; `clients/subscriber.py:189-191`; `clients/keychannel.py:12`; `test_publish_retained_sets_retain_qos1` | – | The config also accepts QoS 0 and 2 (not used) |

## §6 KeyProvider interfaces and kid

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 6 | `PublisherKeyProvider.start()`, non-blocking `current(topic)->(kid,key)` | DD | `keyproviders/base.py:31-39` (adds `stop`); `keyproviders/gk.py:242-246`, `kas.py:116-120`, `abe.py:280-284`; `test_publisher_current_raises_before_first_key` | P2a | |
| 6 | `SubscriberKeyProvider.start()`, `get(kid,topic)` raising `KeyUnavailable`/`KeyDenied` | DD | `keyproviders/base.py:42-54` (adds `cached`, `stop`); `test_denied_and_unavailable_mapping`, `test_fetch_403_is_key_denied` | P2a | |
| 6 | Rotation notifications update the publisher's epoch internally | I | `gk.py:234-237`, `kas.py:80-106`, `abe.py:258-264`; `test_publisher_current_switches_on_newer_epoch`, `test_publisher_switches_after_fetch`, `test_publisher_bumps_on_new_member_version` | P2b, P3, P4 | |
| 6 | The pipeline never knows the approach | I | only the factories branch on the approach (`pipeline.py:325-372`) | – | |
| 6 | kid = `{approach}:{topic}:{key_epoch}:{member_version}` | I | `common/kid.py:16-33`; `gk_server/core.py:55`, `kas/core.py:28-29`, `keyproviders/abe.py:243`; `test_kid_roundtrip`, `test_kid_with_nested_topic`, `test_parse_kid_rejects` | P2a, P2b | gk and kas always have `member_version = 0` |
| 6 | kid in the COSE protected header | I | `common/envelope.py:84` (label 4); `test_kid_under_cose_label_4` | P0 | |
| 6 | Pending-key buffer, bounded (default 1000) | I | `common/config.py:45`; `pipeline.py:209-222`; `test_pending_limit_overflow` | P2a | |
| 6 | Buffer, then fetch or wait for the key | I | `pipeline.py:224-243`; `test_one_fetch_per_kid_and_release_in_order`, `test_cached_message_does_not_overtake_pending_queue` | P2a | |
| 6 | Log the time spent waiting | I | `pipeline.py:251-253` (`buffered(kid,seq,wait_ns,outcome)`); `test_pending_released_with_wait_time`, `test_wait_time_logged_for_messages_rejected_after_waiting`; recorded KAS `wait_ns` 7.8–9.2 ms | P2a | |
| 6 | Waiting time is measured, not hidden (it is in E0 latency) | I | `clients/publisher.py:120` (`ts` before protect); `metrics.py:190-208`; recorded post-rotation P95: GK 3.5 / KAS 10.0 / ABE 31.0 ms | P1, P7 | |
| 6 | tls_only: null provider + plaintext pipeline | I | `pipeline.py:83-107` (`provider = None`); `test_plaintext_roundtrip`, `test_factories_tls_only` | – | There is no `keyproviders/null.py`; see §13 |

## §6.1 Group Key

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 6.1 | Random 32-byte epoch key per rotation | I | `services/gk_server/core.py:50-52`; `test_initial_rotation_wraps_for_every_member` | P2b | |
| 6.1 | Wrap per authorized member + publisher: X25519 ECDH → HKDF-SHA256 → AES-256-GCM | DD | `common/wrap.py:23-33` (ephemeral ECIES; recipient+kid bound); `core.py:54-66`; `test_wrap_roundtrip`, `test_wrap_bound_to_recipient_and_kid`, `test_table_e0_members` | P2b | |
| 6.1 | Push over mTLS SSE; each client gets its own wrapped key | I | `gk_server/app.py:135-149,190-195`; `keyproviders/gk.py:177-203`; `test_stream_starts_with_current_key`, `test_unauthorized_member_gets_403` | P2b | |
| 6.1 | Periodic rotation trigger (`rotation_period_s`) | I | `services/rotation.py:203-215`; `test_at_least_two_rotations`, `test_scheduler_survives_registry_failure` | P2b, P3 | |
| 6.1 | Immediate rotation on revocation (registry notify) | I | `gk_server/app.py:168-188`, `core.py:38-43`; `test_gk_notify_revoked_idempotent`, `test_gk_revocation_epoch_excludes_subject`, `test_revocation_during_periodic_rotation_is_not_swallowed`; recorded e1-gk exposure 0 s | P5 | |
| 6.1 | Cost: time to generate + wrap N | I | `core.py:52,65-68` (`dek_gen`, `wrap`, `rotation_wrapped`); `metrics.py:238-253` (`keygen_cost_ms`); `test_wrap_costs_logged` | P2b, P7 | |
| 6.1 | Cost: bytes pushed | I | `gk_server/app.py:144-145` (`ctrl_bytes` out per push); `test_ctrl_bytes_logged_both_ends` | P3 | The run metric `ctrl_bytes_per_rotation` sums every received byte, not push bytes only |
| 6.1 | Cost: time until the last member acks (clients POST an ack after unwrapping) | **P** | `keyproviders/gk.py:200-203`; `core.py:89-101` (`rotation_completed.duration_ns`); `test_ack_posted_after_unwrap`, `test_rotation_completed_after_all_acks` | P2b | Logged, but **not surfaced** in `runs.csv` or the summaries. Only the key_update-based `distribution_lag_ms` is reported |

## §6.2 CP-ABE

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 6.2 | Two counters, `key_epoch` and `member_version` | I | `keyproviders/abe.py:231-232,242-243`; `abe_authority/core.py:25`; `test_publisher_bumps_on_new_member_version` | P4 | |
| 6.2 | AC17 user key for `{TELEMETRY, MV<n>}`; attribute names alphanumeric | I | `common/abe.py:46-51`; `abe_authority/core.py:50`; `test_initial_issue_one_key_per_subscriber` | P4 | |
| 6.2 | Periodic: random GT element → ABE-encrypt → DEK = SHA-256(serialized element) | I | `common/abe.py:84-91`; `test_encap_decap_roundtrip` | P0, P4 | |
| 6.2 | Policy `(TELEMETRY and MV<mv>)` | I | `common/abe.py:46-47,98-104`; `test_policy_rebuilt_from_mv_not_wire` | P0, P4 | |
| 6.2 | ABE ciphertext published retained on `keys/<topic>/<kid>` via the broker | DD | `keyproviders/abe.py:250-251`; `clients/keychannel.py:392-394`; `test_publisher_rotation_publishes_signed_retained_then_switches`, `test_key_messages_retained_on_broker_topic` | P4 | Wrapped in a signed COSE Sign1 (`type="key"`) |
| 6.2 | Subscribers fetch it on an unknown kid | I | `keyproviders/abe.py:347-381`; `test_subscriber_fetches_retained_and_decapsulates`, `test_subscribers_decapsulate_each_kid_once` | P4 | |
| 6.2 | **No user keys re-issued on periodic rotation** | I | `abe_authority/core.py:42-61` (only `initial` and `revocation`); `test_no_user_keys_reissued_on_periodic_rotation`; recorded `e0-abe-20261129t204140`: 3 `abe_keygen`, 4 rotations | P4 | |
| 6.2 | Revocation: registry notifies the authority | I | `services/registry/app.py:326-366`; `abe_authority/app.py:202-216`; `test_table_updated_before_notify` | P5 | |
| 6.2 | Authority increments `member_version` | I | `abe_authority/core.py:72-79`; `test_revocation_bump_idempotent_and_reissues_remaining` | P4, P5 | |
| 6.2 | New user keys to every authorized subscriber except the revoked one | I | `core.py:42-56,84`; `test_revocation_bump_idempotent_and_reissues_remaining`, `test_revoked_subject_gets_keyless_version_event` | P4 | |
| 6.2 | Authority tells the publisher the new version over SSE | DD | `abe_authority/app.py:143-154` (announced only once `issued_version` is reached); `test_member_reconnecting_during_reissue_gets_its_new_key` | P5 | |
| 6.2 | Publisher immediately rotates its DEK under the new policy | I | `keyproviders/abe.py:258-264`; recorded e1-abe: 1 message exposed, completion 88 ms | P4, P5 | |
| 6.2 | Cost: encapsulation time | I | `keyproviders/abe.py:245-249`; `metrics.py:242` (`encap_ms`); bench `abe_encap` | P4, P7 | |
| 6.2 | Cost: ABE ciphertext size | I | `crypto_op abe_encap bytes` (`abe.py:248`); bench `bytes` column | P4 | Not a `runs.csv` column; the report must take it from the logs or the bench |
| 6.2 | Cost: user-key generation × (N−1) on revocation | I | `abe_authority/core.py:48-58` (`abe_keygen`, `userkeys_issued`); `metrics.py:353-354` (`revocation_crypto_ms`); bench `abe_revocation` | P5, P7 | |
| 6.2 | Cost: key-update bytes | I | `abe_authority/app.py:134,150`; `keychannel.py:394,410`; `metrics.py:355-357` | P3, P5 | |

## §6.3 KAS

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 6.3 | KAS generates and stores the epoch DEK and keeps the full history | I | `services/kas/core.py:31-48`; `test_rotation_idempotent_and_history` | P3 | |
| 6.3 | Publisher notified over SSE; fetches the current DEK at each rotation | I | `kas/app.py:93-104,127-138`; `keyproviders/kas.py:80-106`; `test_epoch_stream_publisher_only`, `test_publisher_switches_after_fetch`, `test_publisher_keeps_old_key_until_fetch_succeeds` | P3 | |
| 6.3 | Subscriber on an unknown kid sends `POST /key {kid}` over mTLS | I | `keyproviders/kas.py:42-44,153-156`; `test_subscriber_requests_and_caches`, `test_on_demand_requests` | P3 | |
| 6.3 | Authorization checked with the registry **on every request** | I | `kas/app.py:167-170`; `test_authorization_checked_on_every_request`, `test_authorization_checked_per_request` | P3 | |
| 6.3 | DEK returned wrapped to the subscriber, same wrap as GK | I | `kas/app.py:175-182` (`common.wrap.wrap_key`); `test_authorized_request_gets_wrapped_key` | P3 | |
| 6.3 | Refused → 403, logged `key_denied` | I | `kas/app.py:164-173`; `test_unauthorized_request_is_403_and_logged`; recorded e1-kas0: 9 `key_denied` | P3 | |
| 6.3 | Subscriber caches by kid for `kas_cache_ttl_s` (default = epoch length) | I | `keyproviders/kas.py:142-156`; `config.py:85-86`; `test_ttl_expiry_triggers_new_request`, `test_defaults_and_ttl_resolution` | P3 | |
| 6.3 | `kas_rotate_on_revoke` defaults to false | I | `common/config.py:41`; `test_defaults_and_ttl_resolution` | – | |
| 6.3 | false: revoked subscriber keeps decrypting with its cached key until the epoch ends | DD | Authorization is decided at request time (`registry/app.py:258-262`); recorded e1-kas0: exposure 6.95 s, 70 messages | P3 | Exposure ends when the TTL expires **or** the epoch ends, whichever comes first |
| 6.3 | true: new epoch immediately on revocation | I | `kas/app.py:200-201`; `test_rotate_on_revoke_modes_and_idempotency`; recorded e1-kas1: exposure 0 | P3, P5 | |
| 6.3 | Cost: request count | **P** | `kas/app.py:147-149` (`kas_request` per request) | P3 | Logged only. **No request-count column** in `runs.csv` or the summaries |
| 6.3 | Cost: request latency | I | `kas_request.duration_ns`; `metrics.py:245-248` (`kas_request_ms`, granted requests only) | P3, P7 | |
| 6.3 | Cost: KAS CPU | I | `resources.jsonl` → `cpu_kas_pct` (`metrics.py:273-282`) | P7 | |
| 6.3 | Cost: bytes | I | `kas/app.py:145,151`; `services/http.py:136-151` | P3 | |

## §7.1 Protected message

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 7.1 | Encrypt, then sign: `Sign1(Encrypt0)` | I | `common/envelope.py:78-101`; `test_seal_open_roundtrip` | P0, P2a | |
| 7.1 | Inner Encrypt0: A256GCM, random 96-bit IV | I | `envelope.py:83-89,181-183`; `test_missing_kid_or_iv_is_malformed`, `test_alg_confusion_is_malformed` | P2a | |
| 7.1 | Inner protected header: kid | I | `envelope.py:84,174-180`; `test_kid_under_cose_label_4` | P0 | |
| 7.1 | External AAD = UTF-8 topic | I | `envelope.py:87,190`; `test_moved_topic_is_decrypt_failed`, `test_wrong_topic_or_key_decrypt_failed` | P2a | |
| 7.1 | Plaintext = telemetry JSON | I | `clients/publisher.py:119-122` | – | |
| 7.1 | Outer Sign1, EdDSA/Ed25519 | I | `envelope.py:92-97,138-139`; `test_alg_confusion_is_malformed` | P2a | |
| 7.1 | Protected `publisher_id`, `seq` (uint64 from 0, strictly increasing per publisher) and `ts_ns` | I | `envelope.py:93,140-146`; `publisher.py:107-130` (k from 0); `test_seq_uint64_bounds`, `test_out_of_range_seq_is_malformed` | P0 | Text-string labels. ABE key messages reuse `publisher_id` with `seq = key_epoch` in a separate `type="key"` domain, so they never enter the replay window |
| 7.1 | Outer payload = the serialized Encrypt0 | I | `envelope.py:90-95` | – | |
| 7.1 | Step 1: verify with the CA-issued publisher certificate | I | `pipeline.py:173-184`; `common/trust.py`; `test_loads_ca_signed_publisher`, `test_cert_from_other_ca_skipped`, `test_cn_mismatch_skipped` | P2a | |
| 7.1 | Step 2: per-publisher sliding window (duplicates, older than the window) | I | `common/replay.py`; `pipeline.py:191-192`; `test_duplicate_rejected`, `test_older_than_window_rejected`, `test_bad_signature_does_not_advance_window` | P2a | |
| 7.1 | Step 3: get the key for the kid | I | `pipeline.py:194-207` | P2a | |
| 7.1 | Step 4: decrypt with the topic as AAD | I | `pipeline.py:263-279` | P2a | |
| 7.1 | Processing order as a whole | DD | `pipeline.py:166-207` | P2a, P3, P4 | Adds a trust lookup before verify, a telemetry-type check (P4) and a denial backoff (P3) |
| 7.1 | Reason `bad_signature` | I | `test_each_rejection_reason[bad_signature]`; S3 `ct/sig_bitflip`, `seq/kid_modified`, `forged_as_publisher` | Process, P6 | |
| 7.1 | Reason `unknown_publisher` | I | `test_each_rejection_reason[unknown_publisher]`; S3 `resigned_rogue` | P2a | |
| 7.1 | Reason `replay` | I | `test_each_rejection_reason[replay]`; S3 `replay`, `moved_topic` | Process | |
| 7.1 | Reason `key_unavailable` | I | `test_each_rejection_reason[key_unavailable]`, `test_pending_limit_overflow`; S2 gk/abe | P2a | |
| 7.1 | Reason `key_denied` | I | `test_each_rejection_reason[key_denied]`; S2 kas; E1 kas/abe | P3 | |
| 7.1 | Reason `decrypt_failed` | I | `test_moved_topic_is_decrypt_failed` (unit) | Process, P6 | No live S3 row produces it (the moved copy is `replay`) |
| 7.1 | Reason `malformed` | I | `test_each_rejection_reason[malformed_*]`, `test_garbage_is_malformed`; S3 `key_msg_as_telemetry` | P0, P2a | |
| 7.1 | Every rejection logged with its reason | I | `clients/subscriber.py:213-219`; `test_every_message_gets_exactly_one_result` | P2a | |

## §7.2 Telemetry payload and §7.3 tls_only

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 7.2 | Deterministic JSON padded to `payload_bytes` (default 256) | I | `common/telemetry.py:205-215`; `config.py:33`; `test_payload_exact_size`, `test_payload_deterministic` | P1 | |
| 7.2 | `msg_id` = UUID from seed + seq | I | `telemetry.py:185-186`; `test_msg_id_depends_on_seed_and_seq_only` | – | |
| 7.2 | `sensor` and `value` fields | I | `telemetry.py:194-201`; `test_payload_contains_canary` checks `sensor` | – | Also carries `seq` and `pad` |
| 7.2 | Canary `CANARY-<run_id>-<seq>` | I | `telemetry.py:199`; `test_payload_contains_canary` | – | |
| 7.3 | tls_only: the same JSON in plaintext over the same mTLS, no COSE | I | `pipeline.py:83-88`; `test_plaintext_roundtrip`; `test_tls_only_run.py` | – | |
| 7.3 | tls_only subscriber parses and logs the same events (comparable latency) | I | `pipeline.py:90-107`; `subscriber.py:200-219`; `test_event_records_have_required_fields`, `test_latency_is_positive_and_sane` | – | No signature or replay check, by design |

## §8 Configuration and scenario

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 8 | `runs/<id>/config.yaml` with approach, experiment, seed, n_subscribers, payload_bytes, rate_hz, qos, duration_s, warmup_s, rotation_period_s, kas_cache_ttl_s, kas_rotate_on_revoke, cpu_limits | I | `common/config.py:26-48`; `run_experiment.py:56-65`; `test_prepare_run_layout`, `test_roundtrip_dump_load`, `test_unknown_key_rejected` | P1, P2a, P3 | Extra fields are documented: `drain_s`, `topic`, `replay_window`, `pending_buffer`, `key_wait_timeout_s`, `denial_backoff_s`, `t0_ns` |
| 8 | `cpu_limits` applied | I | `run_experiment.py:78-85`; `docker-compose.yml` `cpus:`; `test_compose_env_cpu_limits`, `test_unknown_cpu_limit_service_rejected` | P1 | |
| 8 | `runs/<id>/scenario.yaml`, events relative to t0 | I | `config.py:113-129`; `run_experiment.py:64`; `test_scenario_events_validated` | P5 | |
| 8 | The registry applies authorization events | I | `registry/app.py:344-366`; `test_scheduler_applies_at_t0_and_skips_after_end`, `test_unknown_event_ignored`, `test_unknown_subject_not_notified` | P5 | |
| 8 | **Clients apply client-side events** | **M** | Clients mount `scenario.yaml` (`docker-compose.yml:122,143,…`) but no client reads it; `grep load_scenario` finds only the registry and the controller | – | No client-side event type exists in E0/E1/S, so impact is nil today. Not documented |
| 8 | Controller writes t0 (wall clock) into the config before start | I | `run_experiment.py:68-71,173`; `test_set_t0_persists` | P1 | |
| 8 | Every container waits until t0 | DD | `clients/main.py:18-19`; `common/schedule.py:9-15`; `publisher.py:85`; `subscriber.py:251-256`; `rogue.py:279` | P2b, P4 | Key services create epoch 0, and ABE publishes its epoch-0 key message, before t0 |
| 8 | Shared host clock, so `time.time_ns()` is comparable across containers | DD | All containers share the Docker Desktop VM clock; t0 is taken from the **Windows host** clock (`run_experiment.py:173`) | P1 | The host↔VM offset is not recorded. Only the t0 margin is affected; inter-container metrics are fine |
| 8 | `perf_counter_ns` for durations inside a process | I | `envelope.py:82`, `pipeline.py:177,228`, `gk_server/core.py:48` | – | |

## §9 Security suite S

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 9 | S1(a): rogue subscribes to `#` and records the broker view | I | `clients/rogue.py:268-277,297`; `common/capture.py`; `test_capture_file_roundtrip` | P6 | |
| 9 | S1(b): controller copies `mosquitto.db` out and scans both files for the canary | DD | `controller/security.py:151-166` (scanned in place in a no-network RO container); parked persistent session `rogue.py:303-312`; `test_missing_db_fails_s1b`, `test_unparked_session_fails_s1b`, `test_canary_in_db_fails_s1b_for_protected` | P1, P6 | |
| 9 | S1 pass: 0 canary hits for gk/abe/kas; hits **present** for tls_only | I | `security.py:64-85`; `test_protected_all_pass`, `test_tls_only_positive_control`; recorded `s-{gk,kas,abe}` canary=0 and `s-tls_only` canary=200 in both files | P6 | |
| 9 | S2: sub-unauthorized subscribes to all topics, requests keys, tries to decrypt | I | `clients/subscriber.py:175` (`telemetry/#`); key requests via the normal provider | P6 | Subscribes to `telemetry/#`, not `#` |
| 9 | S2 pass: 0 decryptions; kas denied; gk no wrapped key; abe decryption fails for missing attributes | DD | `security.py:90-107`; recorded S2 pass for all three; `test_s2_requires_approach_specific_refusal`, `test_s2_fails_if_a_key_was_ever_received` | P6 | abe: no user key is ever issued (403 on `/params`), so the result is `key_unavailable`, not a decap with missing attributes |
| 9 | S3: replay of captured messages | I | `rogue.py:244-245`; S3_replay pass | P6 | One replay injection per run |
| 9 | S3: bit flip in the ciphertext | I | `rogue_mutations.py:393-396`; S3_ct_bitflip pass | P6 | |
| 9 | S3: bit flip in the signature | I | `rogue_mutations.py:399-402`; S3_sig_bitflip pass | P6 | |
| 9 | S3: modified `seq` / `kid` header | I | `rogue_mutations.py:405-413`; S3_seq_modified and S3_kid_modified pass | P6 | |
| 9 | S3: re-signed with the rogue's own CA-issued, unauthorized key | I | `rogue_mutations.py:416-424`; S3_resigned_rogue (`unknown_publisher`) plus the extra `forged_as_publisher` | P6 | |
| 9 | S3: valid message moved to another topic | DD | `rogue.py:242-243`; expected `replay` live; `decrypt_failed` covered by `test_moved_topic_is_decrypt_failed` | Process, P6 | |
| 9 | S3 pass: 100 % rejected, each with the expected reason, in every protected approach | I | `security.py:113-141`; recorded rows pass for gk/kas/abe (N=2); `test_wrong_reason_fails_row`, `test_missing_member_log_fails_s3`, `test_no_injections_fails_s3` | P6 | Correlation by `(publisher_id, seq)` (P6 deferred item) |
| 9 | S writes `results/<run_id>/security.csv` | I | `run_experiment.py:198-204`; `test_write_csv`; recorded files | P6 | |

## §10.1 Event log

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 10.1 | JSONL at `results/<run_id>/<container>[-<logical_id>].jsonl` | I | `publisher.py:63`, `subscriber.py:181`, `services/main.py:18`, `rogue.py:258`; recorded | P1 | |
| 10.1 | Every record has `ts_ns`, `run_id`, `container`, `role`, `event` | I | `common/eventlog.py:258`; `test_flush_writes_required_fields`, `test_event_records_have_required_fields` | – | |
| 10.1 | `published` | I | `clients/publisher.py:128` | – | |
| 10.1 | `received` | I | `clients/subscriber.py:204` | – | |
| 10.1 | `accepted` | I | `clients/subscriber.py:215` | – | |
| 10.1 | `rejected(reason)` | I | `clients/subscriber.py:218` | P2a | |
| 10.1 | `buffered(wait_ns)` | I | `common/pipeline.py:252` | P2a | |
| 10.1 | `key_requested` | I | `pipeline.py:227`; `test_key_fetch_events_emitted_by_pipeline` | P2a | |
| 10.1 | `key_received` | I | `pipeline.py:232` | P2a | Push approaches log `key_update` instead when no fetch happens |
| 10.1 | `key_denied` | I | `pipeline.py:235`; `services/kas/app.py:165,172` | P3 | |
| 10.1 | `rotation_started` | I | `gk_server/core.py:49`, `kas/core.py:36`, `keyproviders/abe.py:244` | – | |
| 10.1 | `rotation_completed` | **P** | gk only (`gk_server/core.py:100`) | P3 (kas) | KAS emits `epoch_created` (documented). **ABE emits no completion event (undocumented).** The analysis does not need it |
| 10.1 | `revoked` | I | `services/registry/app.py:365` | P5 | Key services log `revocation_notified` |
| 10.1 | `crypto_op(op,duration_ns,bytes)` for `encrypt`, `sign`, `verify`, `decrypt`, `wrap`, `unwrap`, `abe_encap`, `abe_decap`, `abe_keygen`, `dek_gen` | I | encrypt/sign `pipeline.py:126-127`; verify `:183`; decrypt `:272`; wrap `gk_server/core.py:65`, `kas/app.py:178`; unwrap `keyproviders/gk.py:187`, `kas.py:55`; abe_encap `abe.py:248`; abe_decap `abe.py:378`; abe_keygen `abe_authority/core.py:55`; dek_gen `gk_server/core.py:52`, `kas/core.py:39`. Tests: `test_accepts_with_cached_key`, `test_sender_emits_crypto_ops_and_uses_current_kid`, `test_wrap_costs_logged`, `test_wrap_on_request_logged` | P2a, P4 | Extra op `abe_setup`. ABE has no `dek_gen` (the DEK is derived inside encap) |
| 10.1 | `ctrl_bytes(direction,bytes)` for every control-plane message | I | `services/http.py:136-168`; `clients/keychannel.py:394,410`; per-service emits; `test_service_client_sse_and_ctrl_bytes`, `test_sse_ctrl_bytes_count_data_only`, `test_ctrl_bytes_logged_both_ends` | P2b, P3 | Payload bytes only. Body-less GETs are counted only at the response; empty 204 replies count as 0-byte messages in `ctrl_msgs_per_rotation` |
| 10.1 | **F1: logs flushed at shutdown (DECISIONS P2b claim)** | **DU** | Every recorded run: `gk-server.jsonl`, `kas.jsonl` and `abe-authority.jsonl` **never contain `stopped`**. Examples: `results/e1-kas-20261129t204410-kas0/kas.jsonl` ends with `epoch_created` at t0+40 s; `results/e0-gk-20261129t204712-gk/gk-server.jsonl` ends with `rotation_wrapped`. The registry does log `stopped` | contradicts P2b ("Controller … `compose stop -t 10` … so the services flush their event logs on SIGTERM") | Likely cause: uvicorn waits on the open SSE streams, then Docker sends SIGKILL after 10 s, so the lifespan shutdown and the final `log.close()` never run. Measured-window data is safe (2 s periodic flush, kill ≥10 s after the run end), but the tail is lost, each run pays about 10 s, and `metrics._completeness` does not check service logs |

## §10.2 Resource sampling

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 10.2 | 1 Hz `docker stats` via the SDK for every container → `results/<id>/resources.jsonl` | I | `controller/stats_sampler.py:285-349`; `test_cpu_percent_from_fixture`, `test_mem_bytes_cgroup_v2_and_v1`, `test_resources_sampled` | P1, P7 | |

## §10.3 Metrics

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 10.3 | E0 latency median/P95: `published.ts_ns` → `accepted.ts_ns`, joined on `msg_id`, after warm-up, all messages | I | `analysis/metrics.py:169-208`; `test_e0_latency_and_post_rotation_window`, `test_warmup_excluded_and_losses_counted` | P7 | |
| 10.3 | E0 latency, separately for messages in the 2 s after each rotation | DD | `metrics.py:179-204`; `test_post_rotation_windows_do_not_double_count` | P7 | Rotation moment = the publisher's `key_update`; windows cut at the next rotation and the run end |
| 10.3 | E0 crypto throughput: microbench of full protect+unprotect per approach, pre-loaded key | I | `bench/crypto_bench.py:347-378`; `test_bench_rows_shape`; `analyze.py:132-134` (`bench_summary.csv`) | P7 | README says "with `--bench`", but no such flag exists (the bench runs unless `--no-bench`) |
| 10.3 | E0 key-gen/encap cost: median `dek_gen`, `wrap`×N, `abe_encap`, KAS request handling per rotation | I | `metrics.py:226-253`; `test_key_costs_exclude_warmup_and_epoch0` | P7 | KAS request handling is a per-request median |
| 10.3 | E0 key-update overhead: control bytes, control messages, time until the last subscriber holds the new key | DD | `metrics.py:210-224,255-262`; `test_distribution_lag_push_and_on_demand`, `test_rotations_without_full_distribution_counted` | P2b, P3, P7 | The lag includes waiting for the first message (on-demand). In E1 runs the revocation traffic inflates `ctrl_bytes_per_rotation` (e1-abe 13.9 kB vs 4.8 kB in E0) |
| 10.3 | E1 exposure: `revoked` → last `accepted` of sub-revoked, plus messages published after revocation still decrypted | **DU** | `metrics.py:20-22,313-321` measures to the **publish ts** of the last accepted message, not its `accepted` ts; `test_e1_exposure_and_revocation_cost` | definition stated only in the `metrics.py` docstring, not in DECISIONS | ms-level difference (larger for buffered messages). The report definition must match |
| 10.3 | E1 revocation cost: time to complete new key state for all remaining members, plus bytes and CPU at the key service | DD | `metrics.py:325-357`; `test_gk_revocation_completion_requires_all_members_first_update` | P5, P7 | CPU = sum of `crypto_op` durations; bytes = every participant's `in` bytes |
| 10.3 | E1 cached-key effect: KAS exposure, rotate false vs true **and across TTL values** | **P** | `run_matrix.py:118-128` plans rotate × TTL {15, 30}; `test_default_spec_covers_the_spec_sweeps`; `plots.py:219-228` | P3, P7 | Recorded runs use TTL = period only. **A TTL below the period has never run end-to-end** |
| 10.3 | CPU and memory from `resources.jsonl`, per container, ÷N for the pool | I | `metrics.py:272-282`; `test_resources_divided_by_n_for_pool` | P7 | |
| 10.3 | One CSV row per run; aggregate CSVs (mean, median, 95 % CI); plots | I | `analysis/analyze.py:120-136`, `plots.py`; `test_write_summary_files`, `test_ci95_matches_t_table`, `test_aggregate_groups_by_config_not_name`; `results/summary/smoke/*` | P7 | |
| 10.3 | Target 10–30 repetitions per configuration | **P** | `run_matrix.py:254` (`--reps` default 10) | P7 | **Not run yet** (smoke reps = 1 only) |

## §11 E2 hooks

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 11 | Self-describing kid in every message | I | see §6 | P2a | |
| 11 | Epoch history retained: gk-server | I | `gk_server/core.py:70-75`; `test_history_retained` | P2b | |
| 11 | Epoch history retained: kas | I | `kas/core.py:40-43`; `test_rotation_idempotent_and_history` | P3 | |
| 11 | Epoch history retained: ABE | **P** | `abe_authority/core.py:54` keeps user keys per member_version; the DEK/ciphertext history exists only as broker-retained `keys/…` messages, and the publisher keeps only the current key (`keyproviders/abe.py:253`) | – | Undocumented. No key service holds ABE epoch history |
| 11 | Access decided per kid through the registry; history access is an authorization decision: kas | I | `kas/app.py:160-170` | P3 | |
| 11 | Same, for gk | **DU** | `gk_server/app.py:209-224`: `/keys/{kid}` is decided from the stored per-epoch member snapshot (`wrapped_for`); the registry is never consulted | P2b states the behaviour, but not that it deviates from §11 | A late joiner can never get a past epoch without new re-wrap code (the DEK is retained, so this is possible later). A revoked member can still fetch old epochs, unlike KAS |
| 11 | Same, for abe | **DU** | Access is attribute-based (MV); `abe_authority/app.py:178,224-228` passes **`member_version` as the registry `epoch`** (`/members?epoch=mv`, `/authorized?…&epoch=mv`) | – | Mixes counters with `authorized_from/until_epoch` semantics. Harmless today (from = 0, until = None), wrong for E2 |
| 11 | Registry table supports `authorized_from_epoch` / `authorized_until_epoch` | I | `registry/app.py:249-262`; `test_validity_range` | P2b | |
| 11 | Compose profile `e2` with stubs `archive` and `late-joiner` (empty entrypoints allowed) | P | `docker-compose.yml:205-227`; `clients/main.py:30-35`; `run_experiment.py:37` | P6 | No test runs the stubs (only names are checked by `test_known_services_match_pki_and_compose`). Trivial |

## §12 Milestones

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 12 | Implement in order; next milestone only after the previous passes | I | git history P0→P7 (one PR per phase) | Process | |
| 12 | M0: AC17 keygen/encrypt/decrypt in the services image; pycose `Sign1(Encrypt0)` round-trip; both have pytest tests | I | `tests/unit/test_abe.py::test_encap_decap_roundtrip` and `test_envelope.py::test_seal_open_roundtrip` pass inside `ztt-app:test` | P0, P2a | The original spike tests were deleted (P2a, P4 commit `bacb87b`). DECISIONS P0 still cites them (see D2) |
| 12 | M1: init-pki issues all identities; broker mTLS-only; tls_only exchange; JSONL + stats work; one full controller run | I | `test_init_pki.py`, `test_broker.py` (4), `test_tls_only_run.py` (7, including `test_resources_sampled` and `test_metadata_written`); recorded `e0-tls_only-*` | P1 | |
| 12 | M2: protected pipeline with gk, periodic rotation, pending buffer, rejection reasons | I | `test_gk_run.py` (7), `test_receiver.py`; recorded `e0-gk-*` | P2a, P2b | |
| 12 | M3: kas with the cache and both `rotate_on_revoke` modes | I | `test_kas_run.py`, `test_kas_provider.py`, `test_kas_app.py`; recorded `e1-kas-*-kas0` and `-kas1` | P3, P5 | TTL sweep: see §10.3 |
| 12 | M4: abe with retained key topics and two counters | I | `test_abe_run.py` (7), `test_abe_provider.py`, `test_abe_authority.py` | P4 | |
| 12 | M5: registry schedule + revocation notifications for all three; sub-revoked as specified | I | `test_e1_run.py` 4 cases × 6 tests; `test_registry.py`; recorded e1 runs | P5 | |
| 12 | M6: all S tests pass for protected approaches; S1 detects the canary in tls_only | I | `test_s_suite.py` 4 × 5; recorded `security.csv` | P6 | |
| 12 | M7: `run_matrix.py` runs the full E0/E1/S matrix with repetitions; `analyze.py` produces CSVs + plots | **P** | `controller/run_matrix.py`; `test_run_matrix.py` (14); `test_matrix_smoke.py` (gk only, N=2, reps=1) → `results/summary/smoke/` | P7 | **The full matrix (220 runs) has never run** (P7: "data collection is a separate, user-started step") |
| 12 | Each milestone ends with tests passing | I | unit 317 pass; host analysis 35 pass; integration evidenced by recorded ok runs (not re-run here) | Process | |
| 12 | Each milestone ends with README "how to run" updated | I | `README.md:110-196` | – | One stale flag (`--bench`) |
| 12 | Each milestone ends with decisions recorded | I | DECISIONS P0–P7 | – | Contains stale or contradicted claims (D1–D5 below) |

## §13 Repository layout

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 13 | Top level: `IMPLEMENTATION_SPEC.md`, `DECISIONS.md`, `docker-compose.yml` | I | repo root | – | |
| 13 | `docker/`: Dockerfiles for client, services and the services-abe stage | DD | `docker/Dockerfile` (stages `charm-build`, `app`, `test`) | P1 | |
| 13 | `mosquitto/`: conf + acl | I | `mosquitto/` | – | |
| 13 | `common/`: envelope, crypto helpers, wrap, logging, config | I | `common/*.py` | – | |
| 13 | `keyproviders/`: `null.py`, `gk.py`, `abe.py`, `kas.py` | **DU** | `null.py` is absent: tls_only uses `PlaintextSender`/`PlaintextReceiver` in `common/pipeline.py:83-107`. Extra files: `base.py`, `static.py`, `sse.py` | – | Cosmetic |
| 13 | `clients/`: publisher, subscriber (+pool), rogue, roles entrypoint | I | `clients/*.py` (`main.py` is the entrypoint) | – | |
| 13 | `services/`: `registry/`, `gk_server/`, `abe_authority/`, `kas/` | I | `services/*` | – | |
| 13 | `pki/init_pki.py` | I | | – | |
| 13 | `controller/`: `run_experiment.py`, `run_matrix.py`, `stats_sampler.py` | I | plus `security.py` | – | |
| 13 | `runs/` and `results/` git-ignored | I | `.gitignore:1-2` | P1 | |
| 13 | `analysis/`: `analyze.py`, `plots.py`; `bench/`; `tests/` (unit + integration) | I | plus `analysis/metrics.py` | – | |

## §14 Implementation tips and pitfalls

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 14 | charm built from GitHub source with PBC + GMP in a separate stage; commit pinned | I | `docker/Dockerfile:10-37`; image builds (CI) | P0 | |
| 14 | If 3.11+ breaks, use 3.10 for **all** images | DD | 3.12 for all images | P0 | |
| 14 | Serialize ABE with `objectToBytes`/`bytesToObject` | DD | `common/abe.py:54-81` (CBOR, uncompressed points); `test_uncompressed_serialization_parses_fast` | P4 | |
| 14 | paho 2.x `VERSION2` everywhere | I | `clients/mqtt.py:25` (single construction site) | – | |
| 14 | Mosquitto 2: configure 8883 explicitly; don't expose 1883 | I | `mosquitto.conf:7`; no `ports:`; `test_no_plaintext_listener` | P1 | |
| 14 | Rate control on absolute deadlines `t0 + k/rate` with `perf_counter` | I | `common/schedule.py:18-35`; `publisher.py:100-131`; `test_late_start_skips_missed_deadlines_relative_to_t0`, `test_deadline_count_and_offsets`, `test_slightly_late_is_not_skipped` | P1 | |
| 14 | Hot-path logging: in-memory list, flushed in the background or at shutdown | P | clients: I (`eventlog.py`, `test_close_flushes_remaining`) | P2b | Key services never reach the shutdown flush (F1) |
| 14 | Keep the canary out of logs; log only `msg_id` | I | `test_canary_never_logged` (tls_only/gk/kas/abe/S); `test_scan_ignores_logs`; `grep CANARY results/*/*.jsonl` → 0 files | P6 | |
| 14 | SSE reconnect fetches the current state | I | `keyproviders/sse.py`; first event = current state (`gk_server/app.py:135-146`, `kas/app.py:93-102`, `abe_authority/app.py:122-154`); `test_reconnect_after_drop_gets_current_key`, `test_follow_sse_reconnects_and_parses`, `test_userkey_stream_first_event_is_current_key` | P2b | |
| 14 | Idempotent rotation (a duplicate notification never makes two epochs) | I | `test_rotation_is_idempotent`, `test_concurrent_duplicate_rotation_creates_one_epoch`, `test_gk_notify_revoked_idempotent`, `test_rotate_on_revoke_modes_and_idempotency`, `test_revocation_bump_idempotent_and_reissues_remaining` | P2b, P3, P5 | |
| 14 | Same `cpus` limit per service across approaches | I | `docker-compose.yml` `cpus: ${CPUS_*:-1.0}`; `run_experiment.py:78-85`; `test_compose_env_cpu_limits` | P1 | `archive`, `late-joiner` and `init-pki` have no `cpus` (P1 says "every service"; harmless) |
| 14 | Optionally pin the key service and the pool to cores with `cpuset` | M | – | – | Optional; not done. The report should mention it as a limitation |
| 14 | Record host specs in each run's metadata | I | `run_experiment.py:114-137`; `test_metadata_written`; recorded `metadata.json` | P1 | |
| 14 | Fail closed: any verify/decrypt exception → logged rejection | I | `pipeline.py:160-164,179-184,239-243,257-261,267-270`; `test_provider_error_and_timeout_fail_closed`, `test_every_message_gets_exactly_one_result` | P2a | |
| 14 | Don't optimise one approach only | I | All approaches cache keys by kid (KAS with the spec-mandated TTL); KAS wraps every request (no cache); the pycose key cache is shared | P2a, P3, P4 | The uncompressed ABE serialization removes an artifact; it is not an optimisation |

## §15 Definition of done

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| 15 | `python controller/run_matrix.py --experiments E0 E1 S --reps 10` completes unattended | **P** | Command exists (`run_matrix.py:251-287`); resume, abort and continue are tested (`test_resume_skips_finished_and_reruns_failed`, `test_runner_exception_recorded_and_matrix_continues`, `test_docker_unavailable_aborts_instead_of_burning_runs`); the smoke matrix passed | P7 | **Never executed** (about 8.7 h, 220 runs) |
| 15 | `results/summary/` contains the E0 and E1 metric CSVs | DD | written to `results/summary/<prefix>/` (default `m`) as `e0_summary.csv` and `e1_summary.csv` (`run_matrix.py:142-143,235-238`) | P7 (prefix), README:173-179 | |
| 15 | `results/summary/` contains **`security.csv`** with every S test passing for gk, abe, kas | **DU** | the summary file is **`security_summary.csv`** (pass rate per approach × test; `analyze.py:85-100,131`); `security.csv` exists only per run | not in DECISIONS (README describes it) | Rename or document. The real-matrix pass rates do not exist yet |
| 15 | Plots in `results/summary/` | I | `results/summary/smoke/plots/*.png` (10 figures); `plots.py` | P7 | Real data pending |
| 15 | README explains setup, one-command runs, how to add an approach | I | `README.md:110-196` | – | `README.md:178` "with `--bench`" is wrong |

## README §4 Decisions already made

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| R4 | Python for clients and services | I | all code | P0 | |
| R4 | Key management is the only independent variable | I | §3.1 evidence; bench pipeline identical | P7 | |
| R4 | Transport security not studied; mTLS everywhere, never varied | I | `common/tls.py`; `services/http.py:116`; mosquitto conf | P1 | |
| R4 | KAS per-epoch key with caching; rotate-on-revoke option (default off) | I | §6.3 | P3 | |
| R4 | CP-ABE revocation via `MV<n>`; separate counters | I | §6.2 | P4 | |
| R4 | Unmodified Mosquitto, permissive ACLs | DD | digest-pinned official image; `acl` | P1 | |
| R4 | No adversary proxy | I | none present; the rogue covers S | P6 | |
| R4 | Timed events from a scenario file | I | §8 | P5 | |
| R4 | No Prometheus/Grafana/cAdvisor; no management network | I | `requirements/*`; only 2 networks | – | |
| R4 | Subscriber pool | I | §5.3 | P2a | |
| R4 | Disconnection experiment removed | I | absent | – | |
| R4 | Explicit out-of-scope list | I | §1 row | – | |

## README §5 Threat model

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| R5 | Broker: reads ciphertext and metadata; no keys; no control-network access | P | see §2 rows | P1 | Untested network membership |
| R5 | Rogue: active; injects altered, forged and replayed messages; own CA-issued cert, no authorization | I | `pki/init_pki.py:31` (rogue identity); `test_never_authorized`; S3 | P6 | |
| R5 | Trusted parties out of scope | I | scope | – | |
| R5 | Integrity, authenticity and replay protection verified by subscribers | I | §7.1 rows | P2a | |
| R5 | DoS and traffic analysis out of scope | I | absent | – | |

## README §6 What "good" looks like

| § | Requirement (short) | Status | Evidence | DECISIONS | Notes |
|---|---|---|---|---|---|
| R6 | Results differ meaningfully; measure in the post-rotation window | I | Recorded E0 (N=3, period 8 s): median ≈2.8 ms for all. Post-rotation P95: GK 3.5, KAS 10.0, ABE 31.0 ms. Distribution lag: 2 / 106 / 150 ms. ctrl bytes per rotation: 1.6 / 1.6 / 4.8 kB | P3, P4, P7 | Pilot-level only |
| R6 | Reproducible: fixed seeds and fixed parameters | I | seed = r (`run_matrix.py:110`); `CONFIG_KEYS`; `test_plan_counts_and_ids` | P7 | |
| R6 | 10–30 repetitions | P | §10.3 row | P7 | Not run |
| R6 | Recorded host specs and versions | I | `metadata.json` (host, docker info, image ids) | P1 | Host↔VM clock offset not recorded |
| R6 | Fairness beats optimisation | I | §14 row | – | |
| R6 | Fail closed | I | §14 row | P2a | |

---

## DECISIONS.md claims contradicted by code or evidence

| ID | Claim | What the code or evidence shows |
|---|---|---|
| D1 | P2b Controller: "`compose stop -t 10` before collecting logs, so the services flush their event logs on SIGTERM" | gk-server, kas and abe-authority logs never contain `stopped` in any recorded run (F1). Only the registry flushes at shutdown |
| D2 | P0 cites tests that pin behaviour: `test_ac17_unsatisfied_policy_returns_none_and_prints`, `test_ac17_tampered_wire_policy_yields_wrong_element_silently`, `tests/spike/test_abe_spike.py::test_ac17_serialization_roundtrip`, `test_kid_uses_standard_cose_kid_label`; also "Spike code lives only in tests/spike/" | `tests/spike/` was deleted (P2a and P4 commit `bacb87b`). The closest successors are `test_unsatisfied_policy_is_denied_without_print`, `test_policy_rebuilt_from_mv_not_wire` and `test_kid_under_cose_label_4`. The raw-charm behaviours ("decrypt prints and returns None", "relaxed wire policy yields a wrong element") are no longer pinned by any test |
| D3 | P1: "every service gets `cpus: ${CPUS_<SERVICE>:-1.0}`" | `archive`, `late-joiner` and `init-pki` have no `cpus` (harmless) |
| D4 | P1: the identity layout is "Pinned by `test_mosquitto_secrets_isolation`" | That test checks only the broker. Client containers' isolation is untested; the registry and key services are covered by `test_services_hold_only_their_own_private_keys` |
| D5 | README:178, "`bench_summary.csv` with `--bench`" (README, not DECISIONS) | No `--bench` flag exists. The bench runs by default; `--no-bench` skips it |
| D6 | Inconsistency (not a contradiction): P2b GK `/keys/{kid}` serves historical epochs to former members, while P3 KAS refuses a revoked subject for all epochs | The two approaches diverge on post-revocation historical access. Spec §11 asks for registry-decided access for both |
