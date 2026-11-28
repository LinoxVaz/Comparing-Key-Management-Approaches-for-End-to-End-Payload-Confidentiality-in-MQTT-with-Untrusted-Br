# P1 — M1: PKI + Broker + tls_only Baseline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One command (`python controller/run_experiment.py --approach tls_only`) generates a PKI, starts Mosquitto with mTLS, runs a `tls_only` publisher and an N-member subscriber pool until the run ends, and leaves JSONL event logs plus 1 Hz `docker stats` samples in `results/<run_id>/`.

**Architecture:**
- **One application image (`ztt-app`)** for every client and service role, selected by the `ROLE` environment variable. It includes charm, because the CP-ABE publisher and subscribers will need it in P4.
- **Run files on the host.** The host-side controller writes `runs/<run_id>/config.yaml`, `scenario.yaml` and t0. It runs `init-pki`, starts the stack with `docker compose`, samples stats through the Docker SDK, waits for the clients to exit, and tears down.
- **Mounts.** Per-run files are bind-mounted from `runs/<run_id>/`. Each container mounts only its own identity directory.

**Tech Stack:**
- Python 3.12 (pinned patch), paho-mqtt 2.1.0, PyYAML, cryptography (X.509)
- `eclipse-mosquitto:2`
- Docker Compose v2, Docker SDK for Python 7.x
- pytest

**Spec:** `IMPLEMENTATION_SPEC.md` (§3, §5, §7.2, §7.3, §8, §10.1, §10.2, §12 M1, §13, §14) and `docs/superpowers/specs/2026-11-28-phased-implementation-design.md`.

## Global Constraints

- Fairness rule 3: "Same client image for every client role; roles are selected by environment variables."
- Fairness rule 4: no `print`, debug logging or synchronous disk I/O on the hot path. Buffer events in memory and flush asynchronously or at shutdown.
- Fairness rule 6: every random choice uses `seed` from the run config. Cryptographic keys use OS randomness, which is excluded from this rule; record this in DECISIONS.
- paho-mqtt 2.x with `CallbackAPIVersion.VERSION2` passed explicitly.
- Mosquitto settings:
  - a single TLS listener on 8883, with no 1883 listener
  - `require_certificate true`, `use_identity_as_username true`, TLS 1.3
  - an allow-everything ACL
  - `persistence true`
  - QoS 1 for application traffic
- Networks: `data-net` and `control-net`, both `internal: true`. Mosquitto joins `data-net` only.
- Secrets isolation: each container mounts only its own identity directory, read-only. The broker gets only its server cert, server key and the CA cert.
- Event records always contain `ts_ns, run_id, container, role, event`. Log paths: `results/<run_id>/<container>[-<logical_id>].jsonl`.
- Telemetry payload:
  - deterministic JSON padded to exactly `payload_bytes` (default 256)
  - `msg_id` is a UUID derived from seed and seq
  - contains `sensor` and `value` fields and the canary `CANARY-<run_id>-<seq>`
  - the canary never goes into a log; logs carry only `msg_id`
- Rate control: absolute deadlines `t0 + k/rate` measured with `perf_counter`, never `sleep(1/rate)`.
- `time.time_ns()` for cross-container timestamps; `time.perf_counter_ns()` for durations.
- Stats: 1 Hz per container to `results/<run_id>/resources.jsonl`.

## Review Focus

1. **Containers start at different times, but all must begin at t0.** A publisher that connects late must not publish its early seqs in a burst; it skips any deadline already more than one period in the past and logs `publish_skipped`. Pinned by `test_late_start_skips_missed_deadlines` (Task 8).
2. **Payload template longer than `payload_bytes`.** This happens when `payload_bytes` is set below the size of the unpadded JSON. The run must fail at config-load time, not inside the publisher. Pinned by `test_payload_bytes_too_small_rejected` (Task 2) and `test_build_payload_too_small_raises` (Task 3).
3. **A malformed or non-UTF-8 message on the topic.** The subscriber logs `rejected(reason=malformed)` and keeps running (fail closed). Pinned by `test_plaintext_pipeline_rejects_garbage` (Task 8).
4. **Events emitted from several threads while a flush is running.** No event may be lost or duplicated. Pinned by `test_concurrent_emit_and_flush_loses_nothing` (Task 4).
5. **The first stats sample has an empty `precpu_stats`, and a container exits mid-stream.** The sampler skips that sample instead of crashing, and stops cleanly. Pinned by `test_cpu_percent_none_without_precpu` (Task 6) and the end-to-end run (Task 9).

---

## File map

| Path | Responsibility |
|---|---|
| `docker/Dockerfile` | replaces `docker/services.Dockerfile`; stages `charm-build`, `app`, `test` |
| `requirements/app.txt` | replaces `services.txt`; adds paho-mqtt and PyYAML |
| `requirements/controller.txt` | host-side controller deps (docker, PyYAML) |
| `common/config.py` | `RunConfig`, `load_config`, `dump_config`, `load_scenario` |
| `common/telemetry.py` | `build_payload`, `parse_payload`, `msg_id_for` |
| `common/eventlog.py` | `EventLog` (buffered JSONL) |
| `common/tls.py` | `client_ssl_context` |
| `common/schedule.py` | `wait_until_wall_ns`, `Deadlines` |
| `common/pipeline.py` | `Accepted`, `Rejected`, `PlaintextPipeline`, `make_pipeline` |
| `pki/init_pki.py` | CA + all identities |
| `clients/main.py`, `clients/publisher.py`, `clients/subscriber.py` | role entrypoint, publisher, subscriber pool |
| `mosquitto/mosquitto.conf`, `mosquitto/acl` | broker config |
| `docker-compose.yml` | services, networks, mounts |
| `controller/run_experiment.py`, `controller/stats_sampler.py` | host-side run orchestration and stats |
| `tests/unit/...`, `tests/integration/...` | unit tests (run in the image) and Docker integration tests (run on the host) |

---

### Task 1: One application image, pinned Python patch, app dependencies

**Files:**
- Move: `docker/services.Dockerfile` → `docker/Dockerfile`
- Move: `requirements/services.txt` → `requirements/app.txt`
- Create: `requirements/controller.txt`
- Modify: `.github/workflows/ci.yml`, `pytest.ini`, `.dockerignore`

**Interfaces:**
- Produces:
  - image target `app` (tag `ztt-app:latest`), workdir `/app`, with the packages `common/ pki/ clients/` copied in and `ENTRYPOINT ["python", "-m"]` absent; compose sets `command:`
  - target `test` (tag `ztt-app:test`), which adds pytest, `requirements/controller.txt` and `tests/`
  - pytest marker `integration`, deselected by default through `addopts = -m "not integration"`

- [ ] **Step 1:** Make the file moves with `git mv`. In `docker/Dockerfile`:
  - set `ARG PYTHON_IMAGE=python:3.12.<patch>-slim-bookworm`, using the exact patch version that `docker run --rm ztt-services:test python -V` reports
  - rename the stage `services` to `app`
  - copy `requirements/app.txt` and the source packages into `app`
- [ ] **Step 2:** `requirements/app.txt` adds `paho-mqtt==2.1.0` and `PyYAML==6.0.2`. `requirements/controller.txt` is `docker==7.1.0` and `PyYAML==6.0.2`. The test stage installs `requirements/controller.txt` as well, so controller unit tests run in the image. `pytest.ini` registers the `integration` marker and sets the default `-m "not integration"`.
- [ ] **Step 3:** In CI, update `file: docker/Dockerfile`, `tags: ztt-app:test` and the cache scope to `app`.
- [ ] **Step 4: Verify.** Run `docker build -f docker/Dockerfile --target test -t ztt-app:test . && docker run --rm ztt-app:test pytest -q`. Expected: `14 passed`.
- [ ] **Step 5: Commit** with `refactor(p1): single app image with pinned Python patch`.

---

### Task 2: Run config and scenario loading

**Files:**
- Create: `common/__init__.py`, `common/config.py`
- Test: `tests/unit/__init__.py`, `tests/unit/test_config.py`

**Interfaces:**
- Produces:
  - `RunConfig`, a frozen dataclass with these fields and defaults:
    - `run_id: str`, `approach: str` (`tls_only|gk|abe|kas`), `experiment: str` (`E0|E1|S|E2`)
    - `seed: int = 1`, `n_subscribers: int = 5`, `payload_bytes: int = 256`, `rate_hz: float = 10.0`, `qos: int = 1`
    - `duration_s: float = 60.0`, `warmup_s: float = 10.0`, `drain_s: float = 5.0`
    - `rotation_period_s: float = 30.0`, `kas_cache_ttl_s: float | None = None` (resolved to `rotation_period_s`), `kas_rotate_on_revoke: bool = False`
    - `cpu_limits: dict[str, float] = {}`, `topic: str = "telemetry/s0"`, `t0_ns: int | None = None`
  - `load_config(path: Path) -> RunConfig`, `dump_config(cfg: RunConfig, path: Path) -> None`, `load_scenario(path: Path) -> list[dict]`
  - `MIN_PAYLOAD_BYTES: int`, shared with Task 3

- [ ] **Step 1: Write the failing tests.**

```python
def test_defaults_and_ttl_resolution(tmp_path):      # minimal yaml {run_id, approach, experiment}; kas_cache_ttl_s == rotation_period_s == 30.0
def test_roundtrip_dump_load(tmp_path):             # dump then load equals original, including t0_ns
def test_unknown_approach_rejected(tmp_path):       # approach: "foo" -> ValueError
def test_unknown_key_rejected(tmp_path):            # typo key "rate" -> ValueError (catches silent misconfig)
def test_payload_bytes_too_small_rejected(tmp_path): # payload_bytes: 32 -> ValueError mentioning MIN_PAYLOAD_BYTES
def test_scenario_events_validated(tmp_path):        # [{t: 60, event: revoke, subject: sub-revoked}] ok; missing "t" -> ValueError; empty file -> []
```

- [ ] **Step 2:** Run `pytest tests/unit/test_config.py` in the image. Expected: an ImportError.
- [ ] **Step 3: Implement.** Validation happens in `__post_init__`. `MIN_PAYLOAD_BYTES` lives in `common/telemetry.py`. It is the length of the unpadded payload for `seq = 2**64 - 1` with a 64-character `run_id`. `config.py` imports it, and `telemetry.py` imports nothing from config. **Execute Task 3 before Task 2.** Scenario events need the keys `t` (a number ≥ 0) and `event` (a string); `subject` is optional.
- [ ] **Step 4:** Run the tests. Expected: they pass.
- [ ] **Step 5: Commit** with `feat(p1): run config and scenario loading`.

---

### Task 3: Telemetry payload

**Files:**
- Create: `common/telemetry.py`
- Test: `tests/unit/test_telemetry.py`

**Interfaces:**
- Produces:
  - `msg_id_for(seed: int, seq: int) -> str`: `uuid5(NAMESPACE_ZTT, f"{seed}:{seq}")`, where `NAMESPACE_ZTT` is a fixed UUID constant
  - `build_payload(run_id: str, seed: int, seq: int, payload_bytes: int, sensor: str = "s0") -> bytes`: compact JSON with keys `msg_id, seq, sensor, value, canary, pad`; `value = random.Random(f"{seed}:{seq}").uniform(0, 100)` rounded to 3 decimals; `pad` is a run of `"x"` sized so the result is exactly `payload_bytes` long
  - `parse_payload(data: bytes) -> dict`: raises `ValueError` on anything that is not a JSON object with `msg_id` and `seq`
  - `CANARY_PREFIX = "CANARY-"`

- [ ] **Step 1: Write the failing tests.**

```python
def test_payload_exact_size():                  # len(build_payload("r1", 1, 0, 256)) == 256; also 1024
def test_payload_deterministic():               # same args -> identical bytes; different seq -> different msg_id
def test_payload_contains_canary():             # parse_payload(...)["canary"] == "CANARY-r1-7"
def test_msg_id_depends_on_seed_and_seq_only(): # msg_id_for(1,7) == msg_id_for(1,7) != msg_id_for(2,7)
def test_build_payload_too_small_raises():      # payload_bytes=32 -> ValueError
def test_parse_payload_rejects_non_json():      # b"\xff\x00", b"[]", b'{"x":1}' -> ValueError
```

- [ ] **Step 2:** Run the tests. Expected: they fail. **Step 3:** Implement. **Step 4:** Run the tests. Expected: they pass.
- [ ] **Step 5: Commit** with `feat(p1): deterministic padded telemetry payload with canary`.

---

### Task 4: Buffered JSONL event log

**Files:**
- Create: `common/eventlog.py`
- Test: `tests/unit/test_eventlog.py`

**Interfaces:**
- Produces: `EventLog(path: Path, run_id: str, container: str, role: str, flush_interval_s: float = 2.0)`, with these members:
  - `emit(event: str, **fields) -> None`: in-memory append only, with `ts_ns = time.time_ns()` unless `ts_ns` is passed in fields; thread-safe through one lock held only for the append and the buffer swap
  - `start() -> None`: starts a daemon flush thread
  - `flush() -> None`: swaps the buffer and appends the lines to the file
  - `close() -> None`: stops the thread and does a final flush

- [ ] **Step 1: Write the failing tests.**

```python
def test_emit_does_not_touch_disk(tmp_path):            # emit 3 events, no flush -> file does not exist
def test_flush_writes_required_fields(tmp_path):        # each line json with ts_ns, run_id, container, role, event + extra field
def test_close_flushes_remaining(tmp_path):             # start(); emit; close() -> lines present, thread not alive
def test_concurrent_emit_and_flush_loses_nothing(tmp_path):  # 4 threads x 5000 emits while flush() loops -> exactly 20000 unique (thread, i) lines
```

- [ ] **Steps 2–4:** RED, then implement, then GREEN.
- [ ] **Step 5: Commit** with `feat(p1): buffered JSONL event log`.

---

### Task 5: PKI generation

**Files:**
- Create: `pki/__init__.py`, `pki/init_pki.py`
- Test: `tests/unit/test_init_pki.py`

**Interfaces:**
- Consumes: `load_config` (Task 2), for `n_subscribers`.
- Produces:
  - `identities(n_subscribers: int) -> dict[str, list[str]]`, mapping each container to its logical ids:
    - service containers `mosquitto, registry, gk-server, abe-authority, kas` → `[<same name>]`
    - client containers `publisher, sub-revoked, sub-unauthorized, rogue, archive, late-joiner` → `[<same name>]`
    - `sub-authorized` → `[f"sub-authorized-{i}" for i in range(n)]`
  - `generate(out_dir: Path, n_subscribers: int) -> None`, which writes this layout:
    - `out_dir/ca-private/ca.key`, mounted nowhere
    - `out_dir/<container>/<logical_id>/` containing:
      - `ca.crt`, `tls.crt`, `tls.key` (ECDSA P-256, CA-signed, CN = logical_id, SAN DNS = container name, EKU serverAuth + clientAuth)
      - except for `mosquitto`, also `sign.key` (Ed25519, PKCS8 PEM), `sign.crt` (CA-signed cert for that key, CN = logical_id), `wrap.key` (X25519 PKCS8 PEM) and `wrap.pub` (SPKI PEM)
    - `out_dir/public/<logical_id>/{sign.crt, wrap.pub}`, public material for the registry in P2b
  - all files are mode 0644 (isolation comes from mount scope, not from file modes; see DECISIONS)
  - CLI: `python -m pki.init_pki --out /pki --config /config/config.yaml`

- [ ] **Step 1: Write the failing tests.**

```python
def test_all_identities_created(tmp_path):           # n=3: sub-authorized has 3 dirs; every container in identities() has its dirs
def test_certs_chain_to_ca(tmp_path):                # every tls.crt and sign.crt verifies against ca.crt (issuer + signature)
def test_mosquitto_has_server_san_and_no_extra_keys(tmp_path):  # SAN DNS "mosquitto"; only {ca.crt, tls.crt, tls.key} in its dir
def test_sign_and_wrap_key_types(tmp_path):          # publisher sign.key is Ed25519PrivateKey, wrap.key is X25519PrivateKey; sign.crt public key == sign.key public key
def test_ca_key_only_in_ca_private(tmp_path):        # ca.key bytes appear in no file outside ca-private/
def test_public_dir_has_no_private_keys(tmp_path):   # public/** contains no "PRIVATE KEY"
```

- [ ] **Steps 2–4:** RED, then implement with `cryptography.x509`, then GREEN.
- [ ] **Step 5: Commit** with `feat(p1): init-pki issues CA, TLS, signing and wrapping identities`.

---

### Task 6: Controller core: run preparation, compose wrapper, stats math

**Files:**
- Create: `controller/__init__.py`, `controller/run_experiment.py` (partial), `controller/stats_sampler.py`
- Test: `tests/unit/test_controller.py`, `tests/unit/test_stats_sampler.py`

**Interfaces:**
- Consumes: `RunConfig`, `dump_config`, `load_config` (Task 2).
- Produces:
  - `REPO_ROOT: Path`
  - `make_run_id(cfg_fields: dict, now: datetime) -> str`, format `"{experiment}-{approach}-{YYYYmmddTHHMMSS}"`, lowercased
  - `prepare_run(repo_root: Path, cfg: RunConfig, scenario: list[dict]) -> Path`, which creates:
    - `runs/<id>/{config.yaml, scenario.yaml, pki/, mosquitto-data/}`
    - `results/<id>/`
    - and returns the run dir
  - `set_t0(run_dir: Path, t0_ns: int) -> RunConfig`, which rewrites `config.yaml` with `t0_ns` set
  - `compose_env(cfg: RunConfig) -> dict[str, str]`:
    - `RUN_ID`
    - `COMPOSE_PROFILES`: empty for `tls_only`; otherwise the approach name, plus `e1` or `s` for those experiments
    - `CPUS_<SERVICE>` for each service in `cpu_limits`, with the service name upper-cased and `-` replaced by `_`; the default is `1.0` for every service in the compose file
  - `compose(args: list[str], env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess`, which runs `docker compose -p ztt -f <repo>/docker-compose.yml <args>` with `os.environ | env`
  - in `stats_sampler.py`:
    - `cpu_percent(stats: dict) -> float | None`: `(Δtotal_usage / Δsystem_cpu_usage) * online_cpus * 100`, or `None` when `precpu_stats` lacks the values or Δsystem ≤ 0
    - `mem_bytes(stats: dict) -> int`: `usage - stats.inactive_file` (cgroup v2), falling back to `usage - stats.cache`
    - `StatsSampler(client, project: str, out_path: Path)` with `start()` and `stop()`; one streaming thread per project container (`container.stats(stream=True, decode=True)`, about 1 Hz); each sample becomes a line `{ts_ns, container: <compose service>, cpu_pct, mem_bytes, mem_limit}`; new containers are discovered every 2 s

- [ ] **Step 1: Write the failing tests.**

```python
def test_prepare_run_layout(tmp_path):            # dirs exist; config.yaml loads back equal; scenario.yaml loads back
def test_set_t0_persists(tmp_path):               # load_config(...).t0_ns == value passed
def test_compose_env_profiles():                  # tls_only/E0 -> COMPOSE_PROFILES == ""; gk/E1 -> "gk,e1"
def test_compose_env_cpu_limits():                # cpu_limits {"sub-authorized": 2.0} -> CPUS_SUB_AUTHORIZED == "2.0"
def test_cpu_percent_from_fixture():              # hand-built dict: Δtotal 2e8, Δsystem 4e9, online 4 -> 20.0
def test_cpu_percent_none_without_precpu():       # precpu_stats {} -> None
def test_mem_bytes_cgroup_v2_and_v1():            # inactive_file subtracted; falls back to cache
```

- [ ] **Steps 2–4:** RED, then implement, then GREEN.
- [ ] **Step 5: Commit** with `feat(p1): controller run preparation, compose env and stats math`.

---

### Task 7: Mosquitto, compose stack and broker integration tests

**Files:**
- Create: `mosquitto/mosquitto.conf`, `mosquitto/acl`, `docker-compose.yml`
- Create: `tests/integration/__init__.py`, `tests/integration/conftest.py`, `tests/integration/test_broker.py`

**Interfaces:**
- Consumes: `prepare_run`, `compose_env`, `compose` (Task 6); `pki.init_pki` (Task 5).
- Produces:
  - **Compose project `ztt`.** Services:
    - `init-pki` (profile `init`, `network_mode: none`, mounts `./runs/${RUN_ID}/pki:/pki` and the config file)
    - `mosquitto` (`data-net` only)
    - `publisher` and `sub-authorized` (both networks)
  - **Every client service** uses `image: ztt-app:latest` with a `build:` pointing at target `app`. It sets `ROLE` and `CONTAINER` and mounts:
    - `./runs/${RUN_ID}/pki/<container>:/pki/self:ro`
    - `./runs/${RUN_ID}/config.yaml:/config/config.yaml:ro`
    - `./runs/${RUN_ID}/scenario.yaml:/config/scenario.yaml:ro`
    - `./results/${RUN_ID}:/results`
  - **Limits:** each service sets `cpus: ${CPUS_<SERVICE>:-1.0}`.
  - **Mosquitto mounts:**
    - `./runs/${RUN_ID}/pki/mosquitto/mosquitto:/mosquitto/certs:ro`
    - `./mosquitto/mosquitto.conf` and `acl`, read-only
    - `./runs/${RUN_ID}/mosquitto-data:/mosquitto/data`
  - **`mosquitto.conf`:**
    - `listener 8883`
    - `cafile /mosquitto/certs/ca.crt`, `certfile .../tls.crt`, `keyfile .../tls.key`
    - `require_certificate true`, `use_identity_as_username true`, `tls_version tlsv1.3`
    - `acl_file /mosquitto/config/acl`
    - `persistence true`, `persistence_location /mosquitto/data/`
    - `log_dest stdout`
  - **`acl`:** `pattern readwrite #`
  - **Integration fixture `broker_stack`** (module scope): `prepare_run`, then `compose run --rm init-pki`, then `compose up -d mosquitto`, yielding `(env, run_dir)`, then `compose down -v`. All integration tests are marked `@pytest.mark.integration` and skipped when `docker info` fails.

- [ ] **Step 1: Write the failing tests** in `tests/integration/test_broker.py`. Probe scripts run inside a throwaway `ztt-app` container on `ztt_data-net` with `compose run --rm --no-deps --entrypoint python publisher -c <script>`.

```python
def test_mtls_client_connects(broker_stack):       # probe with /pki/self/publisher certs: ssl handshake + MQTT CONNACK rc 0 -> prints "OK"
def test_client_without_cert_refused(broker_stack): # probe with CA only, no client cert -> handshake raises ssl.SSLError -> prints "REFUSED"
def test_no_plaintext_listener(broker_stack):      # TCP connect to mosquitto:1883 fails -> prints "CLOSED"
def test_mosquitto_secrets_isolation(broker_stack): # compose exec mosquitto find / -name "*.key" (excluding /proc, /sys) == ["/mosquitto/certs/tls.key"]
```

- [ ] **Step 2:** Run `pytest -m integration tests/integration/test_broker.py -v` on the host. Expected: FAIL, because there is no compose file yet.
- [ ] **Step 3:** Write the compose file, the Mosquitto config and the ACL.
- [ ] **Step 4:** Run the tests. Expected: 4 passed.
- [ ] **Step 5: Commit** with `feat(p1): mosquitto mTLS broker, compose stack, broker integration tests`.

---

### Task 8: tls_only clients (TLS context, schedule, pipeline, publisher, subscriber pool)

**Files:**
- Create: `common/tls.py`, `common/schedule.py`, `common/pipeline.py`, `clients/__init__.py`, `clients/main.py`, `clients/publisher.py`, `clients/subscriber.py`
- Test: `tests/unit/test_schedule.py`, `tests/unit/test_pipeline.py`

**Interfaces:**
- Consumes: `RunConfig`/`load_config` (Task 2), `build_payload`/`parse_payload` (Task 3), `EventLog` (Task 4), the PKI layout (Task 5).
- Produces:
  - `client_ssl_context(identity_dir: Path) -> ssl.SSLContext`: TLS 1.3 minimum, verifies `ca.crt`, loads `tls.crt`/`tls.key`, `check_hostname=True`
  - `wait_until_wall_ns(t0_ns: int) -> None`: coarse sleep, then spin for the last 2 ms
  - `Deadlines(rate_hz: float, duration_s: float)` with these members:
    - `count: int = round(rate_hz * duration_s)`
    - `offset_s(k: int) -> float = k / rate_hz`
    - `next_due(elapsed_s: float, k: int) -> tuple[int, int]`: returns `(k_to_publish, skipped)`; skips every k whose deadline is already more than one period in the past
  - pipeline types:
    - `Accepted(msg_id: str, seq: int, publisher_id: str)`
    - `Rejected(reason: str)`, where reason is one of the spec §7.1 reasons
  - `PlaintextPipeline` with these members:
    - `protect(topic: str, seq: int, plaintext: bytes) -> bytes`: identity
    - `unprotect(topic: str, data: bytes) -> Accepted | Rejected`: `parse_payload`; any exception becomes `Rejected("malformed")`; `publisher_id` is `"publisher"`, because tls_only has no envelope
  - `make_pipeline(cfg: RunConfig, role: str)`: `tls_only` returns `PlaintextPipeline`; other approaches raise `NotImplementedError` until P2a
  - `clients/main.py`: reads `ROLE` (`publisher|subscriber`), `CONTAINER`, `CONFIG_PATH`, `RESULTS_DIR`, then dispatches to `publisher.run(cfg, container)` or `subscriber.run(cfg, container)`
  - **Publisher:**
    - one paho client (`client_id = CONTAINER`, VERSION2, MQTTv311, `max_inflight_messages_set(1000)`, `loop_start`), connected before t0
    - `wait_until_wall_ns(t0)`, then publishes on the `Deadlines` schedule from a `perf_counter` anchor
    - emits `published(msg_id, seq, topic, bytes)` and `publish_skipped(seq)`
    - at the end, waits up to `drain_s` for outstanding QoS 1 acks, then disconnects and closes the log
  - **Subscriber pool:**
    - logical ids are the subdirectories of `/pki/self/` (sorted); one paho client and one `EventLog(results/<container>-<logical_id>.jsonl)` per member
    - subscribes to `telemetry/#` at QoS `cfg.qos` in `on_connect`
    - `on_message` emits `received(topic, bytes)` and then `accepted(msg_id, seq, publisher_id)` or `rejected(reason)`
    - runs until `t0 + duration_s + drain_s`, then disconnects every member and closes the logs
  - **Lifecycle events** for both roles: `started`, `connected`, `stopped`. Nothing on the hot path does `print` or file I/O.

- [ ] **Step 1: Write the failing tests.**

```python
def test_deadline_count_and_offsets():           # Deadlines(10, 2).count == 20; offset_s(5) == 0.5
def test_late_start_skips_missed_deadlines():     # rate 10: next_due(elapsed_s=1.05, k=0) == (10, 10)
def test_on_time_publishes_next():                # next_due(elapsed_s=0.31, k=3) == (3, 0)
def test_plaintext_pipeline_roundtrip():          # protect is identity; unprotect(build_payload(...)) -> Accepted(msg_id, seq, "publisher")
def test_plaintext_pipeline_rejects_garbage():    # b"\xff\xfe", b"{}" -> Rejected("malformed")
def test_make_pipeline_unimplemented_approach():  # approach "gk" -> NotImplementedError
```

- [ ] **Steps 2–4:** RED, then implement, then GREEN. Run in the image with `pytest tests/unit -q`.
- [ ] **Step 5: Commit** with `feat(p1): tls_only publisher and subscriber pool`.

---

### Task 9: End-to-end controller run and integration test

**Files:**
- Modify: `controller/run_experiment.py` (adds `run` and the CLI)
- Test: `tests/integration/test_tls_only_run.py`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `run(cfg: RunConfig, scenario: list[dict], repo_root: Path = REPO_ROOT, startup_margin_s: float = 10.0) -> RunResult`, which:
    1. calls `prepare_run`
    2. runs `compose run --rm init-pki`
    3. calls `set_t0(now + startup_margin_s)`
    4. writes `results/<id>/metadata.json` with the host platform, CPU count, total memory if available, Docker server version, image ids of `ztt-app:latest` and `eclipse-mosquitto:2`, and `t0_ns`
    5. runs `compose up -d`
    6. starts `StatsSampler`
    7. waits for every container whose service is not `mosquitto` to exit, with a timeout of `startup_margin_s + duration_s + drain_s + 60`
    8. stops the sampler
    9. saves `compose logs --no-color` to `results/<id>/compose.log`
    10. runs `compose down -v --remove-orphans` inside a `finally`
  - `RunResult(run_id: str, exit_codes: dict[str, int])`, with `ok` true if every code is 0
  - CLI: `python controller/run_experiment.py --approach tls_only --experiment E0 [--set key=value ...] [--build]`; when run as a script it inserts the repo root into `sys.path`; it exits 1 if not `ok`

- [ ] **Step 1: Write the failing test.** Config: `duration_s=15, warmup_s=2, rate_hz=10, n_subscribers=2, drain_s=3`.

```python
def test_tls_only_run_end_to_end(tmp_repo_or_repo_root):
    result = run(cfg, [])
    assert result.ok
    pub = read_jsonl(results / "publisher.jsonl")
    published = {e["msg_id"] for e in pub if e["event"] == "published"}
    assert len(published) >= 140                      # ~150 at 10 Hz x 15 s
    for i in range(2):
        sub = read_jsonl(results / f"sub-authorized-sub-authorized-{i}.jsonl")
        accepted = {e["msg_id"] for e in sub if e["event"] == "accepted"}
        assert accepted == published                  # QoS 1, nothing lost
        assert all(set(e) >= {"ts_ns","run_id","container","role","event"} for e in sub)
    canary_hits = [p for p in results.glob("*.jsonl") if b"CANARY-" in p.read_bytes()]
    assert canary_hits == []                          # canary never logged
    services = {json.loads(l)["container"] for l in (results / "resources.jsonl").open()}
    assert {"mosquitto", "publisher", "sub-authorized"} <= services
    assert (results / "metadata.json").exists()
```

- [ ] **Step 2:** Run `pytest -m integration tests/integration/test_tls_only_run.py -v`. Expected: it fails, because `run` is not defined.
- [ ] **Step 3:** Implement `run` and the CLI.
- [ ] **Step 4:** Run the test. Expected: it passes. Then run the CLI once by hand and check its exit code is 0.
- [ ] **Step 5: Commit** with `feat(p1): controller runs a full tls_only run end to end`.

---

### Task 10: CI integration job, DECISIONS, README

**Files:**
- Modify: `.github/workflows/ci.yml`, `DECISIONS.md`, `README.md` §8

- [ ] **Step 1: CI.**
  - Add the job `integration`, with `needs: unit`, triggered on `pull_request` and on `push` to `main`.
  - Its steps are checkout, `actions/setup-python@v5` (3.12), `pip install -r requirements/controller.txt pytest==8.3.4`, buildx build of target `app` with `load: true` and tag `ztt-app:latest` (same GHA cache scope), then `pytest -m integration -v`.
  - Upload `results/` as an artifact on failure.
- [ ] **Step 2: DECISIONS** (P1 section):
  - one image for all roles
  - host bind mounts under `runs/<id>/`, with the identity layout `<container>/<logical_id>/`
  - ECDSA P-256 TLS keys, plus separate Ed25519 signing and X25519 wrapping keys, and a CA-issued `sign.crt`
  - 0644 file modes, because isolation is by mount scope
  - `init-pki` behind profile `init`, run by the controller
  - the controller uses the `docker compose` CLI plus the Docker SDK (stats, waits) and never joins a network
  - `drain_s` added to the config
  - `publish_skipped` event
  - single topic `telemetry/s0`, with subscribers on `telemetry/#`
  - registry, key services, rogue and the e2 stubs deferred to the phases that use them
  - crypto keys use OS randomness, not the seed
- [ ] **Step 3: README §8:** how to build `ztt-app`, run unit tests, run integration tests, and do one `tls_only` run.
- [ ] **Step 4: Verify** locally with `docker run --rm ztt-app:test pytest -q` and `pytest -m integration -v`. Both must be green.
- [ ] **Step 5: Commit** with `ci(p1): integration job, decisions, run docs`. Push and check both CI jobs; the user has authorized pushing phase branches.
