# Zero-Trust Telemetry — Implementation Specification

This document is the single source of truth for implementing the testbed. Read it fully before writing code. When something here conflicts with your own preference, follow this document; when something is not covered, choose the simplest option that keeps the **fairness rules** (§3) intact and note the decision in `DECISIONS.md`.

---

## 1. Project goal (context for the implementer)

We compare **three key-management approaches** for end-to-end encrypted MQTT telemetry over an **untrusted broker**:

| ID | Approach | One-line idea |
|---|---|---|
| `gk` | Group Key | A group-key server pushes a symmetric epoch key, wrapped per member, to all authorized subscribers. |
| `abe` | CP-ABE | The publisher encapsulates the epoch key under an attribute policy; an attribute authority issues attribute keys to subscribers. |
| `kas` | Key Authorization Service | Subscribers request the epoch key on demand; the KAS checks authorization on every request. |
| `tls_only` | Baseline | Conventional MQTT over mTLS, plaintext payload. Used only for comparison in E0 and to show the broker reads plaintext. |

**Everything except the key-management approach stays constant**: AES-256-GCM payload encryption, COSE envelopes, Ed25519 signatures, sequence-number replay detection, mTLS on every connection.

### Experiments

| ID | Name | Status | Question |
|---|---|---|---|
| E0 | Normal operation + periodic key rotation | Mandatory | What does each approach cost in latency, throughput, key generation/encapsulation and key-update overhead? |
| E1 | Subscriber revocation + key rotation | Mandatory | How fast and at what cost does each approach deny a revoked subscriber access to new messages? What do cached keys allow? |
| S | Minimal security validation | Mandatory | Broker cannot read payloads; unauthorized subscriber cannot decrypt; altered messages fail verification. |
| E2 | Late joining + historical access | **Later** — keep hooks only (§11) | Can a newly authorized subscriber decrypt specifically permitted historical messages? |

### Out of scope (do NOT implement)
Transport-layer comparisons, metadata/topic privacy, DoS resistance, an adversary proxy, multiple brokers, HKDF ratchets, tree-based rekeying (LKH/MLS), ABAC policy engines, OAuth/ACE tokens, Prometheus/Grafana/cAdvisor.

---

## 2. Threat model (what the code must enforce)

- **Broker (Mosquitto): untrusted.** It sees all ciphertext and metadata. It must never receive key material and must not be attached to the control network.
- **Rogue client: active adversary.** Records traffic it sees on the broker and injects altered, forged and replayed messages.
- **Trusted:** the publisher, authorized subscribers, the registry and the key services. Their compromise is out of scope.
- Access control is **cryptographic**. Mosquitto ACLs are permissive on purpose; no security property may depend on them.

---

## 3. Fairness rules (non-negotiable)

These rules guarantee that measured differences come from the key-management approach only.

1. One payload pipeline for all approaches. Approaches differ **only** through the `KeyProvider` implementations (§6).
2. Same payload size, publication rate, QoS, number of subscribers, rotation period, CPU/memory limits and run duration for every approach within an experiment.
3. Same client image for every client role; roles are selected by environment variables.
4. No debug logging, `print`, or synchronous disk I/O on the hot path (publish → receive → verify → decrypt). Buffer log events in memory and flush asynchronously or at shutdown.
5. Exclude a warm-up period (default 10 s) from all metrics.
6. Every random choice uses a seed from the run config.

---

## 4. Tech stack

| Concern | Choice | Notes |
|---|---|---|
| Language | Python 3.10+ (pin one version for all images) | |
| MQTT | `paho-mqtt` 2.x | Pass `CallbackAPIVersion.VERSION2` explicitly. |
| Broker | `eclipse-mosquitto:2` (official image, unmodified) | |
| Crypto | `cryptography` | AES-GCM, Ed25519, X25519, HKDF, X.509. |
| COSE | `pycose` 1.x | `Enc0Message` (A256GCM) and `Sign1Message` (EdDSA). |
| CP-ABE | `charm-crypto`, scheme **AC17** (`charm.schemes.abenc.ac17`, FAME-style CP-ABE) | Build from the GitHub source in a dedicated image stage. BSW07 is an acceptable fallback; record the choice in `DECISIONS.md`. |
| Services | `FastAPI` + `uvicorn` with TLS client-certificate verification | Push notifications via Server-Sent Events (`sse-starlette`). |
| Orchestration | Docker Compose with profiles; host-side controller using the Docker SDK for Python | |
| Analysis | `pandas` (+ `matplotlib` for plots) | |
| Tests | `pytest` | |

**Risk first:** charm-crypto is the most likely source of build problems. Milestone M0 (§12) exists to prove it works before anything else is built.

---

## 5. Architecture

### 5.1 Networks
Two Docker networks, both `internal: true`:

| Network | Members | Purpose |
|---|---|---|
| `data-net` | mosquitto, all clients | MQTT traffic only. |
| `control-net` | registry, the selected key service, all clients | Certificates, keys, authorization, notifications. **The broker is never attached.** |

The controller runs on the host and talks only to the Docker API. It never connects to either network. Timed events come from the scenario file (§8), not from runtime commands.

### 5.2 Services (docker-compose)

| Service | Image | Networks | Profile | Role |
|---|---|---|---|---|
| `init-pki` | client image (one-shot) | none | always | Generates the CA, the X.509 certificates, the Ed25519 signing keys and the X25519 wrapping keys for every identity. Writes them to a volume, one subdirectory per identity. |
| `registry` | services image | control | always | The CA trust anchor plus an authorization server. Holds the authorization table, applies scheduled authorization changes and notifies the key service. |
| `gk-server` | services image | control | `gk` | Group-key server. |
| `abe-authority` | services image (charm stage) | control | `abe` | CP-ABE attribute authority. |
| `kas` | services image | control | `kas` | Key Authorization Service. |
| `mosquitto` | eclipse-mosquitto:2 | data | always | Untrusted broker. |
| `publisher` | client image | data, control | always | Telemetry publisher. |
| `sub-authorized` | client image | data, control | always | Logical subscriber pool (§5.3), N members. |
| `sub-revoked` | client image | data, control | E1 | Revoked at the scheduled time; keeps trying to decrypt. |
| `sub-unauthorized` | client image | data, control | S | Never authorized; tries to get keys and decrypt. |
| `rogue` | client image | data | S | Broker-view recorder and injector (§9). |
| `archive`, `late-joiner` | client image | data (+control for late-joiner) | `e2` (stubs only) | See §11. |

**Secrets isolation:** each container mounts **only its own** identity directory, read-only, plus the CA certificate. The broker gets only its server certificate and key. Add a test that fails if any key file other than its own server key is reachable inside the mosquitto container.

### 5.3 Subscriber pool
To vary N without running N containers, `sub-authorized` can host N logical subscribers in one process (asyncio). Each has its own identity, certificates, wrapping key, MQTT client ID and key cache. N comes from the run config (default values: 5, 20, 50). Per-client CPU and memory figures are taken from the container as a whole and divided by N. Document this in `DECISIONS.md`.

### 5.4 Mosquitto configuration
- A single TLS listener on 8883, `require_certificate true`, `use_identity_as_username true`, TLS 1.3.
- An ACL that allows everything (security must not depend on it).
- `persistence true`, so the S-suite can scan `mosquitto.db` (§9).
- QoS 1 for all application traffic.

---

## 6. Core abstraction: `KeyProvider`

Every approach implements the same two interfaces. The payload pipeline never knows which approach is active.

```python
class PublisherKeyProvider(Protocol):
    async def start(self) -> None: ...
    def current(self, topic: str) -> tuple[str, bytes]:
        """Return (kid, 32-byte AES key) for the current epoch. Must not block on the network."""
    # Rotation notifications from the key service update the current epoch internally.

class SubscriberKeyProvider(Protocol):
    async def start(self) -> None: ...
    async def get(self, kid: str, topic: str) -> bytes:
        """Return the AES key for kid, or raise KeyUnavailable / KeyDenied."""
```

- **kid format:** `"{approach}:{topic}:{key_epoch}:{member_version}"`. It is carried in the COSE protected header, so every message is self-describing. This is required for E2.
- **Pending-key buffer:** when a subscriber receives a message whose kid it doesn't hold, it buffers the message (bounded, default 1000) and fetches or waits for the key. Log the time the message spent waiting. **This waiting time is the main way approaches differ in E0 latency, so measure it, don't hide it.**
- `tls_only` uses a null provider and a plaintext pipeline (§7.3).

### 6.1 Group Key (`gk`)
- At each rotation, the server generates a random 32-byte epoch key. For each authorized member (and the publisher), it wraps the key: X25519 ECDH with the member's public wrapping key, then HKDF-SHA256, then AES-256-GCM.
- Distribution is a **push**: each client holds a mTLS SSE stream to `gk-server`, and the server sends the client its own wrapped key.
- Rotation triggers: periodic (`rotation_period_s`) and immediately on revocation (notified by the registry).
- Cost to measure: time to generate the key and wrap it N times, bytes pushed, and time until the last member acknowledges (clients POST an ack after unwrapping).

### 6.2 CP-ABE (`abe`)
- **Two counters**:
  - `key_epoch`: the publisher's data-encryption key (DEK) rotation.
  - `member_version`: bumped only on revocation.
- **User keys:** the authority issues each authorized subscriber an AC17 secret key for the attributes `{TELEMETRY, MV<member_version>}`. Attribute names are alphanumeric only.
- **Periodic rotation (E0):** the publisher generates a new DEK and encapsulates it under the policy `(TELEMETRY and MV<member_version>)`:
  1. take a random GT element,
  2. ABE-encrypt it,
  3. derive the DEK as SHA-256 of the serialized element.

  The publisher then publishes the ABE ciphertext as a **retained** message on `keys/<topic>/<kid>` through the broker. This is safe because it is ciphertext. Subscribers fetch it when they see an unknown kid. **No user keys are re-issued on periodic rotation.** This is the property that sets CP-ABE apart in E0.
- **Revocation (E1):** the registry notifies the authority. The authority increments `member_version`, issues new user keys to every authorized subscriber except the revoked one, and tells the publisher the new version over SSE. The publisher immediately rotates its DEK under the new policy.
- Cost to measure: encapsulation time, ABE ciphertext size, user-key generation time × (N−1) on revocation, and key-update bytes.

### 6.3 KAS (`kas`), per-epoch key with caching
- The KAS generates and stores the epoch DEK, keeping the full epoch history (needed for E2). The publisher fetches the current DEK from the KAS at each rotation and is notified of rotations over SSE.
- A subscriber that sees an unknown kid sends a request (`POST /key {kid}`) over mTLS. The KAS checks authorization with the registry **on every request** and returns the DEK wrapped to the subscriber, using the same wrap as GK. A refused request returns 403 and is logged as `key_denied`.
- The subscriber caches keys by kid for `kas_cache_ttl_s` (default: the epoch length).
- `kas_rotate_on_revoke` (bool, default `false`):
  - `false`: a revoked subscriber keeps decrypting with its cached key until the epoch ends. **This is the cached-key limitation E1 must show.**
  - `true`: the KAS starts a new epoch immediately when a revocation happens.
- Cost to measure: request count, request latency, KAS CPU, and bytes.

---

## 7. Message format

### 7.1 Protected message (all approaches except `tls_only`)
The message is encrypted, then signed:

1. **Inner `COSE_Encrypt0`** (alg A256GCM, random 96-bit IV).
   - Protected header: `kid`.
   - External AAD: the UTF-8 topic, so a message moved to another topic fails to decrypt.
   - Plaintext: the telemetry JSON (§7.2).
2. **Outer `COSE_Sign1`** (alg EdDSA / Ed25519).
   - Protected header: `publisher_id`, `seq` (uint64, starting at 0, strictly increasing per publisher), `ts_ns`.
   - Payload: the serialized `Encrypt0`.

Subscriber processing order:
1. Verify the signature with the publisher certificate issued by the CA.
2. Check `seq` against a per-publisher sliding window (reject duplicates and anything older than the window).
3. Get the key for the kid.
4. Decrypt with the topic as AAD.

Every rejection is logged with a reason: `bad_signature`, `unknown_publisher`, `replay`, `key_unavailable`, `key_denied`, `decrypt_failed`, `malformed`.

### 7.2 Telemetry payload
Deterministic JSON padded to a fixed size (`payload_bytes`, default 256), containing:
- `msg_id`, a UUID derived from the seed and seq,
- `sensor` and `value` fields,
- a **canary string** `CANARY-<run_id>-<seq>`, used by the S-suite.

### 7.3 `tls_only` baseline
The same JSON is published in plaintext over the same mTLS connection, with no COSE. The subscriber parses it and logs the same events, so latency is comparable.

---

## 8. Configuration and scenario files

- **`runs/<run_id>/config.yaml`** sets:
  - `approach`, `experiment`, `seed`
  - `n_subscribers`, `payload_bytes`, `rate_hz`, `qos`
  - `duration_s`, `warmup_s`, `rotation_period_s`
  - `kas_cache_ttl_s`, `kas_rotate_on_revoke`
  - `cpu_limits`
- **`runs/<run_id>/scenario.yaml`** holds timed events relative to t0, for example `[{t: 60, event: revoke, subject: sub-revoked}]`. The registry applies authorization events; clients apply client-side events.
- **t0** is a wall-clock timestamp written by the controller into the config before start. Every container waits until t0. All containers share the host clock, so `time.time_ns()` is directly comparable across containers. Use `time.perf_counter_ns()` for durations inside one process.

---

## 9. Security validation suite (S)

| Test | How | Pass condition |
|---|---|---|
| S1: broker cannot read payloads | (a) The `rogue` client subscribes to `#` and records everything (equivalent to the broker's view). (b) After the run, the controller copies `mosquitto.db` out and scans both for the canary prefix. | 0 canary matches for `gk`, `abe` and `kas`; matches **present** for `tls_only` (positive control). |
| S2: unauthorized subscriber cannot decrypt | `sub-unauthorized` subscribes to all topics, requests keys from the active key service, and attempts to decrypt. | 0 successful decryptions; key requests denied (`kas`); no wrapped key received (`gk`); ABE decryption fails for missing attributes (`abe`). |
| S3: altered messages fail verification | `rogue` replays captured messages and injects mutations: a bit flip in the ciphertext, a bit flip in the signature, a modified `seq`/`kid` header, a message re-signed with the rogue's own (CA-issued, unauthorized) key, and a valid message moved to another topic. | 100 % of injected messages rejected, each with the expected reason, in every protected approach. |

The S-suite outputs a pass/fail table per approach to `results/<run_id>/security.csv`.

---

## 10. Logging, measurement and metrics

### 10.1 Event log
Each process writes JSONL to `results/<run_id>/<container>[-<logical_id>].jsonl`. Every record contains `ts_ns`, `run_id`, `container`, `role` and `event`, plus fields specific to the event.

Events to log:
- `published`, `received`, `accepted`, `rejected(reason)`, `buffered(wait_ns)`
- `key_requested`, `key_received`, `key_denied`
- `rotation_started`, `rotation_completed`
- `revoked`
- `crypto_op(op, duration_ns, bytes)`, where `op` is one of: `encrypt`, `sign`, `verify`, `decrypt`, `wrap`, `unwrap`, `abe_encap`, `abe_decap`, `abe_keygen`, `dek_gen`
- `ctrl_bytes(direction, bytes)` for every control-plane message

### 10.2 Resource sampling
The controller samples `docker stats` for every container at 1 Hz through the Docker SDK and writes the samples to `results/<run_id>/resources.jsonl`.

### 10.3 Metrics (computed by `analysis/analyze.py`)

| Experiment | Metric | Definition |
|---|---|---|
| E0 | End-to-end latency, median and P95 | From `published.ts_ns` to `accepted.ts_ns`, joined on `msg_id`, after warm-up. Report all messages, and separately the messages in the 2 s after each rotation (where the approaches differ). |
| E0 | Crypto throughput | Microbenchmark (`bench/`): messages per second of the full protect and unprotect pipeline per approach, with a pre-loaded key. |
| E0 | Key generation / encapsulation cost | Median `duration_ns` of `dek_gen`, `wrap`×N, `abe_encap`, and KAS request handling, per rotation. |
| E0 | Key-update overhead | Per rotation: control-plane bytes, control-plane messages, and time until the last subscriber holds the new key. |
| E1 | Revocation exposure | From the `revoked` event to the last `accepted` message of `sub-revoked`, plus the number of messages published after revocation that it still decrypted. |
| E1 | Revocation cost | Time from `revoked` until the new key state is complete for all remaining members, plus bytes and CPU at the key service. |
| E1 | Cached-key effect | The KAS exposure figure for `kas_rotate_on_revoke` = `false` vs `true`, and across `kas_cache_ttl_s` values. |
| All | CPU and memory | From `resources.jsonl`, per container (divided by N for the pool). |

The analysis outputs one CSV row per run with all metrics, plus aggregate CSVs (mean, median, 95 % CI over repetitions) and plots. Target **10–30 repetitions** per configuration.

---

## 11. Hooks for E2 (do not implement yet, but do not block it)

- Keys are self-describing: the kid is in every message (§6).
- Key services **retain the epoch history** and decide access per kid through the registry. Historical access must be an authorization decision, not an impossibility.
- The registry authorization table already supports a validity range per subject, e.g. `authorized_from_epoch` / `authorized_until_epoch`.
- Reserve the compose profile `e2` with stub services `archive` (a `#` subscriber that writes raw messages to a volume) and `late-joiner`. They can be empty entrypoints for now.

---

## 12. Milestones and acceptance criteria

Implement in order. Do not start a milestone until the previous one passes.

| # | Milestone | Done when |
|---|---|---|
| M0 | **Spike** | charm-crypto AC17 runs keygen, encrypt and decrypt inside the services image. pycose builds an `Sign1(Encrypt0)` message and reads it back. Both have pytest tests. |
| M1 | PKI + broker + baseline | `init-pki` issues all identities. Mosquitto accepts only mTLS clients. `tls_only` publisher and subscriber exchange messages. JSONL logs and `docker stats` sampling work. The controller runs one full run end to end. |
| M2 | Envelope + KeyProvider + GK | The protected pipeline works with `gk`, including periodic rotation, the pending-key buffer and the rejection reasons. |
| M3 | KAS | `kas` works, with the cache and both `rotate_on_revoke` modes. |
| M4 | CP-ABE | `abe` works, with retained key topics and the two counters. |
| M5 | E1 | Registry schedule and revocation notifications work for all three approaches. `sub-revoked` behaves as specified. |
| M6 | S-suite | All S tests pass for the protected approaches, and S1 detects the canary in `tls_only`. |
| M7 | Analysis + matrix | `controller/run_matrix.py` runs the full E0/E1/S matrix with repetitions. `analyze.py` produces the CSVs and plots. |

Each milestone ends with: tests passing, `README.md` updated with how to run it, and decisions recorded in `DECISIONS.md`.

---

## 13. Repository layout

```
.
├── IMPLEMENTATION_SPEC.md      # this file
├── DECISIONS.md                # implementer decisions and deviations
├── docker-compose.yml
├── docker/                     # Dockerfiles: client, services, services-abe stage
├── mosquitto/                  # mosquitto.conf, acl
├── common/                     # envelope (COSE), crypto helpers, wrap, logging, config
├── keyproviders/               # null.py, gk.py, abe.py, kas.py (publisher + subscriber sides)
├── clients/                    # publisher.py, subscriber.py (+pool), rogue.py, roles entrypoint
├── services/                   # registry/, gk_server/, abe_authority/, kas/
├── pki/                        # init_pki.py
├── controller/                 # run_experiment.py, run_matrix.py, stats_sampler.py
├── runs/                       # generated configs + scenarios (git-ignored)
├── results/                    # logs + metrics (git-ignored)
├── analysis/                   # analyze.py, plots.py
├── bench/                      # crypto microbenchmarks
└── tests/                      # unit + integration
```

---

## 14. Implementation tips and pitfalls

- **charm-crypto:** build it from the GitHub source with PBC and GMP in a separate Dockerfile stage, and pin the commit. If Python 3.11+ breaks the build, use 3.10 for **all** images (fairness rule 3). Serialize ABE objects with `charm.core.engine.util.objectToBytes` / `bytesToObject`.
- **paho-mqtt 2.x** changed the callback signatures. Use `VERSION2` everywhere, and don't copy 1.x examples.
- **Mosquitto 2** has no default listener. Configure 8883 explicitly, and don't expose 1883.
- **Rate control:** schedule publications against absolute deadlines (`t0 + k/rate`) with `perf_counter`, not with `sleep(1/rate)`, which drifts.
- **Hot-path logging:** append events to an in-memory list and flush in a background task or at shutdown.
- **Keep the canary out of logs.** Otherwise S1 can detect it in the logs and pass for the wrong reason. Log only `msg_id`.
- **SSE reconnects:** if a stream drops, the client must reconnect and fetch the current state (current epoch, or its wrapped key). Otherwise missed rotations look like key-availability failures.
- **Idempotent rotation:** a rotation notification that arrives twice must not create two epochs.
- **CPU contention on one host:** set the same `cpus` limit for each service across approaches. Optionally pin the key service and the pool to separate cores with `cpuset`, and record the host specs in each run's metadata.
- **Fail closed:** any exception in verify or decrypt becomes a logged rejection, never an accepted message.
- **Don't optimise one approach only.** For example, caching ABE decryption results while not caching GK unwraps would violate fairness rule 1.

---

## 15. Definition of done (first implementation round)
- `python controller/run_matrix.py --experiments E0 E1 S --reps 10` completes unattended.
- `results/summary/` contains the E0 and E1 metric CSVs, `security.csv` showing every S test passing for `gk`, `abe` and `kas`, and the plots.
- `README.md` explains setup, one-command runs and how to add an approach.
