# P2a — Envelope, KeyProvider, Replay Window, Pending-Key Buffer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the protected payload pipeline that every approach will share: a `Sign1(Encrypt0)` envelope, the `KeyProvider` interfaces, publisher trust, the per-publisher replay window, the pending-key buffer, and every rejection reason. The pipeline is proven with a static in-memory key provider, and the existing `tls_only` run keeps passing.

**Architecture:**
- **Sync publisher side.** `ProtectedSender.protect()` is synchronous and calls `PublisherKeyProvider.current()`.
- **Async subscriber side.** `Receiver.receive()` is a coroutine that runs these checks in order:
  1. verify the signature
  2. check `seq` against the replay window
  3. get the key, buffering the message if the key is pending
  4. decrypt
- **One result type.** Every message ends as exactly one `Accepted` or `Rejected`, delivered through one `on_result` callback.
- **Asyncio subscriber pool.** The pool moves to one asyncio loop. Paho's network threads hand messages to it with `call_soon_threadsafe`.
- **Background loop for the publisher.** The publisher gets a background asyncio loop for its key provider (GK/KAS/ABE will need SSE there), while its hot loop stays synchronous.

**Tech Stack:** pycose 1.1.0 (+ cbor2 5.6.5), cryptography, asyncio, paho-mqtt 2.1.0, pytest.

**Spec:** `IMPLEMENTATION_SPEC.md` (§3 rule 1 and rule 4, §6, §7.1, §10.1, §11, §14 "Fail closed", "Don't optimise one approach only") and `docs/superpowers/specs/2026-11-28-phased-implementation-design.md`.

## Global Constraints

- **No git commits or pushes by the implementer.** The user commits. Each task ends with a checkpoint that lists the changed files.
- **Message order is encrypt-then-sign.** The inner `COSE_Encrypt0` uses alg A256GCM, a random 96-bit IV, protected header `kid`, and the UTF-8 topic as external AAD. The outer `COSE_Sign1` uses alg EdDSA with protected headers `publisher_id`, `seq` (uint64, starting at 0, strictly increasing per publisher) and `ts_ns`.
- **Subscriber order:**
  1. verify the signature with the CA-issued publisher certificate
  2. check `seq` against a per-publisher sliding window (reject duplicates and anything older than the window)
  3. get the key for the kid
  4. decrypt with the topic as AAD
- **Rejection reasons** are exactly `bad_signature`, `unknown_publisher`, `replay`, `key_unavailable`, `key_denied`, `decrypt_failed`, `malformed`.
- **kid format:** `"{approach}:{topic}:{key_epoch}:{member_version}"`, carried in the Encrypt0 protected header (COSE label 4).
- **Pending-key buffer:** bounded, with a default of 1000. Log the time each message spent waiting as `buffered(wait_ns)`.
- **Fail closed:** any exception in verify or decrypt becomes a logged rejection, never an accepted message.
- **`crypto_op(op, duration_ns, bytes)`** events are logged for `encrypt`, `sign`, `verify` and `decrypt`.
- **Fairness rule 4:** no print and no disk I/O on the hot path; events go only to the in-memory `EventLog.emit`.
- **P0 facts (DECISIONS.md):**
  - text-string header labels
  - never name a constant `KID` (it shadows `pycose.headers.KID`)
  - `verify_signature()` returns `False` and does not raise
  - wrong key or AAD makes `decrypt()` raise
  - decode errors, an unexpected message type or an unexpected `alg` must map to `malformed`

## Review Focus

1. **A forged message (bad signature) carrying a future `seq`.** It must not advance or poison the replay window, so the genuine message with that seq is still accepted. Pinned by `test_bad_signature_does_not_advance_window` (Task 6).
2. **A replay of a message that is still waiting for its key.** It must be rejected as `replay` and must not create a second buffered copy. Pinned by `test_replay_while_pending_rejected` (Task 6).
3. **Many messages for one unknown kid.** They must trigger one `get()` call, not one per message, and must all be released in arrival order when the key arrives. Pinned by `test_one_fetch_per_kid_and_release_in_order` (Task 6).
4. **The key provider raises something unexpected, or never answers.** The buffered messages must become `key_unavailable` after `key_wait_timeout_s`, and must never hang or be dropped silently. Pinned by `test_provider_error_and_timeout_fail_closed` (Task 6).
5. **Alg confusion,** meaning a Sign1 whose protected `alg` is not EdDSA or an Encrypt0 that is not A256GCM. It must map to `malformed`, never `accepted`. Pinned by `test_alg_confusion_is_malformed` (Task 2).

---

## File map

| Path | Responsibility |
|---|---|
| `common/config.py` (modify) | adds `replay_window`, `pending_buffer` and `key_wait_timeout_s`; validates `topic` |
| `common/kid.py` | `make_kid`, `parse_kid`, `Kid` |
| `common/envelope.py` | `seal`, `open_signed`, `open_encrypted`, `decrypt` and the envelope errors |
| `common/trust.py` | `PublisherTrust`: publisher_id → Ed25519 public key, from CA-verified `sign.crt` files |
| `common/replay.py` | `ReplayWindow`, `ReplayGuard` |
| `keyproviders/base.py` | `PublisherKeyProvider`, `SubscriberKeyProvider` protocols, `KeyUnavailable`, `KeyDenied` |
| `keyproviders/static.py` | `StaticKeyProvider` (tests and future bench) |
| `common/pipeline.py` (rewrite) | `Accepted`, `Rejected`, `PlaintextSender`/`PlaintextReceiver`, `ProtectedSender`/`ProtectedReceiver`, factories |
| `clients/aio.py` | `BackgroundLoop` (an asyncio loop on a daemon thread) |
| `clients/publisher.py`, `clients/subscriber.py` (modify) | use the senders and receivers; the pool runs on asyncio; `subscribed` event |

---

### Task 1: Config additions, topic validation, kid format

**Files:**
- Modify: `common/config.py`
- Create: `common/kid.py`
- Test: `tests/unit/test_config.py` (append), `tests/unit/test_kid.py`

**Interfaces:**
- Produces:
  - new `RunConfig` fields: `replay_window: int = 1024`, `pending_buffer: int = 1000`, `key_wait_timeout_s: float = 10.0`; each must be ≥ 1 (the timeout must be > 0)
  - `topic` must match `telemetry/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*`, so it has no wildcards and no `:`
  - `Kid(approach: str, topic: str, key_epoch: int, member_version: int)`, a frozen dataclass
  - `make_kid(approach, topic, key_epoch, member_version) -> str`
  - `parse_kid(kid: str) -> Kid`: splits on `:` into exactly 4 parts; `approach` must be in `APPROACHES`; both epochs are non-negative ints; anything else raises `ValueError`

- [ ] **Step 1: Write the failing tests.**

```python
def test_new_fields_defaults(tmp_path):   # replay_window 1024, pending_buffer 1000, key_wait_timeout_s 10.0
@pytest.mark.parametrize("topic", ["telemetry/#", "telemetry/+", "other/s0", "telemetry/a:b", "telemetry/"])
def test_bad_topic_rejected(topic):       # ValueError match "topic"
def test_kid_roundtrip():                 # parse_kid(make_kid("gk","telemetry/s0",3,1)) == Kid("gk","telemetry/s0",3,1); str == "gk:telemetry/s0:3:1"
@pytest.mark.parametrize("bad", ["gk:telemetry/s0:3", "foo:telemetry/s0:0:0", "gk:telemetry/s0:-1:0", "gk:telemetry/s0:x:0", ""])
def test_parse_kid_rejects(bad):          # ValueError
```

- [ ] **Step 2:** RED, then implement, then GREEN. Run `pytest tests/unit/test_config.py tests/unit/test_kid.py` in the image with the repo mounted.
- [ ] **Step 3: Checkpoint.** List the changed files (no commit).

---

### Task 2: Envelope (production version of the P0 spike)

**Files:**
- Create: `common/envelope.py`
- Test: `tests/unit/test_envelope.py`

**Interfaces:**
- Produces:
  - errors: `EnvelopeError(Exception)`, with the subclasses `Malformed`, `BadSignature` and `DecryptFailed`
  - `seal(aes_key: bytes, kid: str, topic: str, plaintext: bytes, sign_key: Ed25519PrivateKey, publisher_id: str, seq: int, ts_ns: int, timings: dict | None = None) -> bytes`; when `timings` is given, it is filled with `{"encrypt": ns, "sign": ns}`
  - `SignedMessage(publisher_id: str, seq: int, ts_ns: int, payload: bytes, _msg)`, a dataclass
  - `open_signed(data: bytes) -> SignedMessage`: decode only, with no verification. It raises `Malformed` on bad CBOR, a message type other than `Sign1Message`, a protected `alg` other than EdDSA, a missing or ill-typed `publisher_id`/`seq`/`ts_ns`, or `seq` outside `0..2**64-1`.
  - `verify(msg: SignedMessage, public_key: Ed25519PublicKey) -> None`: raises `BadSignature` on a `False` result or on any exception
  - `open_encrypted(payload: bytes) -> tuple[str, Enc0Message]`: returns `(kid, enc0)`; raises `Malformed` on a non-`Enc0Message`, an alg other than A256GCM, a missing kid, a non-UTF-8 kid, or a missing 12-byte IV
  - `decrypt(enc0: Enc0Message, aes_key: bytes, topic: str) -> bytes`: raises `DecryptFailed` on any exception

- [ ] **Step 1: Write the failing tests.** Reuse the spike's CBOR-mutation helpers, moving them into `tests/unit/cose_helpers.py`.

```python
def test_seal_open_roundtrip():                 # open_signed fields; verify ok; open_encrypted kid == "gk:telemetry/s0:0:0"; decrypt == plaintext
def test_kid_under_cose_label_4():              # cbor2: inner protected map has key 4
def test_seq_uint64_bounds():                   # seq 2**64-1 roundtrips; seal with -1 or 2**64 raises ValueError
def test_timings_filled():                      # timings dict has "encrypt" and "sign" > 0
def test_garbage_is_malformed():                # b"", b"\x00", cbor2.dumps([1,2]), an Enc0 at top level -> Malformed
def test_missing_header_is_malformed():         # re-encode the protected header without "seq" -> Malformed (before any verify)
def test_alg_confusion_is_malformed():          # outer protected alg -> ES256 (re-encoded); inner alg -> A128GCM -> Malformed
def test_tampering_breaks_signature():          # ciphertext bit flip, signature bit flip, seq bump, kid change (inner protected) -> verify raises BadSignature
def test_wrong_key_bad_signature():             # signed with another Ed25519 key -> BadSignature
def test_wrong_topic_or_key_decrypt_failed():   # decrypt with topic "telemetry/s1" or random key -> DecryptFailed
```

- [ ] **Step 2:** RED, then implement, then GREEN.
- [ ] **Step 3:** Delete `tests/spike/test_cose_spike.py`, which is now superseded; keep the ABE spike until P4. Run the whole unit suite. **Checkpoint.**

---

### Task 3: Publisher trust

**Files:**
- Create: `common/trust.py`
- Test: `tests/unit/test_trust.py`

**Interfaces:**
- Consumes: the PKI layout from P1 (`pki.init_pki.generate`).
- Produces:
  - `PublisherTrust(keys: dict[str, Ed25519PublicKey])`, with `get(publisher_id) -> Ed25519PublicKey | None`
  - `PublisherTrust.from_dir(publishers_dir: Path, ca_cert: Path) -> PublisherTrust`. It loads each `<publishers_dir>/<id>/sign.crt` and accepts it only when all three hold:
    - the cert's issuer equals the CA subject and its signature verifies with the CA key (ECDSA-SHA256)
    - its CN equals `<id>`
    - its public key is Ed25519
  - Rejected certs are skipped, so those ids are unknown.
  - Mount convention for P2b: subscribers mount `pki/public/publisher` read-only at `/pki/publishers/publisher`. The directory holds only public material, and the rogue's certificate is never mounted there.

- [ ] **Step 1: Write the failing tests.** Fixture: `generate(tmp, 1)`, then copy `public/publisher` and `public/rogue` into `tmp/pubs/`.

```python
def test_loads_ca_signed_publisher():        # get("publisher") is Ed25519PublicKey equal to the publisher sign.key public key
def test_unknown_id_is_none():               # get("nobody") is None
def test_cert_from_other_ca_skipped():       # second generate() in another dir; copy its publisher cert in as "evil" -> get("evil") is None
def test_cn_mismatch_skipped():              # copy rogue's sign.crt into pubs/publisher2/ -> get("publisher2") is None
def test_only_mounted_ids_trusted():         # from_dir over a dir holding only "publisher" -> get("rogue") is None
```

- [ ] **Step 2:** RED, then implement, then GREEN. **Checkpoint.**

---

### Task 4: Replay window

**Files:**
- Create: `common/replay.py`
- Test: `tests/unit/test_replay.py`

**Interfaces:**
- Produces:
  - `ReplayWindow(size: int)` with `check_and_mark(seq: int) -> bool`. It keeps the highest `seq` seen, `H`, and a set or bitmap of the seen values in `(H - size, H]`.
    - Accept and mark when `seq > H`, sliding the window forward.
    - Accept and mark when `H - size < seq <= H` and `seq` is unseen.
    - Reject otherwise: a duplicate, or `seq <= H - size`.
    - The first `seq` ever seen is accepted.
  - `ReplayGuard(size: int)` with `check_and_mark(publisher_id: str, seq: int) -> bool`, holding one `ReplayWindow` per publisher

- [ ] **Step 1: Write the failing tests.**

```python
def test_in_order_accepted():                 # 0..99 all True
def test_duplicate_rejected():                # 5 then 5 -> True, False
def test_out_of_order_within_window():        # 10, 7, 7 -> True, True, False
def test_older_than_window_rejected():        # size 16: 100 then 84 -> False; 85 -> True
def test_large_jump_resets_window():          # size 16: 0, 1000, 999, 0 -> True, True, True, False
def test_uint64_max():                        # 2**64-1 accepted once
def test_guard_is_per_publisher():            # ("a",1) True, ("b",1) True, ("a",1) False
```

- [ ] **Step 2:** RED, then implement, then GREEN. **Checkpoint.**

---

### Task 5: KeyProvider interfaces and the static provider

**Files:**
- Create: `keyproviders/__init__.py`, `keyproviders/base.py`, `keyproviders/static.py`
- Modify: `docker/Dockerfile`, to copy `keyproviders/` into the `app` stage
- Test: `tests/unit/test_static_provider.py`

**Interfaces:**
- Produces, in `keyproviders/base.py`:
  - `class KeyUnavailable(Exception)` and `class KeyDenied(Exception)`
  - `PublisherKeyProvider` (Protocol): `async start() -> None`, `current(topic: str) -> tuple[str, bytes]` (must not block on the network), `async stop() -> None`
  - `SubscriberKeyProvider` (Protocol): `async start() -> None`, `cached(kid: str) -> bytes | None`, `async get(kid: str, topic: str) -> bytes`, `async stop() -> None`
- `cached` and `stop` extend spec §6. `cached` is the fast path that decides whether a message goes into the pending buffer. All approaches implement it the same way, so fairness rule 1 holds.
- Produces, in `keyproviders/static.py`: `StaticKeyProvider(keys: dict[str, bytes], current_kid: str | None = None, denied: set[str] = (), delay_s: float = 0.0, preloaded: bool = True)`
  - It implements both protocols.
  - `cached(kid)` returns the key only when `preloaded` is set or the key was already fetched by `get`.
  - `get` sleeps `delay_s`, then raises `KeyDenied` for denied kids, raises `KeyUnavailable` for unknown kids, and otherwise returns the key and caches it.
  - `get_calls: list[str]` records every call, for tests.

- [ ] **Step 1: Write the failing tests.**

```python
def test_current_returns_kid_and_key():     # current("telemetry/s0") == ("static:telemetry/s0:0:0", key)
def test_cached_and_get():                  # preloaded=False: cached None; after await get -> cached == key; get_calls == [kid]
def test_denied_and_unknown():              # get(denied) raises KeyDenied; get("x") raises KeyUnavailable
```

`"static"` is not in `APPROACHES`, so kids for the static provider are built as plain strings. `parse_kid` is never called on them in P2a.

- [ ] **Step 2:** RED, then implement, then GREEN (tests use `asyncio.run`, with no new dependency). **Checkpoint.**

---

### Task 6: Protected pipeline: sender, receiver, pending-key buffer, rejection reasons

**Files:**
- Rewrite: `common/pipeline.py`
- Test: `tests/unit/test_pipeline.py` (rewrite), `tests/unit/test_receiver.py`

**Interfaces:**
- Consumes: Tasks 1–5.
- Produces:
  - `Accepted(msg_id: str, seq: int, publisher_id: str, kid: str | None, wait_ns: int | None)`
  - `Rejected(reason: str, seq: int | None = None, publisher_id: str | None = None, kid: str | None = None)`, which validates `reason` against `REJECT_REASONS`
  - `Emit = Callable[..., None]`, with the same signature as `EventLog.emit`
  - **`PlaintextSender`:** `protect(topic, seq, plaintext) -> bytes` (identity)
  - **`ProtectedSender(provider: PublisherKeyProvider, sign_key: Ed25519PrivateKey, publisher_id: str, emit: Emit)`:** `protect(topic, seq, plaintext) -> bytes`. It calls `provider.current(topic)`, then `seal`, then emits `crypto_op(op="encrypt"|"sign", duration_ns, bytes)`.
  - **`PlaintextReceiver(on_result)`:** `async receive(topic: str, data: bytes) -> None`. It parses the payload and delivers `Accepted(..., publisher_id="publisher", kid=None, wait_ns=None)` or `Rejected("malformed")`.
  - **`ProtectedReceiver(provider: SubscriberKeyProvider, trust: PublisherTrust, replay: ReplayGuard, on_result: Callable[[Accepted | Rejected], None], emit: Emit, pending_limit: int, key_wait_timeout_s: float)`:** `async receive(topic: str, data: bytes) -> None`. Each message delivers exactly one result, in this order:
    1. `open_signed`; on `Malformed`, deliver `malformed`
    2. `trust.get(publisher_id)`; if it is `None`, deliver `unknown_publisher`
    3. `verify`, emitting `crypto_op verify`; on `BadSignature`, deliver `bad_signature` **without touching the replay window**
    4. `replay.check_and_mark`; if it returns `False`, deliver `replay`
    5. `open_encrypted`; on `Malformed`, deliver `malformed`
    6. `provider.cached(kid)`: if there is a key, decrypt immediately; otherwise buffer the message
    7. **Buffering:**
       - If the number of pending messages would exceed `pending_limit`, deliver `key_unavailable`.
       - Otherwise, append the message to the kid's queue. If it is the first for that kid, start a single fetch task: `asyncio.wait_for(provider.get(kid, topic), key_wait_timeout_s)`.
       - When the fetch succeeds, release the queue in arrival order. For each message, emit `buffered(kid, wait_ns)`, then decrypt and deliver with `Accepted.wait_ns` set.
       - `KeyDenied` delivers `key_denied` for every queued message. `KeyUnavailable`, `TimeoutError` or any other exception delivers `key_unavailable` for every queued message.
    8. **Decrypt:** `decrypt`, emitting `crypto_op decrypt`; on `DecryptFailed`, deliver `decrypt_failed`. Then `parse_payload`; on `ValueError`, deliver `malformed`. Otherwise deliver `Accepted(msg_id, seq, publisher_id, kid, wait_ns)`.
  - Any unexpected exception at a step maps to that step's reason: `bad_signature` during verify, `decrypt_failed` during decrypt, `malformed` anywhere else.
  - `async drain() -> None` awaits all in-flight fetch tasks (used in tests and at shutdown).
  - `make_sender(cfg, role_ctx: RoleContext)` and `make_receiver(cfg, role_ctx: RoleContext, on_result)`, where `RoleContext(container: str, logical_id: str, identity_dir: Path, emit: Emit)`:
    - `tls_only` returns the plaintext pair
    - `gk`, `kas` and `abe` raise `NotImplementedError` until P2b–P4

- [ ] **Step 1: Write the failing tests** in `tests/unit/test_receiver.py`.
  - Fixture: an in-memory PKI giving a publisher key, a rogue key and a `PublisherTrust` that holds only `publisher`.
  - Helper: `run(coro)` calls `asyncio.run`.
  - `results` collects `on_result` arguments.

```python
def test_accepts_with_cached_key()                     # Accepted(msg_id, seq=0, "publisher", kid, wait_ns=None); crypto_op verify + decrypt emitted
def test_each_rejection_reason()                       # parametrized: garbage->malformed; rogue id->unknown_publisher; publisher id signed by rogue key->bad_signature;
                                                       # same msg twice->replay(2nd); denied kid->key_denied; unknown kid->key_unavailable; moved topic->decrypt_failed;
                                                       # sealed non-telemetry plaintext->malformed; exactly one result per message
def test_bad_signature_does_not_advance_window()       # forged seq=5 (rogue key, id "publisher") -> bad_signature; genuine seq=5 -> Accepted
def test_pending_released_with_wait_time()             # preloaded=False, delay_s=0.2: Accepted.wait_ns >= 0.2e9; "buffered" event with wait_ns emitted
def test_one_fetch_per_kid_and_release_in_order()      # 5 msgs same kid while pending -> get_calls == [kid]; results seq order 0..4
def test_replay_while_pending_rejected()               # seq 0 pending, seq 0 again -> replay; after release exactly one Accepted
def test_pending_limit_overflow()                      # pending_limit=2, 3 msgs -> 3rd key_unavailable immediately; first two Accepted
def test_provider_error_and_timeout_fail_closed()      # provider.get raises RuntimeError -> key_unavailable; delay_s=1, key_wait_timeout_s=0.1 -> key_unavailable
def test_sender_emits_crypto_ops_and_uses_current_kid() # ProtectedSender output opens with provider's current kid; crypto_op encrypt & sign emitted
```

Rewrite `tests/unit/test_pipeline.py` for the plaintext pair and the factories (`tls_only` returns the plaintext classes; `gk` raises `NotImplementedError`).

- [ ] **Step 2:** RED, then implement, then GREEN. Run the whole unit suite. **Checkpoint.**

---

### Task 7: Clients on the new pipeline (asyncio pool, provider loop, `subscribed`)

**Files:**
- Create: `clients/aio.py`
- Modify: `clients/publisher.py`, `clients/subscriber.py`, `clients/mqtt.py`
- Test: `tests/unit/test_subscriber_pool.py`, plus the existing `tests/integration/` tests (they must stay green)

**Interfaces:**
- Consumes: `make_sender`, `make_receiver`, `RoleContext` (Task 6).
- Produces:
  - `BackgroundLoop` with `start() -> asyncio.AbstractEventLoop`, `run(coro, timeout) -> result` and `stop()`. It is a daemon thread running `loop.run_forever()`. The publisher uses it to `start()` and `stop()` its key provider; for `tls_only` it is a no-op.
  - `MqttConnection` gains a `subscribed: threading.Event`, set in `on_subscribe` when every reason code succeeded. Subscribers emit `subscribed` and wait for it, rather than for `connected`, before t0.
  - **Subscriber pool:**
    - `asyncio.run(_main(...))` in the main thread
    - each `LogicalSubscriber` owns a receiver
    - paho `on_message` emits `received` and then calls `loop.call_soon_threadsafe(self._schedule, msg.topic, bytes(msg.payload))`
    - `_schedule` creates a task for `receiver.receive`
    - `on_result` emits `accepted(msg_id, seq, publisher_id, kid)` or `rejected(reason, seq, publisher_id, kid)`
    - at the end, each member awaits `receiver.drain()` before stopping
  - **Publisher:** uses `make_sender(cfg, RoleContext(...))`; the hot loop is otherwise unchanged.

- [ ] **Step 1: Write the failing test** in `tests/unit/test_subscriber_pool.py`. It invokes `LogicalSubscriber._on_message` with a fake message from a separate `threading.Thread` while the asyncio loop runs, then asserts that one `received` and one `accepted` event were emitted, with the accepted event carrying the right `msg_id`. Use a `tls_only` config, construct the subscriber directly with a fake `MqttConnection`, and inject the connection through a constructor parameter (`conn_factory`).
- [ ] **Step 2:** RED, then implement, then GREEN.
- [ ] **Step 3:** Rebuild `ztt-app:latest` and `ztt-app:test`. Run the unit suite in the image and `pytest -m integration tests/integration` on the host. Expected: both are green, and the tls_only end-to-end test still sees every message accepted by every member. **Checkpoint.**

---

### Task 8: DECISIONS, README, and the hand-off

**Files:**
- Modify: `DECISIONS.md` (P2a section), `README.md` §8 (one line: the protected pipeline exists, and no protected approach is runnable until P2b)

- [ ] **Step 1: DECISIONS P2a entries:**
  - `cached()` and `stop()` added to the KeyProvider protocols
  - signature checked before replay, so forged messages never touch the window, and `seq` is marked at the replay check, including while the key is pending
  - pending buffer limit is per logical subscriber; one fetch per kid; `key_wait_timeout_s`
  - mapping of exceptions to reasons, per step
  - alg pinning (EdDSA, A256GCM) maps to `malformed`
  - publisher trust comes from mounted public certs that verify against the CA, with CN equal to `publisher_id`
  - IVs come from OS randomness (same rationale as keys)
  - `Rejected` now carries `seq`, `publisher_id` and `kid` for S3 correlation
  - the pool runs on asyncio with a thread handoff from paho
  - the publisher runs its provider on a background loop
  - the `subscribed` event
  - topic validation
  - the COSE spike tests are retired
- [ ] **Step 2:** Run the unit suite in the image and the integration suite on the host, both green. Produce the final list of changed files and a plain commit message for the user.
