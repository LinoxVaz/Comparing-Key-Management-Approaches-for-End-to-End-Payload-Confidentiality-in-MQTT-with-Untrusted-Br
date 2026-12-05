# Audit B: whole-system, cross-phase security review

Repo `CyberLab_FinalProject`, branch `phase-7-analysis`, commit `64e0776`. Read-only review; nothing in the repo was modified.
Unit suite in the image: `317 passed, 82 deselected` (`docker run --rm ztt-app:test pytest -q`).

Reproduction scripts are in `C:/Users/Luis/AppData/Local/Temp/claude/3622596dd7edc5ae/f34745d8-8163-4996-a5c8-0b1d7b5e1dea/scratchpad/audit/B/`. Run each one with the repo mounted read-only in `ztt-app:test`:

- `pipeline_probe.py`: replay freshness, moved-topic seq burn, 13 malformed or adversarial inputs.
- `abe_probe.py`: AC17 denial with the `prune` pre-check bypassed; collusion test.
- `ssuite_probe.py`: `controller/security.py::evaluate` on synthetic evidence.
- `http_probe.py`: `PeerCertH11` over real mTLS (keep-alive, `Upgrade: websocket`/`h2c`, a CA-issued certificate with no CN).

## Verdict

- **No Critical finding.** No path was found by which the broker, a data-net-only client (rogue) or an unauthorized or revoked subject obtains a DEK, a user key, an unwrappable wrapped key or plaintext in gk, kas or abe.
- **The weaknesses are in the evidence, not the mechanism.** S1 and S2 can pass while the property they are named after is violated, or is not exercised at all.
- **Two properties hold only for a cooperative client.** Revocation exposure and replay freshness do. This must be stated in the report.

| # | Grade | Title |
|---|---|---|
| I1 | Important | S1 cannot detect key material on the broker. It passes with the DEK in clear on a retained topic. |
| I2 | Important | S2 for abe does not test "decryption fails for missing attributes". The refusal evidence accepts any HTTP error, 503 included. |
| I3 | Important | E1 exposure is measured for an honest revoked client. The KAS TTL sweep is not a bound against an adversarial revokee. |
| I4 | Important (latent; live in E2) | Replay protection has no freshness and no persistence. A fresh receiver accepts year-old genuine messages. |
| M1 | Minor | The seq is burned before the AEAD/topic check, and Sign1 does not bind the topic. A moved copy arriving first turns the genuine message into `replay`. |
| M2 | Minor | The ABE key channel can be overwritten or cleared by the rogue or broker (retained). This mutation class is missing from S3. |
| M3 | Minor | `S3_injections` passes with 1 of 8/9 injections. The matrix path does not check that every mutation row exists. |
| M4 | Minor | The S1 completeness counts are padded by injections and ABE key messages. |
| M5 | Minor | The adversary role shares the RW evidence directory. The isolation tests scan only `/pki` and `*.key`. |
| M6 | Minor | Publishers fail open on revocation when the control plane fails: there is no maximum key age. |
| M7 | Minor | Historical-access semantics differ across approaches. ABE passes `member_version` as "epoch" to the registry. |
| M8 | Minor | ABE start-up `issue_all` is not under the authority lock and can regress `issued_version`. |
| M9 | Minor | DECISIONS P0 cites retired spike tests. The relaxed-policy behaviour is no longer pinned. |
| M10 | Minor | Host secrets hygiene: the CA key and every private key are 0644, kept for every run, including superseded ones. |
| M11 | Minor | Supply chain and CI: the PBC tarball is not checksummed, pip has no hashes, actions are pinned by tag, and there is no `permissions:` block. |
| M12 | Minor | Registry queries are built by string interpolation of the CN. |
| M13 | Minor | Rogue-controlled strings reach event logs. The rogue can plant the (predictable) canary, but only to cause false *fails*. |
| N1–N10 | Note for report | Threats-to-validity items, below. |

---

## 1. Key-material paths (task item 1): verified, no leak

| Path | Carries | Reachable by broker / rogue? | Evidence |
|---|---|---|---|
| GK SSE `/keys/stream`, `GET /keys/{kid}` | DEK wrapped per member (X25519/HKDF/AES-GCM; info and AAD bind recipient + kid) | No: control-net only, mTLS with hostname check | `docker-compose.yml` (gk-server `networks: [control-net]`), `common/wrap.py:128-138`, `services/gk_server/app.py:92,117-118` |
| KAS `POST /key` | DEK wrapped to the caller's registry wrap key | No | `services/kas/app.py:102-124` |
| ABE `/params`, `/userkey/stream`, `/version/stream` | pk, user keys, member_version | No | `services/abe_authority/app.py:94-109` |
| ABE retained `keys/<topic>/<kid>` | Signed AC17 ciphertext of a random GT element. The DEK is SHA-256 of it. | Yes, ciphertext only. No user key ever travels on MQTT. | `keyproviders/abe.py:92`, `common/abe.py:238-241` |
| `mosquitto.db`, `capture/broker-view.bin` | ciphertext, ABE ciphertexts, tls_only plaintext | yes (by design) | `controller/security.py:64-85` |
| PKI mounts | own identity only. Broker: `ca.crt`, `tls.{crt,key}`. CA key mounted nowhere. | Rogue sees only `pki/rogue`. | `docker-compose.yml:38-44,200-203`, `pki/init_pki.py:108,119-120` |
| Event logs / `compose.log` / `results/` | ids, kids, sizes, durations | Rogue can read them (M5). They hold no key material. | grep of every `emit(` call: no DEK, wrapped blob, user key, pk or msk is logged. Real S-run `compose.log` checked. |
| Stored artefacts after a run | `runs/<id>/pki` + captures | DEKs, user keys and msk are never persisted, so the stored PKI cannot decrypt the captures | N10 |

Authorization per endpoint, real CN:

| Service | Endpoint | Rule |
|---|---|---|
| registry | `/members`, `/authorized` | key-service CNs only (`services/registry/app.py:171-175`) |
| gk-server | `/keys/stream` | `ever_member` |
| gk-server | `/keys/{kid}` | caller must hold a wrap for that epoch, and the kid must match |
| gk-server | `/notify/revoked` | CN `registry` only |
| gk-server | `/keys/ack` | no-op unless the caller is a member |
| kas | `/key` | registry asked on every request; `None` CN refused |
| kas | `/epochs/stream` | registry role `publisher` |
| abe-authority | `/params`, `/userkey/stream`, `/version/stream` | registry role check |
| all key services | `/notify/revoked` | CN `registry` only |

`PeerCertH11` (`http_probe.py`):

- The CN is stable across two keep-alive requests.
- `Upgrade: websocket` and `Upgrade: h2c` are served as plain HTTP through the wrapped app, so the CN is present.
- A CA-issued certificate with an empty subject yields `client_cn = null`. Every endpoint treats that as unauthorized.

Envelope and pipeline (`pipeline_probe.py`):

- 13 adversarial inputs each yield exactly one `Rejected`, at most 12 ms and 0.6 MB:
  - empty or random input, including 1 MB of random bytes
  - 200k-deep CBOR arrays and 100k nested tags
  - 2^62-length bytestring and array headers
  - indefinite-length bytes
  - a tag-18 Sign1 with garbage, a map payload or `seq=True`
  - duplicate map keys
- `{1:"EdDSA"}` (text alg) is mapped by pycose to EdDSA and fails as `bad_signature`, which is harmless.
- AC17 holds cryptographically (`abe_probe.py`). An MV0 key relabelled as MV1, with `prune` bypassed, yields a wrong DEK. A collusion combining TELEMETRY from the MV0 key with MV1 from another key also yields a wrong DEK.

---

## Important

### I1. S1 cannot detect key material on the broker
**Where:** `controller/security.py:64-85` (only `canary_hits`), `:33` (`HEADER_MARKER`).

**Scenario:** The spec §2 property is "the broker must never receive key material". S1 only searches for the plaintext canary. Suppose a regression publishes a DEK (raw, hex or base64) on any MQTT topic, for example a debug retained topic, or a KAS/GK provider reusing `KeyChannel`. S1a and S1b still pass, because the canary never appears in clear: it is encrypted under the leaked key.

**Reproduced:** `ssuite_probe.py` (a) adds a capture record `keys/telemetry/s0/leak = DEK || hex(DEK) || b64(DEK)`. The result is `S1a_capture pass`, `S1b pass`. Today the property rests only on the architecture: the broker is on data-net only, and nothing but ABE ciphertext is published (`grep .publish(`: `clients/publisher.py:85`, `keyproviders/abe.py:92`, `clients/rogue.py:121`).

**Fix:** Add `S1c_no_key_material`. Two ways to implement it:
- **Key-agnostic trial decryption:** for every 32-byte window of the capture and db (raw; also hex/base64-decoded tokens), try AES-GCM on one captured Encrypt0 per kid. That is about 100k windows × 1 trial, a few seconds.
- **Exact search:** the key services and the publisher write their DEKs at shutdown to `results/<id>/secrets/` (excluded from the canary scans and the CI upload), and the evaluator byte-searches capture and db for them in raw/hex/b64.

In the report, state S1 as "payload is encrypted on the broker", not "broker cannot obtain keys".

### I2. S2 for abe does not exercise the cryptographic property it names, and its refusal evidence is weak
**Where:**
- `controller/security.py:28-32`: the evidence is `params_fetch_failed` with `error == "HTTPStatusError"`, i.e. any status code.
- `keyproviders/abe.py:44-57,165-166,193`: `_fetch_pk` loops forever, so `/userkey/stream` is never requested, and `get()` raises `KeyUnavailable` locally because `_pk is None`.
- `services/abe_authority/app.py:82-99`: `/params` is gated by the registry, and a registry error gives 503.

**Scenario:**
- Spec §9 S2 for abe is "ABE decryption fails for missing attributes". In the runs, `sub-unauthorized` is refused the **public** parameters and never holds attributes or attempts decapsulation. The real ABE S run shows 151 `key_request_failed`, all local, and 0 user-key requests (`results/s-abe-20261129t205404-abe/sub-unauthorized-*.jsonl`). The row therefore proves "the authority refused a REST call", which is the same evidence class as GK, not the CP-ABE property.
- The evidence predicate also accepts a 503. That is exactly the "could not reach the service" case DECISIONS P6 says cannot pass. Reproduced in `ssuite_probe.py` (b): `S2_unauthorized pass`.
- GK has the same class-only check (`stream_error` / `HTTPStatusError`).
- The DECISIONS P6 line "abe: `/params` and the user-key stream give 403" is evidenced for the stream only by a unit test with a fake CN getter (`tests/unit/test_abe_authority.py:72-85`).

**Fix:**
- Log the HTTP status in `stream_error` and `params_fetch_failed`, and require `status == 403` in `S2_REFUSAL`.
- For abe, make pk public: any CA identity, or publish it signed on the broker. Then let `sub-unauthorized` hold pk plus either no key or a non-satisfying key (e.g. `{TELEMETRY, MV999}` issued by a test hook). Assert `abe_decap outcome=denied`, plus a crypto-level check that bypasses `prune`.
- Add `abe_probe.py` as a unit test (`test_relabelled_key_yields_wrong_dek`, `test_collusion_yields_wrong_dek`).
- Otherwise, rename the row's expectation in the report to "no user key issued (authority gate)".

### I3. E1 revocation exposure assumes the revoked client is cooperative
**Where:**
- `keyproviders/kas.py:142-156`: the TTL is enforced by the client's own cache.
- `common/pipeline.py:154-158,199-200`: the denial backoff is client-side.
- `services/gk_server/app.py:109-123`: a revoked member can still fetch past epochs.
- DECISIONS P3/P5/P7: the E1 TTL sweep.

**Scenario:** `sub-revoked` runs the honest pipeline. With `kas_rotate_on_revoke=false`, a malicious revokee simply keeps the DEK it already fetched. It decrypts every message of the current epoch, until the next periodic rotation, regardless of `kas_cache_ttl_s`. It also keeps every past DEK indefinitely, and so does a revoked GK/ABE member for its epochs and member versions. The measured "TTL 15 → about 5 s exposure, TTL 30 → about 20 s" is therefore the exposure of an *honest-but-revoked* client. The cryptographic bound is "until the next epoch the revokee cannot obtain", which for KAS-false is the epoch end.

**Fix (report):** Report two exposure figures for KAS-false: the measured honest figure (TTL-bounded) and the adversarial bound (epoch end). State that the TTL is a client-side policy and not an access-control mechanism. Optionally add an E1 variant in which `sub-revoked` ignores its TTL (`kas_cache_ttl_s = ∞` for that container only) to measure the bound directly.

### I4. Replay protection has no freshness and no persistence
**Where:**
- `common/replay.py:19-38`: the first seq seen anchors the window; state is in memory.
- `common/envelope.py:145-146`: `ts_ns` is type-checked only.
- `common/pipeline.py:191-192`.

**Reproduced (`pipeline_probe.py` 1):** a fresh receiver accepts, in this order, a genuine message with `ts_ns` one year old (seq 10), then seq 5, 500 and 11: 4 of 4 `accepted`.

**Scenario:** A subscriber that starts late, restarts, or is a new member (E2 `late-joiner`) accepts replayed genuine traffic as new, whenever it can get the key:
- **GK:** `GET /keys/{kid}` serves past epochs to past members.
- **KAS:** past epochs are granted to any authorized subject.
- **Retained replay:** the rogue can make this automatic by re-publishing captured messages with `retain=True`, so they are delivered on every (re)subscribe.

In the current matrix no protected subscriber that holds keys joins after the rogue starts, so this is latent. S3 `replay` tests only receivers that already saw the original.

**Fix:**
- Check `ts_ns` against a freshness bound (for example `|now - ts_ns| <= replay_horizon_s`, shared clock); the bound has to be relaxed explicitly for E2 historical reads.
- Persist or seed the window at start-up, for example by rejecting `seq` below the publisher's current seq announced over the control plane.
- Add an S3 mutation `retained_replay` aimed at a member that joins late.

---

## Minor

### M1. The seq is marked before the topic/AEAD check, and the signature does not cover the topic
**Where:** `common/pipeline.py:191-197` (replay window marked before `open_encrypted`/decrypt), `common/envelope.py:92-97` (Sign1 has no `external_aad`).

**Reproduced (`pipeline_probe.py` 2):** a moved copy on `telemetry/s1` that arrives first gives `decrypt_failed`, and then the genuine message on `telemetry/s0` gives `replay`. The broker, or a rogue winning the race, can thus turn any genuine message into a rejection with a misleading reason. It is also why DECISIONS had to define `moved_topic → replay`.

**Fix:** Put the topic into Sign1 `external_aad`, so a moved message becomes `bad_signature` and burns nothing. Alternatively, check the window first and commit the seq only after a successful decrypt.

### M2. The ABE key channel can be destroyed through the broker, and S3 does not cover it
**Where:** `keyproviders/abe.py:92,197-203`, `clients/keychannel.py:26-48`.

**Scenario:** The rogue, already subscribed to `#`, sees the genuine retained `keys/<topic>/<kid>` and immediately republishes, retained, either a forged message or a zero-length payload. A zero-length retained publish deletes the retained message under MQTT semantics. The genuine key message is gone from the broker. Every member's fetch then gets the forgery and logs `key_message_rejected` every 0.2 s, or waits for nothing, and the whole epoch ends `key_unavailable`. Integrity holds (`tests/unit/test_abe_provider.py:169`), but GK and KAS have no equivalent, because their key path is on control-net.

**Fix:**
- Add S3 mutations `key_topic_forged_retained` and `key_topic_cleared`: assert no acceptance and `key_message_rejected`, and report availability separately.
- Optionally have the publisher re-publish key messages periodically, or provide a control-plane fallback.

### M3. S3 completeness is not checked in the matrix path
**Where:** `controller/security.py:116` (`bool(injections)`). Only the integration test `tests/integration/test_s_suite.py:50-58` requires every mutation.

**Reproduced:** `ssuite_probe.py` (a): a run with 1 injection (`replay`) gives `S3_injections pass`. The other 7 rows simply do not exist. `analysis/analyze.py:85-100` aggregates per row, so a missing mutation only lowers that row's `runs` count, silently.

**Fix:** The expected set is `rogue_mutations.MUTATIONS`, plus `key_msg_as_telemetry` for abe. Fail `S3_injections` unless every expected mutation was logged, and emit a `fail` row for each one missing.

### M4. The S1 completeness counts include injections and key messages
**Where:** `controller/security.py:67-69` (`telemetry/*` records ≥ published), `:80-82` (`publisher_id` occurrences in the db).

**Scenario:** The real ABE run has `telemetry_records=209`, `queued=212` against `published=200`. The difference is the rogue's own injections (it receives its own publishes on `#`) and the retained key messages. Up to about 9–12 genuine messages could be missing from the scanned evidence and the "no pass on empty evidence" guard would still pass.

**Fix:** Count only records whose outer header is `publisher_id == "publisher"`, with `seq` in the published set and `type` absent, deduplicated by seq.

### M5. The adversary role shares the RW evidence directory
**Where:** `docker-compose.yml:203` (rogue mounts `./results/${RUN_ID}:/results` RW, like every other container), `tests/integration/test_broker.py:82-95`.

**Scenario:**
- The rogue can read every event log and append to the subscriber logs that S2 and S3 trust.
- Its own self-reported `injected` list defines what S3 checks. `S3_no_extra_accepts` partly mitigates this.
- Any future debug dump of key material into `results/` would reach the adversary unnoticed. The isolation tests grep only `/pki`, and the mosquitto test matches only the file name `*.key`, while the spec says "any key file".

The rogue is the project's own code, so this is a methodological weakness, not an exploit.

**Fix:**
- Give each container its own results subdirectory (`results/<id>/<container>/`); the rogue writes only its own and the capture.
- Extend the isolation tests to `grep -rl "PRIVATE KEY" /` (excluding `/proc` and `/sys`) in mosquitto and rogue.

### M6. Revocation fails open when the control plane fails
**Where:**
- `keyproviders/kas.py:89-106`: the publisher keeps the old key and retries forever.
- `keyproviders/gk.py` (`GkPublisherProvider._on_key`): the publisher stays on its last epoch if its push never arrives.
- `keyproviders/abe.py`: the publisher stays on the old MV until `/version/stream` delivers.

**Scenario:** After a revocation, if the publisher's key update is delayed (stream down, KAS 503, authority re-issue retrying), it keeps encrypting under a key the revokee holds, without limit and with no alarm beyond retry logs.

**Fix:** Add a publisher-side maximum key age (for example `rotation_period_s + grace`). Past it, the publisher skips with `publish_skipped(reason="stale_key")` (fail closed), or at least emits a `stale_key` event that the analysis flags.

### M7. Historical-access semantics differ across approaches; ABE uses a different epoch unit
**Where:**
- `services/gk_server/app.py:109-123`: GK serves past epochs from its own member list and never asks the registry.
- `services/registry/app.py:43-47`: KAS refuses every epoch after revocation.
- `services/abe_authority/app.py:87,134,137`: ABE passes `member_version` as `epoch` to `/authorized` and `/members`.

**Scenario:**
- A revoked GK member can still fetch past epochs; a revoked KAS member cannot.
- E2 validity ranges (`authorized_from_epoch` / `authorized_until_epoch`) would be evaluated in key epochs for GK and KAS but in member versions for ABE.
- Spec §11 says history is "an authorization decision through the registry"; GK does not follow it.

This is harmless today (all ranges are open), but it invalidates E2 comparisons.

**Fix:**
- GK `GET /keys/{kid}` should call `/authorized(subject, epoch)`.
- ABE should either pass the key epoch or use a separate registry field for member versions.
- Document the semantics chosen for each approach.

### M8. ABE start-up `issue_all` runs outside the lock
**Where:** `services/abe_authority/app.py:142-151` (start-up issue), `services/abe_authority/core.py:42-59` (`issued_version = mv` is set unconditionally), `:72-91` (revoke holds the lock).

**Scenario:**
1. A revocation arrives while the initial `issue_all(mv=0)` is still waiting on the registry, for example a revoke at t ≈ 0 with a slow registry.
2. `revoke` issues MV1 and sets `issued_version = 1`.
3. The start-up call then completes. It sets `issued_version = 0` and stores MV0 keys from a member list fetched before the revocation, including the revoked subject.

The impact is low: MV0 is the old policy, and the version stream never announces a regression. The likelihood with the matrix's revocation at 40 s is negligible.

**Fix:** Take `self._lock` in the start-up issue, and never decrease `issued_version`.

### M9. Stale security pins in DECISIONS
**Where:** DECISIONS P0 lines 20-22 cite `test_ac17_unsatisfied_policy_returns_none_and_prints`, `test_ac17_tampered_wire_policy_yields_wrong_element_silently` and `tests/spike/test_abe_spike.py::test_ac17_serialization_roundtrip`. `tests/spike/` was removed (git: P2a `c2f98d5`, P4 `bacb87b`), and none of these tests exists any more.

**Effect:** The "relaxed wire policy gives a wrong element silently" behaviour is no longer pinned. `test_policy_rebuilt_from_mv_not_wire` only checks that the policy is absent from the wire.

**Fix:** Port these tests into `tests/unit/test_abe.py`, or update DECISIONS to name the tests that replace them.

### M10. Secrets hygiene on the host
**Where:** `pki/init_pki.py:53-57,108`: every key is 0644 and every directory 0755, including `ca-private/ca.key`. `controller/run_experiment.py:46-65` keeps `runs/<id>/pki` and `runs/_superseded/...` forever.

**Scenario:** On a multi-user Linux host, init-pki writes as root with mode 0644, so every local user can read the CA key and every identity's private keys for all 220+ runs. DECISIONS justifies 0644 by the container users, but `ca.key` is mounted nowhere, so that justification does not cover it.

**Fix:** Write `ca.key` with mode 0600, or delete `ca-private/` after init. Document the retention of `runs/*/pki`. The captures and logs are safe to share (N10).

### M11. Supply chain and CI
**Where:**
- `docker/Dockerfile:21-27`: PBC is downloaded with `wget` and no SHA-256 check. The charm commit is pinned, which is good.
- `requirements/*.txt`: versions are pinned, but there are no `--hash` entries.
- `.github/workflows/ci.yml`: actions are pinned by tag (`@v4`, `@v6`), not by SHA, and there is no `permissions:` block (the default token scope is decided by the repo settings).

**Mitigating factors:** No secrets are used. The trigger is `pull_request` (not `pull_request_target`). The failure artefact uploads `results/` and `runs/*/config.yaml` only, never the PKI.

**Fix:** Add a `sha256sum -c` for PBC, `permissions: contents: read`, and optionally SHA-pinned actions and hash-locked requirements.

### M12. Registry queries are built by string interpolation
**Where:** `services/kas/app.py:153`, `services/abe_authority/app.py:134,137` (`f"/authorized?subject={subject}&epoch={epoch}"`, with the CN not URL-encoded).

**Assessment:** This is not exploitable here, because the CA controls every CN. It is a defence-in-depth gap: a CN containing `&epoch=0` would rewrite the query.

**Fix:** Use `httpx` `params={...}`.

### M13. Rogue-controlled strings are logged
**Where:** `clients/subscriber.py:50` (`received.topic` is the MQTT topic), `keyproviders/abe.py:202` + `common/abe.py:131` (`key_message_rejected.error` contains the attacker's `publisher_id`).

**Scenario:** The canary `CANARY-<run_id>-<seq>` is predictable: the run id is deterministic and is in the rogue's mounted config. So the rogue can:
- plant it in every subscriber log (topic `telemetry/CANARY-…`), which fails `test_canary_never_logged`;
- inflate S1a hits by injecting it in a payload.

This produces false *fails* only, never false passes.

**Assessment / fix:** Note it. Optionally scan only publisher-originated records (see M4), and log topics only if they match `TOPIC_RE`.

Smaller observations, folded in here:
- `PublisherTrust` ignores certificate validity dates and key usage (`common/trust.py:40-53`).
- FastAPI `/docs` and `/openapi.json` are served to any CA identity on control-net.
- A 404 for an unknown epoch before the authorization check (GK `app.py:115-116`, KAS `app.py:102-104`) is an epoch-existence oracle. Kids are public anyway.
- Key services get `/members` access they do not all need: KAS does not use it.

---

## Note for report (threats to validity)

**N1. Broker isolation is an architectural property, not a measured one.** S1 shows that payloads are encrypted on the broker. "The broker never receives key material" follows from the network and mount layout and from code inspection (section 1). S1 does not test it (I1).

**N2. Key distribution and availability differ by approach.** ABE key material travels through the untrusted broker as retained messages; GK and KAS keys travel over the separate control network. The broker or rogue can therefore deny ABE key distribution for an epoch with one retained publish (M2); for GK and KAS it can only drop telemetry. DoS is out of scope, but this difference comes from the approach itself and should be stated.

**N3. Adversaries in the experiments are cooperative.** `sub-unauthorized` and `sub-revoked` run the honest client code: TTL honoured, client-side denial backoff, only the happy-path endpoints. Direct attacks on the control plane are covered only by unit tests with a fake CN getter. The real `PeerCertH11` behaviour was verified separately in `http_probe.py`. Those attacks are:
- requesting other subjects' or historical kids
- `/userkey/stream`, `/epochs/stream` and `/notify/revoked` from a non-registry CN
- floods

**N4. ABE revocation exposure grows with N.** The publisher re-encapsulates only after N−1 keygens (`services/abe_authority/app.py:55`, `core.py:59`). Bench costs are 110 ms at N=5 and 520 ms at N=20, so it is about 1.3 s at N=50. During that time the revokee still decrypts. E1 runs only N=5. This is an availability-over-exposure design choice; the alternative is to switch at once and let members wait.

**N5. CP-ABE as instantiated is effectively a group KEM.** Every authorized member holds the same attribute set `{TELEMETRY, MV<n>}`, so CP-ABE's expressiveness is not exercised. Collusion resistance holds (verified in `abe_probe.py`), but no experiment exercises it.

**N6. Replay safety depends on per-run state.**
- Fresh PKI per run is what prevents cross-run replay. The msg_id `uuid5(seed, seq)` repeats across runs with the same seed.
- `ts_ns` is never checked.
- Windows are in memory, so restarts and late joiners accept replays (I4).

**N7. Identities and bindings are simplified.**
- mTLS identities are never revoked, so a revoked subscriber keeps broker and control-plane reach. This is by design: revocation is cryptographic.
- X25519 wrapping keys are not certified. The registry trusts the `pki/public/*/wrap.pub` files, so a real deployment needs a certified binding.
- Ed25519 `sign.crt` has no EKU or KeyUsage.

**N8. Compromise of trusted components is out of scope but concentrated.**
- One pool container holds N identities.
- Key services keep every DEK in memory: GK and KAS the full epoch history, ABE the msk.
- Every authorized subscriber holds the symmetric DEK. Source authenticity therefore rests entirely on the publisher's Ed25519 key, for all three approaches.

**N9. Metadata leaks to the broker.** `publisher_id`, `seq`, `ts_ns` and the kid (approach, topic, key_epoch, member_version) are in clear. The broker learns the rotation times and, for ABE, *when revocations happen*, because the MV bump is visible. MQTT client ids and CNs appear in the broker log. Topic and metadata privacy is out of scope, but these leaks should be listed.

**N10. Positive: artefacts are shareable.** No DEK, wrapped key, user key, pk or msk is written to logs, `results/` or `compose.log`. The capture and the db hold only ciphertext and ABE ciphertext. The stored PKI cannot decrypt the captures, because DEKs, user keys and the msk are never persisted. The CI failure artefact contains no PKI.

---

## Item-by-item answers to the brief

1. **Broker or data-net client obtaining keys or plaintext:** none found (section 1). The protection is architectural, and S1 would not notice a leak (I1).
2. **Unauthorized or revoked subjects obtaining keys:**
   - Every endpoint enforces CN-based authorization correctly, including keep-alive, a `None` CN and WebSocket/h2c upgrades.
   - A revoked subject still obtains historical GK epochs (M7). That is consistent with "deny new messages", but inconsistent with KAS.
   - The KAS cached-key bound is a client policy (I3).
   - ABE MV keys are never re-issued to the revokee. The authority excludes it explicitly, and start-up has the race in M8.
3. **Integrity, authenticity and replay:**
   - Algorithms are pinned. The catch-alls fail closed. There is exactly one result per input (13 adversarial inputs).
   - Domain separation for ABE key messages holds: `type` header plus kid binding.
   - Weak points: the seq is burned before the topic/AEAD check (M1), and there is no freshness (I4).
   - Nothing yielded a wrong `Accepted`, except a replay to a fresh receiver (I4).
4. **The S-suite as evidence:**
   - S1 is blind to key leaks (I1).
   - S2 abe does not test the ABE property, and its evidence predicate accepts a 503 (I2).
   - S3 completeness is not enforced in the matrix (M3), and the counts are padded (M4).
   - Mutation classes missing from S3: key-topic overwrite or clear (M2), retained or late-joiner replay (I4), active attacks on the control plane (N3).
   - DECISIONS cites retired tests (M9). The "user-key stream gives 403" claim rests on a unit test only (I2).
5. **Secrets hygiene:**
   - Nothing sensitive is committed (checked the full git history for `PRIVATE KEY`, `.key`, `.pem`, `.db`, `runs/` and `results/`), and nothing is logged.
   - Every private key, including the CA key, is 0644 and kept on the host (M10).
   - CI uses no secrets; hardening is listed in M11.
6. **Threat-model gaps:** N1–N10.
