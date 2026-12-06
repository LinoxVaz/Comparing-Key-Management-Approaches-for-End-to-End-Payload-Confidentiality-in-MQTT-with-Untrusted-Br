# Zero-Trust Telemetry: End-to-End Payload Confidentiality in MQTT with Untrusted Brokers

**Authors:** Luís Vaz and Pedro Costa. Department of Informatics Engineering (DEI), Faculty of
Sciences and Technology, University of Coimbra (FCTUC).

> **Disclosure of AI assistance.** This project was implemented with the assistance of an AI
> coding assistant (Claude, Anthropic). The assistant contributed to the source code, tests,
> documentation and analysis scripts. The authors directed the work, and they reviewed and are
> responsible for the design, the experiments and the reported results.

---

## Abstract

In MQTT, TLS protects each hop separately and terminates at the broker, so the broker sees
every payload in plaintext. When the broker is operated by a third party, shared between
tenants or compromised, confidentiality must instead be provided end to end at the application
layer. Encrypting the payload is straightforward; the difficulty lies in **key management**:
distributing keys, rotating them and revoking a subscriber's access. This project builds a
containerised testbed that compares three key-management approaches under identical
conditions, together with a TLS-only baseline. It measures their performance and overhead, how
quickly a revoked subscriber loses access, and their resistance to an attacker positioned at
the broker.

## Approaches compared

All approaches share one payload format: AES-256-GCM in a COSE `Encrypt0`, signed with
Ed25519 in a COSE `Sign1`, with sequence-number replay detection, over MQTT 3.1.1 with mutual
TLS. **Only key distribution varies**, so the measured differences can be attributed to it.

| Approach | Key distribution | Expected strength | Expected weakness |
|---|---|---|---|
| **Group Key (GK)** | A key server pushes each epoch key, wrapped individually for every member | Fast and inexpensive | Rekeying cost grows with the group; revocation requires a rotation |
| **KAS** (Key Authorization Service) | Subscribers request each epoch key on demand; authorization is checked on every request | Immediate revocation | Extra requests; cached keys delay revocation |
| **CP-ABE** (AC17, MNT224) | The publisher encapsulates each epoch key under an attribute policy; an authority issues user keys | Rotation cost independent of group size | Expensive cryptography; revocation requires reissuing user keys |
| **TLS-only** (baseline) | None: plaintext payloads over mutual TLS | — | The broker reads every payload |

## Testbed

```
            TRUSTED  control-net                       UNTRUSTED  data-net
 ┌──────────────────────────────────────┐      ┌────────────────────────────────┐
 │ Registry (CA + authorization)        │      │ Mosquitto (unmodified)         │
 │ Key service (one per run):           │      │ sees ciphertext and metadata,  │
 │   gk-server | kas | abe-authority    │      │ never key material             │
 └──────────────────┬───────────────────┘      └───────────────┬────────────────┘
                    └──────────────┬───────────────────────────┘
     Clients: publisher · N subscribers · revoked subscriber (E1)
              unauthorized subscriber (S) · rogue client (S, data-net only)
```

- Every component runs in Docker on a single host. The networks are internal, and each
  container is limited to one CPU.
- The broker is never attached to the trusted network.
- The rogue client emulates a malicious broker. It records all forwarded traffic, forces the
  broker to persist messages, and injects modified, forged and replayed messages.

**Threat model.** The broker is untrusted. The rogue client is an active attacker that holds a
CA-issued certificate but no authorization. The registry, the key services, the publisher and
authorized subscribers are trusted. Denial of service and metadata privacy are out of scope.

## Experiments

| ID | Experiment | Main measurements |
|---|---|---|
| **E0** | Continuous publication with key rotation every 30 s; N ∈ {5, 20, 50} subscribers | End-to-end latency (steady state and after rotation), distribution lag, control traffic, key-operation cost, CPU and memory |
| **E1** | One of five subscribers revoked mid-epoch while publication continues; GK, CP-ABE and four KAS variants (rotation on revocation on/off × cache TTL 15/30 s) | Revocation exposure (time and messages), revocation cost |
| **S** | Security validation against the rogue client and an unauthorized subscriber | S1 plaintext recovery by the broker, S2 unauthorized decryption, S3 rejection of injected messages |
| Bench | Isolated cryptographic microbenchmark (one CPU, no network) | Pipeline throughput and the cost of each key operation |

Each configuration is repeated 10 times (220 runs), with 10 Hz publication of 256-byte
payloads. Results are reported as the mean over runs with 95 % confidence intervals.

## Main findings

- **Performance.** Between rotations the three approaches perform the same. After a rotation,
  GK shows no latency penalty, KAS adds one request (about 3 ms), and CP-ABE triples the P95
  latency because every subscriber must decapsulate the new key.
- **Overhead.** GK distributes keys fastest and with the least traffic. CP-ABE's rotation cost
  for the publisher is constant in N, but the work moves to the subscribers and to the network.
- **Security.** All three approaches prevent the broker from reading payloads and reject every
  injected message. TLS-only exposes all of them. The approaches differ in:
  - revocation exposure: milliseconds when the key service reacts to a revocation, but 5–20 s
    for KAS with cached keys;
  - what the broker learns: CP-ABE stores encapsulated keys and their access policy on the
    broker.
- **Conclusion.** Under the conditions evaluated, Group Key is the best overall choice. KAS with
  rotation on revocation suits per-request access control. CP-ABE is justified mainly by
  attribute-based policies.

The full analysis is in [`results_Luis_version/ANALYSIS_Luis_version.md`](results_Luis_version/ANALYSIS_Luis_version.md).

## Repository structure

| Path | Content |
|---|---|
| `common/` | Shared payload pipeline (COSE envelope, replay window, configuration, event log) |
| `keyproviders/` | Per-approach publisher and subscriber key providers, the only client-side difference between approaches |
| `services/` | Registry and key services (`gk_server`, `kas`, `abe_authority`) |
| `clients/` | Publisher, subscriber pool, rogue client |
| `controller/` | Runs one experiment or the full matrix; S-suite evaluation |
| `analysis/` | Per-run metrics, aggregation, report tables and figures |
| `bench/` | Cryptographic microbenchmark |
| `pki/`, `docker/`, `mosquitto/`, `docker-compose.yml` | Per-run PKI, images and broker configuration |
| `tests/` | Unit tests and Docker Compose integration tests |
| `results_Luis_version/`, `results_Pedro_version/` | Collected data sets (per-run summaries; raw logs in a zip) |
| `report_data/` | Tables and figures used in the report |
| `IMPLEMENTATION_SPEC.md`, `DECISIONS.md` | Technical specification and the record of design decisions |

## Running the experiments

**Requirements:** Docker (Docker Desktop on Windows or macOS) and Python 3.10 or later on the
host.

### Setup
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     Linux/macOS: source .venv/bin/activate
pip install -r requirements/controller.txt -r requirements/analysis.txt pytest==8.3.4
docker build -f docker/Dockerfile --target app -t ztt-app:latest .   # compiles PBC and Charm; several minutes
```

### Tests
```bash
docker build -f docker/Dockerfile --target test -t ztt-app:test .
docker run --rm ztt-app:test pytest -v       # unit tests
pytest -m integration tests/integration -v   # integration tests (Docker Compose)
```

### A single run
```bash
python controller/run_experiment.py --approach gk --experiment E0 --set duration_s=60 --set n_subscribers=5
```
- `--approach` is one of `tls_only`, `gk`, `kas`, `abe`.
- Any configuration field can be overridden with `--set key=value`.
- Event logs are written to `results/<run_id>/`.

### Full evaluation
```bash
python controller/run_matrix.py --experiments E0 E1 S --reps 10 --dry-run   # plan and time estimate
python controller/run_matrix.py --experiments E0 E1 S --reps 10             # about 10 h, unattended
```
This command runs the microbenchmark, all 220 runs and the analysis. It writes the summaries to
`results/summary/m/`. An interrupted matrix resumes where it stopped.

### Analysis and report figures
```bash
python analysis/analyze.py --results results_Luis_version --prefix m   # per-run metrics and summaries
python analysis/report_data.py                                         # report tables -> report_data/
python analysis/report_figures.py                                      # report figures -> report_data/figures/
```
`analyze.py` needs the raw logs: unzip `raw_logs_<name>_version.zip` in the repository root first.
`report_data.py` and `report_figures.py` use only the summaries committed in git.

## Data sets

| Data set | Status |
|---|---|
| `results_Luis_version/` | Primary data set: 220/220 runs complete, collected on an Intel Core i7-13620H with Docker Desktop on WSL2 |
| `results_Pedro_version/` | Replication on a second host. Rankings and security results agree with the primary data set. The host's virtual machine paused periodically, so its timing values are not used in the report |

Each run directory holds `metadata.json` (configuration, host and image identifiers),
`result.json` and, for S runs, `security.csv`. The raw event logs are distributed as
`raw_logs_<name>_version.zip`. Absolute values depend on the host; the comparison between
approaches is the result.

## Limitations

- **Testbed.** Single host and localhost networking, with N subscribers emulated in one process
  (saturated at N = 50).
- **Implementation.** A Python prototype that was not evaluated on constrained hardware.
- **Scenarios.** One revocation scenario.
- **Not evaluated.** CP-ABE's policy expressiveness; late joining and access to historical
  messages (E2).
