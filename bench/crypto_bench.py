"""Crypto microbenchmarks (spec §10.3 "crypto throughput"), run inside ztt-app.

- pipeline: the full protect + unprotect path per message with a pre-loaded key (no network).
  gk, kas and abe share one payload pipeline (fairness rule 1), so their pipeline rows are
  expected to be equal; they differ only in key management, measured by the other benches.
- gk_rotation: DEK generation + N wraps; kas_request_wrap: one wrap (per granted request);
  abe_encap / abe_decap / abe_keygen; abe_revocation: (N-1) user keys.

    python -m bench.crypto_bench --out /results/bench/bench.csv --iterations 200 --n 5 20 50
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import os
import statistics
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from common import abe
from common.pipeline import PlaintextReceiver, PlaintextSender, ProtectedReceiver, ProtectedSender
from common.replay import ReplayGuard
from common.telemetry import build_payload
from common.trust import PublisherTrust
from common.wrap import wrap_key
from keyproviders.static import StaticKeyProvider

BENCHES = ("pipeline", "gk_rotation", "kas_request_wrap", "abe_encap", "abe_decap", "abe_keygen",
           "abe_revocation")
TOPIC = "telemetry/s0"
FIELDS = ("bench", "approach", "n", "iterations", "median_us", "p95_us", "ops_per_s", "bytes")


def _row(bench, approach, n, samples_ns, nbytes):
    samples = sorted(samples_ns)
    median = statistics.median(samples) / 1e3
    p95 = samples[min(len(samples) - 1, int(0.95 * len(samples)))] / 1e3
    return {"bench": bench, "approach": approach, "n": n, "iterations": len(samples),
            "median_us": round(median, 3), "p95_us": round(p95, 3),
            "ops_per_s": round(1e6 / median, 1) if median else 0.0, "bytes": nbytes}


def _timed(fn, iterations):
    samples = []
    for _ in range(iterations):
        t = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t)
    return samples


def _pipeline(approach: str, iterations: int, payload_bytes: int) -> dict:
    payloads = [build_payload("bench", 1, s, payload_bytes) for s in range(iterations)]
    results = []
    if approach == "tls_only":
        sender, receiver = PlaintextSender(), PlaintextReceiver(results.append)
    else:
        kid = f"{approach}:{TOPIC}:0:0"
        provider = StaticKeyProvider({kid: os.urandom(32)}, current_kid=kid)
        sign_key = Ed25519PrivateKey.generate()
        sender = ProtectedSender(provider, sign_key, "publisher", lambda e, **f: None)
        receiver = ProtectedReceiver(provider, PublisherTrust({"publisher": sign_key.public_key()}),
                                     ReplayGuard(1024), results.append, lambda e, **f: None,
                                     pending_limit=10, key_wait_timeout_s=1)

    async def go():
        samples, size = [], 0
        for seq, payload in enumerate(payloads):
            t = time.perf_counter_ns()
            data = sender.protect(TOPIC, seq, payload)
            await receiver.receive(TOPIC, data)
            samples.append(time.perf_counter_ns() - t)
            size = len(data)
        return samples, size

    samples, size = asyncio.run(go())
    if len(results) != iterations or any(not hasattr(r, "msg_id") for r in results):
        raise RuntimeError(f"pipeline bench for {approach}: not every message was accepted")
    return _row("pipeline", approach, 1, samples, size)


def run_bench(iterations: int, n_values: list[int], payload_bytes: int) -> list[dict]:
    rows = [_pipeline(a, iterations, payload_bytes) for a in ("tls_only", "gk", "kas", "abe")]

    kid = f"gk:{TOPIC}:1:0"
    members = {n: [X25519PrivateKey.generate().public_key() for _ in range(n)] for n in n_values}
    for n in n_values:
        def rotation(n=n):
            dek = os.urandom(32)
            for i, pub in enumerate(members[n]):
                wrap_key(dek, pub, f"m{i}", kid)
        rows.append(_row("gk_rotation", "gk", n, _timed(rotation, iterations), n * 92))
    pub1 = X25519PrivateKey.generate().public_key()
    rows.append(_row("kas_request_wrap", "kas", 1,
                     _timed(lambda: wrap_key(os.urandom(32), pub1, "m0", kid), iterations), 92))

    s = abe.scheme()
    pk, msk = s.setup()
    abe_iters = max(3, iterations // 10)  # pairing operations are ~10^4 times slower
    uk = s.keygen(pk, msk, abe.attributes_for(0))
    encaps = [abe.encapsulate(pk, 0) for _ in range(abe_iters)]
    ct_bytes = len(abe.ct_to_bytes(encaps[0][1]))
    rows.append(_row("abe_encap", "abe", 1, _timed(lambda: abe.encapsulate(pk, 0), abe_iters), ct_bytes))
    it = iter(encaps)
    rows.append(_row("abe_decap", "abe", 1,
                     _timed(lambda: abe.decapsulate(pk, uk, next(it)[1], 0), abe_iters), ct_bytes))
    key_bytes = len(abe.dumps(uk))
    rows.append(_row("abe_keygen", "abe", 1,
                     _timed(lambda: s.keygen(pk, msk, abe.attributes_for(1)), abe_iters), key_bytes))
    for n in n_values:
        def revocation(n=n):
            for _ in range(n - 1):
                s.keygen(pk, msk, abe.attributes_for(1))
        rows.append(_row("abe_revocation", "abe", n, _timed(revocation, max(1, abe_iters // 3)),
                         (n - 1) * key_bytes))
    return rows


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Crypto microbenchmarks")
    ap.add_argument("--out", type=Path, default=Path("/results/bench/bench.csv"))
    ap.add_argument("--iterations", type=int, default=200)
    ap.add_argument("--n", type=int, nargs="+", default=[5, 20, 50])
    ap.add_argument("--payload-bytes", type=int, default=256)
    args = ap.parse_args(argv)
    rows = run_bench(args.iterations, args.n, args.payload_bytes)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
