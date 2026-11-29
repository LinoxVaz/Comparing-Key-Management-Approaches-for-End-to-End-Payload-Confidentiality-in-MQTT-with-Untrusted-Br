from bench.crypto_bench import BENCHES, run_bench


def test_bench_rows_shape():
    rows = run_bench(iterations=3, n_values=[2], payload_bytes=256)
    assert {r["bench"] for r in rows} == set(BENCHES)
    assert all(r["ops_per_s"] > 0 and r["median_us"] > 0 for r in rows)
    pipe = {r["approach"]: r for r in rows if r["bench"] == "pipeline"}
    assert set(pipe) == {"tls_only", "gk", "kas", "abe"}
    # identical pipeline: protected sizes differ only by the approach name inside the kid
    sizes = {a: pipe[a]["bytes"] - len(a) for a in ("gk", "kas", "abe")}
    assert len(set(sizes.values())) == 1 and pipe["gk"]["bytes"] > pipe["tls_only"]["bytes"]
    assert {r["n"] for r in rows if r["bench"] in ("gk_rotation", "abe_revocation")} == {2}
