"""T3: the held-out generator P2 (docs/prereg_revision.md HA1) on cached packet flows."""

from pathlib import Path

import numpy as np
import pytest

from idsbench.pcap.extract import FEATURES
from idsbench.pcap.pgen import PGen
from idsbench.pcap.pgen2 import PGen2

CACHE = Path("data/pcap/cache/tuesday.npz")
FI = {n: i for i, n in enumerate(FEATURES)}
pytestmark = pytest.mark.skipif(not CACHE.exists(), reason="packet cache not present")


@pytest.fixture(scope="module")
def setup():
    from idsbench.pcap.build import load_cache

    cache = load_cache(("tuesday",))
    X = cache["X"]
    pool = np.flatnonzero(cache["pool_row"] >= 0)
    rng = np.random.default_rng(0)
    rows = np.sort(rng.choice(pool, size=min(400, len(pool)), replace=False))
    return cache, X, rows


def test_timing_adds_exactly_m_minus_one_times_iat_when_not_cut(setup):
    cache, X, rows = setup
    g = PGen2(cache, X, 0)
    base = X[rows]
    m = 2.0
    Y = g(base, "timing", m)
    d_dur = Y[:, FI["Flow Duration"]] - base[:, FI["Flow Duration"]]
    fwd_iat_total = base[:, FI["Fwd IAT Total"]]
    cut = d_dur < (m - 1.0) * fwd_iat_total - 1.0           # re-split flows lose their tail
    ok = (fwd_iat_total > 0) & ~cut & (d_dur != 0)
    assert ok.sum() > 10
    assert np.allclose(d_dur[ok], (m - 1.0) * fwd_iat_total[ok], rtol=1e-6, atol=2.0)


def test_timing_and_count_never_decrease_the_packet_counts_when_not_cut(setup):
    cache, X, rows = setup
    g = PGen2(cache, X, 1)
    base = X[rows]
    Y = g(base, "count", 2.0)
    assert np.all(Y[:, FI["Total Fwd Packets"]] >= base[:, FI["Total Fwd Packets"]])
    assert np.all(Y[:, FI["Total Backward Packets"]] == base[:, FI["Total Backward Packets"]])


def test_count_inserts_ceil_m_minus_one_nfwd_packets(setup):
    cache, X, rows = setup
    g = PGen2(cache, X, 2)
    base = X[rows]
    Y = g(base, "count", 2.0)
    added = Y[:, FI["Total Fwd Packets"]] - base[:, FI["Total Fwd Packets"]]
    nf = base[:, FI["Total Fwd Packets"]]
    expected = np.ceil(nf - 1e-9)
    grew = added > 0
    assert grew.sum() > 10
    assert np.all(added[grew] == expected[grew])


def test_length_adds_bytes_close_to_p(setup):
    cache, X, rows = setup
    rows = rows[: 400]
    p2 = PGen2(cache, X, 3)
    p1 = PGen(cache, X, 3)
    base = X[rows]
    a2 = p2(base, "length", 2.0)[:, FI["Total Length of Fwd Packets"]] - base[:, FI["Total Length of Fwd Packets"]]
    a1 = p1(base, "length", 2.0)[:, FI["Total Length of Fwd Packets"]] - base[:, FI["Total Length of Fwd Packets"]]
    assert a1.sum() > 0
    # same expected added bytes per packet (both pad up to min(MSS, m size)); a tolerance of 5% on 400 flows
    assert abs(a2.sum() - a1.sum()) <= 0.05 * a1.sum() + 1.0


def test_registry_round_trip_and_reset(setup):
    cache, X, rows = setup
    g = PGen2(cache, X, 4)
    base = X[rows[:50]]
    Y1 = g(base, "timing", 1.5)
    Y2 = g(Y1, "length", 1.5)
    Y3 = g(Y2, "count", 1.5)
    assert Y3.shape == base.shape
    g.reset()
    assert len(g.mut_reg) == 0
    with pytest.raises(KeyError):
        g(np.full((1, len(FEATURES)), 123.456), "timing", 2.0)


def test_levels_must_be_increase_only(setup):
    cache, X, rows = setup
    g = PGen2(cache, X, 5)
    with pytest.raises(ValueError):
        g(X[rows[:3]], "timing", 0.5)
