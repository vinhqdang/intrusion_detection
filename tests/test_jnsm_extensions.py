import numpy as np

from idsbench.pcap.reach_defences import mono_pk
from idsbench.pcap.timeout_sweep import cut_mask
from idsbench.pcap.monotone import MONO

US = 1_000_000


def test_cut_mask_active_timeout():
    seg = np.array([0, 0, 0, 1, 1])
    ts = np.array([0, 50, 130, 10, 20]) * US
    assert cut_mask(seg, ts, 120 * US, None).tolist() == [True, True, False, True, True]


def test_cut_mask_inactive_timeout_drops_after_first_long_gap():
    seg = np.array([0, 0, 0, 0, 1, 1])
    ts = np.array([0, 1, 20, 21, 100, 101]) * US
    assert cut_mask(seg, ts, 1800 * US, 15 * US).tolist() == [True, True, False, False, True, True]


def test_cut_mask_inactive_gap_resets_per_flow():
    seg = np.array([0, 0, 1, 1])
    ts = np.array([0, 30, 31, 32]) * US          # the 1 s gap at the start of flow 1 is not a break
    assert cut_mask(seg, ts, 1800 * US, 15 * US).tolist() == [True, False, True, True]


def test_cut_mask_no_cut_at_identity():
    seg = np.array([0, 0, 1])
    ts = np.array([0, 100, 5]) * US
    assert cut_mask(seg, ts, 120 * US, None).all()


def test_mono_pk_drops_only_above_threshold():
    dec = {f: 0.0 for f in MONO}
    dec["Bwd IAT Min"] = 0.05
    dec["Flow Duration"] = 0.001
    out = mono_pk(dec)
    assert "Bwd IAT Min" not in out and "Flow Duration" in out and len(out) == len(MONO) - 1


def _simulate_cut(M, seg, S, m, T_us, I_us, n=4000, seed=0):
    """Monte Carlo share of flows that keep fewer packets after Exp(delta) delays, causal shift."""
    from idsbench.pcap import pgen as P
    from idsbench.pcap.pgen import timing_delta
    rng = np.random.default_rng(seed)
    delta = timing_delta(M, seg, np.full(S, float(m)), S)
    starts = np.flatnonzero(np.r_[True, seg[1:] != seg[:-1]])
    pos = np.arange(len(M)) - np.repeat(starts, np.diff(np.r_[starts, len(M)]))
    delayed = (M[:, P.DIR] == 0) & (M[:, P.PAY] > 0) & (pos > 0)
    clean = np.bincount(seg[cut_mask(seg, M[:, P.TS], T_us, I_us)], minlength=S)
    cuts = np.zeros(S)
    for _ in range(n):
        d = np.where(delayed, rng.exponential(1.0, len(M)) * delta[seg], 0.0)
        csum = np.zeros(len(M))
        for s in range(S):
            idx = np.flatnonzero(seg == s)
            csum[idx] = np.cumsum(d[idx])
        ts = M[:, P.TS] + csum
        kept = np.bincount(seg[cut_mask(seg, ts, T_us, I_us)], minlength=S)
        cuts += kept < clean
    return cuts / n


def _toy_flows():
    from idsbench.pcap import pgen as P
    # flow 0: client data at 0, 20, 40, 60 s, server replies; flow 1: short flow ending at 3 s
    rows = [(0, 0, 0, 10), (0, 0, 1, 0), (0, 20, 0, 10), (0, 21, 1, 0), (0, 40, 0, 10), (0, 60, 0, 10), (0, 61, 1, 0),
            (1, 0, 0, 10), (1, 1, 0, 10), (1, 2, 1, 0), (1, 3, 0, 10)]
    seg = np.array([r[0] for r in rows])
    M = np.zeros((len(rows), 9), dtype=np.int64)
    M[:, P.TS] = np.array([r[1] for r in rows]) * US
    M[:, P.DIR] = [r[2] for r in rows]
    M[:, P.PAY] = [r[3] for r in rows]
    return M, seg


def test_predict_cut_matches_simulation_flow_timeout():
    from idsbench.pcap.cut_model import predict_cut
    M, seg = _toy_flows()
    p = predict_cut(M, seg, 2, 2.0, 90 * US, None)
    sim = _simulate_cut(M, seg, 2, 2.0, 90 * US, None)
    assert np.allclose(p, sim, atol=0.03)
    assert 0.05 < p[0] < 0.95


def test_predict_cut_matches_simulation_inactive_timeout():
    from idsbench.pcap.cut_model import predict_cut
    M, seg = _toy_flows()
    p = predict_cut(M, seg, 2, 2.0, 1800 * US, 25 * US)
    sim = _simulate_cut(M, seg, 2, 2.0, 1800 * US, 25 * US)
    assert np.allclose(p, sim, atol=0.03)
