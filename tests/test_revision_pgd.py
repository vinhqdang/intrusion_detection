"""T4: projection invariants and consistency identities of the B2 attack and the B3 noise (docs/design_revision.md)."""

import numpy as np
import pytest

from idsbench.econ.mutation import build_group_index
from idsbench.pcap import noise, pgd
from idsbench.pcap.extract import FEATURES


def _rows(n=120, seed=0):
    rng = np.random.default_rng(seed)
    X = rng.uniform(0.0, 50.0, size=(n, len(FEATURES)))
    X[:, FEATURES.index("Flow Duration")] = rng.uniform(1e4, 1e7, size=n)
    X[:, FEATURES.index("Total Fwd Packets")] = rng.integers(2, 30, size=n).astype(float)
    X[:, FEATURES.index("Total Backward Packets")] = rng.integers(1, 30, size=n).astype(float)
    X[:, FEATURES.index("Total Length of Fwd Packets")] = rng.uniform(0, 3000, size=n)
    X[:, FEATURES.index("Total Length of Bwd Packets")] = rng.uniform(0, 3000, size=n)
    for name in ("Subflow Fwd Packets", "act_data_pkt_fwd"):
        X[:, FEATURES.index(name)] = rng.integers(0, 30, size=n).astype(float)
    X[:5] *= 0.0                       # zero rows: zero stays zero
    return X


def test_projection_box_counts_and_frozen_columns():
    gi = build_group_index(FEATURES)
    X0 = _rows()
    rng = np.random.default_rng(1)
    raw = X0 * np.exp(rng.uniform(-1.0, 3.0, size=X0.shape))      # arbitrary, may leave the box
    Y = pgd.project(X0, raw, 5.0, gi)
    ctrl = gi.controllable_idx()
    dep = gi.idx(["fwd packet length mean", "avg fwd segment size", "fwd iat mean"])
    prim = np.setdiff1d(ctrl, dep)
    tol = 1e-6 * np.maximum(np.abs(X0), 1.0)
    upper = np.where(X0 > 0, X0 * 5.0, X0)
    assert np.all(Y[:, prim] >= X0[:, prim] - tol[:, prim])
    assert np.all(Y[:, prim] <= upper[:, prim] + 1e-6)
    pk = np.intersect1d(gi.packets, ctrl)
    assert np.allclose(Y[:, pk], np.round(Y[:, pk]))
    frozen = np.setdiff1d(np.arange(len(FEATURES)), np.r_[ctrl, gi.derived_idx()])
    assert np.array_equal(Y[:, frozen], X0[:, frozen])
    lc = np.intersect1d(pgd._length_cols(gi), ctrl)
    assert np.all(Y[:, lc] <= np.maximum(pgd.LEN_CAP, X0[:, lc]) + 1e-6)


def test_consistency_identities():
    gi = build_group_index(FEATURES)
    X0 = _rows()
    Y = pgd.consistency(X0, X0.copy(), gi)
    dur = X0[:, gi.col("flow duration")] / 1e6
    tf, tb = X0[:, gi.col("total fwd packets")], X0[:, gi.col("total backward packets")]
    ok = dur > 0
    assert np.allclose(Y[ok, gi.col("fwd packets/s")], tf[ok] / dur[ok])
    assert np.allclose(Y[ok, gi.col("flow packets/s")], (tf + tb)[ok] / dur[ok])
    okf = tf >= 2
    assert np.allclose(Y[okf, gi.col("fwd iat mean")],
                       X0[okf, gi.col("fwd iat total")] / (tf[okf] - 1))
    # delta form: at X = X0 the packet length mean is unchanged
    assert np.allclose(Y[:, gi.col("packet length mean")], X0[:, gi.col("packet length mean")])


def test_realizable_noise_changes_only_the_three_primitives_and_their_dependents():
    gi = build_group_index(FEATURES)
    X0 = _rows()
    Y = noise.noise_mutate(X0, np.random.default_rng(3), "realizable", gi)
    changed = set(np.flatnonzero(np.any(np.abs(Y - X0) > 1e-9 * np.maximum(np.abs(X0), 1.0), axis=0)).tolist())
    primitives = ["flow duration", "total fwd packets", "total length of fwd packets"]
    dependents = ["flow packets/s", "fwd packets/s", "bwd packets/s", "flow bytes/s", "fwd packet length mean",
                  "avg fwd segment size", "fwd iat mean", "packet length mean", "average packet size"]
    allowed = set(gi.idx(primitives + dependents).tolist())
    assert changed <= allowed
    assert gi.col("total fwd packets") in changed
    assert np.all(Y[:, gi.col("total length of bwd packets")] == X0[:, gi.col("total length of bwd packets")])


def test_budget_noise_is_increase_only_on_primitives():
    gi = build_group_index(FEATURES)
    X0 = _rows()
    Y = noise.noise_mutate(X0, np.random.default_rng(4), "budget", gi)
    dep = gi.idx(["fwd packet length mean", "avg fwd segment size", "fwd iat mean"])
    prim = np.setdiff1d(gi.controllable_idx(), dep)
    assert np.all(Y[:, prim] >= X0[:, prim] - 1e-6 * np.maximum(np.abs(X0[:, prim]), 1.0))
    pk = np.intersect1d(gi.packets, gi.controllable_idx())
    assert np.allclose(Y[:, pk], np.round(Y[:, pk]))


def test_pgd_attack_stays_in_the_box():
    import torch

    from idsbench.pcap import models

    gi = build_group_index(FEATURES)
    X0 = _rows(60, seed=5)
    torch.manual_seed(0)
    std = models._Standard(X0)
    net = models._mlp(len(FEATURES))
    adv = pgd.pgd_attack(net, std, X0, m=5.0, steps=3, seed=0, gi=gi)
    dep = gi.idx(["fwd packet length mean", "avg fwd segment size", "fwd iat mean"])
    prim = np.setdiff1d(gi.controllable_idx(), dep)
    upper = np.where(X0 > 0, X0 * 5.0, X0)
    assert np.all(adv[:, prim] >= X0[:, prim] - 1e-6 * np.maximum(np.abs(X0[:, prim]), 1.0))
    assert np.all(adv[:, prim] <= upper[:, prim] * (1 + 1e-9) + 1e-9)
    pk = np.intersect1d(gi.packets, gi.controllable_idx())
    assert np.allclose(adv[:, pk], np.round(adv[:, pk]))
