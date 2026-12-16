"""T1: keyword-only monotone and sample-weight arguments of the model families (docs/design_revision.md)."""

import numpy as np
import pytest

from idsbench.feasibility.common import xgb_binary, xgb_margin
from idsbench.pcap.models import fit


def _data(n=1500, d=6, seed=0):
    rng = np.random.default_rng(seed)
    X = rng.uniform(0, 10, size=(n, d))
    y = ((X[:, 0] + X[:, 2] - X[:, 1] + rng.normal(0, 1.0, n)) > 6).astype(int)
    return X, y


def test_default_xgb_identical_to_plain_model():
    X, y = _data()
    plain = xgb_margin(xgb_binary(3).fit(X, y), X)
    via_fit = fit("xgb", X, y, 3)(X)
    assert np.array_equal(plain, via_fit)


def test_unit_weights_equal_unweighted_xgb():
    X, y = _data()
    a = fit("xgb", X, y, 3)(X)
    b = fit("xgb", X, y, 3, sample_weight=np.ones(len(y)))(X)
    assert np.allclose(a, b, atol=1e-6)


@pytest.mark.parametrize("family", ["xgb", "lgbm", "cat"])
def test_monotone_constraint_never_lowers_score(family):
    X, y = _data()
    mono = np.array([1, 1, 0, 0, 0, 0])
    f = fit(family, X, y, 1, monotone=mono)
    rng = np.random.default_rng(7)
    base = X[rng.choice(len(X), 400, replace=False)]
    s0 = f(base)
    for j in np.flatnonzero(mono == 1):
        up = base.copy()
        up[:, j] += rng.uniform(0.0, 5.0, size=len(up))
        assert np.all(f(up) >= s0 - 1e-9), (family, j)


def test_default_tree_outputs_unchanged_for_lgbm():
    X, y = _data()
    a = fit("lgbm", X, y, 2)(X)
    b = fit("lgbm", X, y, 2, monotone=None, sample_weight=None)(X)
    assert np.array_equal(a, b)


def test_mlp_monotone_penalty_and_sample_weights_run():
    X, y = _data(n=600, d=6)
    mono = np.array([1, 1, 0, 0, 0, 0])
    f = fit("mlp", X, y, 0, monotone=mono, mono_penalty=1.0, sample_weight=np.ones(len(y)))
    s = f(X[:50])
    assert s.shape == (50,) and np.all(np.isfinite(s))


def test_mlp_pgd_adversarial_training_runs_on_the_study_columns():
    from idsbench.pcap.pgd import fit_mlp_pgd_at
    from idsbench.pcap.extract import FEATURES

    rng = np.random.default_rng(2)
    X = rng.uniform(1.0, 20.0, size=(400, len(FEATURES)))
    X[:, FEATURES.index("Flow Duration")] = rng.uniform(1e4, 1e6, 400)
    X[:, FEATURES.index("Total Fwd Packets")] = rng.integers(2, 9, 400).astype(float)
    y = (rng.uniform(size=400) < 0.5).astype(int)
    f = fit_mlp_pgd_at(X, y, 0)
    s = f(X[:20])
    assert s.shape == (20,) and np.all(np.isfinite(s))
