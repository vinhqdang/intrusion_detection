"""Model families of design/design_pcap2.md section 2.1: they fit, score finitely and plug into the attackers."""
import numpy as np
import pytest

from idsbench.pcap import models as M


def _data(n=400, d=6, seed=1):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, d))
    y = (X[:, 0] + 0.5 * X[:, 1] + 0.3 * rng.normal(size=n) > 0.4).astype(int)
    X[y == 1] *= 3.0          # heavy-tailed scale, exercised by the signed log
    return X, y


def test_signed_log_is_odd_and_standardiser_uses_train_stats():
    X = np.array([[-9.0, 0.0], [9.0, 0.0]])
    Z = M.signed_log(X)
    assert np.allclose(Z[0], -Z[1])
    std = M._Standard(X)
    assert np.allclose(std(X).mean(axis=0), 0.0, atol=1e-6)


@pytest.mark.parametrize("family", ["xgb", "lgbm", "cat", "mlp", "ftt"])
def test_family_fits_and_scores(family):
    X, y = _data()
    score = M.fit(family, X, y, seed=3)
    s = score(X)
    assert s.shape == (len(X),) and np.all(np.isfinite(s)) and s.dtype == np.float64
    assert np.mean((s > np.median(s)) == (y == 1)) > 0.8


def test_neural_fit_is_deterministic_per_seed():
    X, y = _data(seed=2)
    a = M.fit("mlp", X, y, seed=5)(X)
    b = M.fit("mlp", X, y, seed=5)(X)
    assert np.allclose(a, b)


def test_family_score_plugs_into_greedy_attacker():
    """A family's score function is accepted by the generic greedy attacker: column 0 of the path is the family's
    score of the unmutated flows, and the greedy path never raises the score."""
    from idsbench.econ.mutation import attack_path

    X, y = _data()
    score = M.fit("lgbm", X, y, seed=0)
    shift = lambda Z, g, lv: np.where(np.arange(Z.shape[1]) == 0, Z - lv, Z)   # shift the first feature only
    X0 = X[:20]
    path, X_final = attack_path(score, X0, None, ("timing",), 2.0, "score", apply=shift)
    assert path.shape == (20, 2)
    assert np.allclose(path[:, 0], score(X0))
    assert np.all(path[:, 1] <= path[:, 0] + 1e-12)
    assert np.allclose(path[:, 1], score(X_final))
