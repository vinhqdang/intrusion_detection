"""The greedy attacker of a family queries that family's own score, and its worst-case recall does not rise with budget."""
import numpy as np

from idsbench.econ.mutation import attack_path, recall_at
from idsbench.pcap import models as M


def _shift_apply(Z, g, lv):
    """Mutation of the first feature: a shift towards benign by the level (monotone in the level)."""
    out = np.array(Z, dtype=float, copy=True)
    out[:, 0] -= lv
    return out


def _data(n=600, seed=4):
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < 0.5).astype(int)
    X = rng.normal(size=(n, 4))
    X[:, 0] += 2.0 * y
    return X, y


def test_greedy_attacker_queries_the_family_score_function():
    X, y = _data()
    family = M.fit("lgbm", X, y, seed=0)
    calls = []

    def recording(Z):
        calls.append(np.asarray(Z).shape[0])
        return family(Z)

    X_att = X[y == 1][:40]
    path, X_final = attack_path(recording, X_att, None, ("timing",), 4.0, "score", apply=_shift_apply)
    assert len(calls) >= 2, "the attacker must query the score function on its candidates"
    assert np.allclose(path[:, 0], family(X_att)), "column 0 is the family's score of the unmutated flows"
    assert np.all(path[:, 1:] <= path[:, :-1] + 1e-12), "the greedy attacker only accepts lower scores"
    assert np.allclose(path[:, -1], family(X_final)), "the last column is the family's score of the final flows"


def test_worst_case_recall_is_non_increasing_in_budget_for_family_model():
    X, y = _data()
    family = M.fit("lgbm", X, y, seed=0)
    X_ben = X[y == 0]
    X_att = X[y == 1][:200]
    thr = float(np.quantile(family(X_ben), 0.95))           # threshold at a 5% benign alarm rate (calibration proxy)
    recalls = []
    for mult in (1.0, 4.0, 16.0):                           # levels (1, 1), (2, 4), (4, 16)
        path, _ = attack_path(family, X_att, None, ("timing",), mult, "score", apply=_shift_apply)
        recalls.append(recall_at(path, thr, True))
    assert recalls[0] >= recalls[1] - 1e-12 >= recalls[2] - 2e-12, recalls
    assert recalls[0] > recalls[-1], "a larger budget must lower the worst-case recall on this family"
