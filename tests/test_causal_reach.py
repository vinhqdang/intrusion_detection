"""Tests of the causal-reach analyses (docs/causal_reach_plan.md): fast, on synthetic data."""

from __future__ import annotations

import numpy as np
import pandas as pd

from idsbench.pcap.causal_reach import (
    class_table, classify, false_alarms, mechanism_tokens, parse_seeds, revert_cleared, subset_score,
)
from idsbench.pcap.extract import FEATURES


def test_feature_list_has_76_features():
    assert len(FEATURES) == 76
    assert len(set(FEATURES)) == 76


def test_classify_partitions_all_features_without_overlap():
    rng = np.random.default_rng(0)
    d = len(FEATURES)
    share_direct = np.where(rng.random(d) < 0.3, 0.5, 0.0)
    share_p = np.where(rng.random(d) < 0.4, 0.2, 0.0)
    cls = classify(FEATURES, share_direct, share_p)
    assert len(cls) == d
    groups = {c: {f for f, k in zip(FEATURES, cls) if k == c} for c in ("direct", "coupled", "unreachable")}
    assert sum(len(g) for g in groups.values()) == d
    assert set().union(*groups.values()) == set(FEATURES)
    for a in groups:
        for b in groups:
            if a != b:
                assert not (groups[a] & groups[b])


def test_classify_threshold_is_strictly_above_a_tenth_of_a_percent():
    d = len(FEATURES)
    share_direct = np.zeros(d)
    share_direct[0] = 0.001          # exactly 0.1%: not direct
    share_direct[1] = 0.0011         # above 0.1%: direct
    share_p = np.zeros(d)
    share_p[0] = 0.5
    cls = classify(FEATURES, share_direct, share_p)
    assert cls[0] == "coupled"
    assert cls[1] == "direct"
    assert cls[2] == "unreachable"


def _reach_rows(seed, shares):
    """Synthetic reach_feature rows: random-budget shares for G1, G2, P, P2 (side both, part all) and P operations."""
    rows = []
    for gen, vec in shares.items():
        for j, f in enumerate(FEATURES):
            rows.append({"seed": seed, "generator": gen, "op": "budget", "level": "random", "part": "all",
                         "side": "both", "feature": f, "share": float(vec[j]), "med_rel": 0.5, "n_rows": 10})
    for j, f in enumerate(FEATURES):
        # the coupled feature changes only by timing on the not-truncated part
        shift = 0.2 if shares["P"][j] > 0 else 0.0
        rows.append({"seed": seed, "generator": "P", "op": "timing", "level": 2.0, "part": "not_truncated",
                     "side": "both", "feature": f, "share": shift, "med_rel": 0.5, "n_rows": 10})
        rows.append({"seed": seed, "generator": "P", "op": "timing", "level": 2.0, "part": "truncated",
                     "side": "both", "feature": f, "share": 0.0, "med_rel": float("nan"), "n_rows": 10})
    return rows


def test_class_table_covers_every_feature_once():
    d = len(FEATURES)
    direct = np.zeros(d)
    coupled = np.zeros(d)
    direct[0] = 0.4
    coupled[1] = 0.3
    shares = {"G1": direct, "G2": np.zeros(d), "P": coupled, "P2": np.zeros(d)}
    rf = pd.DataFrame(_reach_rows(0, shares) + _reach_rows(1, shares))
    ct = class_table(rf)
    assert len(ct) == d
    assert ct["feature"].is_unique
    assert set(ct["feature"]) == set(FEATURES)
    cls = dict(zip(ct["feature"], ct["class"]))
    assert cls[FEATURES[0]] == "direct"
    assert cls[FEATURES[1]] == "coupled"
    assert cls[FEATURES[2]] == "unreachable"
    assert ct.loc[ct["feature"] == FEATURES[1], "mechanism"].item() == "timing_shift"
    assert ct.loc[ct["feature"] == FEATURES[0], "mechanism"].item() == "-"


def test_mechanism_tokens():
    assert mechanism_tokens({"count": 0.5, "timing_cut": 0.002}) == "count+timing_cut"
    assert mechanism_tokens({"timing_shift": 0.0009}) == "-"
    assert mechanism_tokens({}) == "-"


def test_parse_seeds():
    assert parse_seeds("0-4") == [0, 1, 2, 3, 4]
    assert parse_seeds("0,3") == [0, 3]
    assert parse_seeds("2-3,5") == [2, 3, 5]


def _linear_score(d, seed=0):
    w = np.random.default_rng(seed).normal(size=d)
    return lambda Z: np.asarray(Z, dtype=float) @ w


def test_reverting_all_mutated_columns_clears_every_false_alarm():
    rng = np.random.default_rng(1)
    n, d = 400, 12
    X = rng.normal(size=(n, d))
    score = _linear_score(d)
    Y = X.copy()
    mutated = [2, 5, 7, 9]
    Y[:, mutated] += np.abs(rng.normal(size=(n, len(mutated)))) * 3.0      # increase-only, as P and G1 are
    clean = score(X)
    mut = score(Y)
    thr = float(np.quantile(clean, 0.9))
    fa = false_alarms(clean, mut, thr)
    assert fa.sum() > 0
    Xf, Yf = X[fa], Y[fa]
    changed = [j for j in range(d) if np.any(Yf[:, j] != Xf[:, j])]
    assert set(changed) == set(mutated)
    cleared = revert_cleared(score, Xf, Yf, thr, changed)
    assert cleared.all()
    # reverting nothing clears nothing: the mutated rows are still false alarms
    assert not revert_cleared(score, Xf, Yf, thr, []).any()


def test_false_alarm_definition_and_unattainable_threshold():
    clean = np.array([0.0, 1.0, 2.0])
    mut = np.array([1.5, 0.5, 3.0])          # row 0: clean at most 1.0 and mutated above it; the others are not
    assert false_alarms(clean, mut, 1.0).tolist() == [True, False, False]
    assert not false_alarms(clean, mut, float("inf")).any()


def test_subset_score_ignores_dropped_columns():
    rng = np.random.default_rng(2)
    d = 10
    keep = np.array([0, 3, 4, 8])
    w = rng.normal(size=d)
    fn = lambda Z: np.asarray(Z, dtype=float)[:, :len(keep)] @ w[:len(keep)]       # model over the kept columns only
    score = subset_score(fn, keep)
    Z = rng.normal(size=(50, d))
    base = score(Z)
    dropped = np.setdiff1d(np.arange(d), keep)
    Z2 = Z.copy()
    Z2[:, dropped] = rng.normal(size=(50, len(dropped))) * 100.0
    assert np.allclose(score(Z2), base)
    Z3 = Z.copy()
    Z3[:, keep[0]] += 1.0
    assert not np.allclose(score(Z3), base)
