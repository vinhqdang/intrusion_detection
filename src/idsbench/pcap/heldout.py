"""Held-out attacker HA2: a FlowUAP-style universal perturbation per family (docs/prereg_revision.md section 2).

The attacker makes no query to any defender. For each generator (P and P2), family f and budget b:
  1. candidate vectors: one level per group of b, from linspace(1, m, 4), at most 4^3 = 64 vectors;
  2. selection on 300 training flows of f: minimise the surrogate's recall at the surrogate's own FPR 1e-3 threshold
     (plateau rule, benign calibration rows of the surrogate); ties are broken by mean surrogate score;
  3. evaluation: the chosen vector is applied, unchanged, to the sampled test flows of f and every defender is scored.
Worst-case recall of a defender is the minimum over the 21 budgets.

The surrogate is an xgb with seed + 1000, trained on a random 50% of the training rows of the seed.
"""

from __future__ import annotations

import itertools
import zlib

import numpy as np

from idsbench.econ.mutation import GROUPS
from idsbench.feasibility.common import BENIGN, xgb_binary, xgb_margin
from idsbench.robust.evaluate import budget_label, plateau_threshold
from idsbench.robust.gen2 import BUDGETS

N_SEARCH_FLOWS = 300
LEVELS = 4                      # linspace(1, m, 4)
SURROGATE_SEED_OFFSET = 1000


def surrogate(X, y, sets, fams, seed: int):
    """xgb on a random 50% of the training rows; returns (score function, its benign calibration scores)."""
    ben_tr = sets[BENIGN]["train"]
    idx = np.concatenate([ben_tr] + [sets[f]["train"] for f in fams])
    rng = np.random.default_rng([seed, 1001])
    sub = rng.choice(idx, size=len(idx) // 2, replace=False)
    m = xgb_binary(seed + SURROGATE_SEED_OFFSET).fit(X[sub], y[sub])
    f = lambda Z, m=m: xgb_margin(m, Z)
    thr, ok, _, _ = plateau_threshold(f(X[sets[BENIGN]["cal"]]), 1e-3)
    if not ok:
        raise RuntimeError("surrogate FPR 1e-3 not attainable")
    return f, thr


def candidate_vectors(groups, m: float):
    """All level assignments of the groups of one budget (linspace(1, m, LEVELS) per group)."""
    levels = np.linspace(1.0, m, LEVELS)
    return [dict(zip(groups, combo)) for combo in itertools.product(levels, repeat=len(groups))]


def apply_vector(apply, X, vec: dict) -> np.ndarray:
    """Groups in the canonical order (count, length, timing as in the budgets), each at its own level."""
    Y = np.asarray(X, dtype=float)
    for g in GROUPS:
        if g in vec:
            Y = apply(Y, g, float(vec[g]))
    return Y


def uap_search(apply, sur_fn, sur_thr: float, X, sets, fams, seed: int, m: float = 5.0):
    """Chosen vector per (family, budget label) for one generator. Returns {(f, label): vec dict}."""
    out = {}
    rng = np.random.default_rng([seed, 1212])
    for f in fams:
        tr = sets[f]["train"]
        take = np.sort(rng.choice(tr, size=min(N_SEARCH_FLOWS, len(tr)), replace=False))
        Xs = X[take]
        for groups, mult in BUDGETS:
            label = budget_label(groups, mult)
            best = None
            for vec in candidate_vectors(groups, mult):
                Y = apply_vector(apply, Xs, vec)
                s = sur_fn(Y)
                rec = float(np.mean(s > sur_thr))
                key = (rec, float(np.mean(s)))
                if best is None or key < best[0]:
                    best = (key, vec)
            out[(f, label)] = best[1]
    return out


def uap_eval(apply, vectors: dict, X, sets, fams, n_flows: int, seed: int, score_fns: dict, thresholds: dict,
             budgets=BUDGETS) -> list[dict]:
    """Recall of every defender under the universal vectors, one row per (defender, threshold mode, family, budget).

    ``score_fns``: defender -> score function; ``thresholds``: defender -> {mode: threshold}. A threshold that is not
    finite (not attainable) gives a NaN recall, so it is never read as zero (deviation 22).
    """
    rows = []
    for f in fams:
        ft = sets[f]["test"]
        rng = np.random.default_rng([seed, 1313, zlib.crc32(f.encode()) & 0xFFFF_FFFF])
        idx = np.sort(rng.choice(ft, size=min(n_flows, len(ft)), replace=False))
        for groups, mult in budgets:
            label = budget_label(groups, mult)
            vec = vectors[(f, label)]
            Y = apply_vector(apply, X[idx], vec)
            for name, fn in score_fns.items():
                s = fn(Y)
                for mode, t in thresholds[name].items():
                    rec = float(np.mean(s > t)) if np.isfinite(t) else float("nan")
                    rows.append({"seed": seed, "model": name, "mode": mode, "family": f, "budget": label,
                                 "n_flows": len(idx), "recall_uap": rec,
                                 "levels": ";".join(f"{g}={vec[g]:.4g}" for g in GROUPS if g in vec)})
    return rows
