"""B5, HAD-style manipulable-feature contrastive defence, xgb only (docs/design_revision.md section B5).

Fold-free: it uses the training rows of the seed and budget-matched noise (``noise.noise_mutate``), no generator of
G1, G2 or P. The paper's hierarchical architecture and its own EP definition were not read (deviation 19 in
docs/baselines_2026.md); the mlp variant (mlp_had) is not implemented.

  EP_j       variance over EP_ROWS training rows of the log-change of feature j under budget-matched noise.
  high-EP    the non-invariant features whose EP is above the median of the non-invariant EPs.
  surrogate  for each family, N_SURROGATE_PER_FAMILY malicious training flows whose high-EP columns are replaced by
             their noise-mutated values (all other columns unchanged).
  model      xgb with multi:softprob over three classes (benign 0, malicious 1, surrogate 2), the study's base
             hyperparameters. Score = logit(1 - P(benign)) = log(1 - p0) - log(p0).
"""

from __future__ import annotations

import numpy as np

from idsbench.feasibility.common import BENIGN, xgb_binary

from .extract import FEATURES
from .monotone import invariant_index
from .noise import noise_mutate

EP_ROWS = 5000
N_SURROGATE_PER_FAMILY = 2000
N_CLASSES = 3
_TAG = 5757


def log_change(X0: np.ndarray, Y: np.ndarray) -> np.ndarray:
    """Log-change of every feature, sign-aware and finite at zero: log(|y| + 1) - log(|x| + 1)."""
    return np.log1p(np.abs(Y)) - np.log1p(np.abs(X0))


def evasion_potential(X, rows, seed: int, regime: str = "budget") -> np.ndarray:
    """EP_j: variance of the log-change of feature j under budget-matched noise, on the given rows."""
    rng = np.random.default_rng([seed, _TAG, 1])
    X0 = np.asarray(X[rows], dtype=float)
    Y = noise_mutate(X0, rng, regime)
    return log_change(X0, Y).var(axis=0)


def high_ep_mask(ep: np.ndarray, invariant_cols, n_features: int) -> np.ndarray:
    """High-EP columns: non-invariant features with EP above the median of the non-invariant EPs."""
    nonin = np.setdiff1d(np.arange(n_features), np.asarray(invariant_cols, dtype=int))
    high = np.zeros(n_features, dtype=bool)
    if len(nonin):
        high[nonin] = ep[nonin] > np.median(ep[nonin])
    return high


def surrogate_rows(X, sets, fams, seed: int, high: np.ndarray, n_max: int = N_SURROGATE_PER_FAMILY) -> np.ndarray:
    """Malicious training flows of each family with their high-EP columns replaced by noise-mutated values."""
    rng = np.random.default_rng([seed, _TAG, 2])
    out = []
    for f in fams:
        tr = sets[f]["train"]
        take = np.sort(rng.choice(tr, size=min(n_max, len(tr)), replace=False))
        A = np.asarray(X[take], dtype=float)
        M = noise_mutate(A, rng, "budget")
        Z = A.copy()
        Z[:, high] = M[:, high]
        out.append(Z)
    return np.vstack(out) if out else np.empty((0, X.shape[1]))


def fit_had(X, y, sets, fams, seed: int, features=FEATURES):
    """Fit xgb_had on the training rows of the seed. Returns (score function, info dict, high-EP mask)."""
    n_features = X.shape[1]
    invariant_cols = invariant_index(features)
    ben_tr = sets[BENIGN]["train"]
    atk_idx = np.concatenate([sets[f]["train"] for f in fams]) if fams else np.empty(0, dtype=int)
    idx = np.concatenate([ben_tr, atk_idx]).astype(int)
    rng = np.random.default_rng([seed, _TAG, 3])
    ep_rows = np.sort(rng.choice(idx, size=min(EP_ROWS, len(idx)), replace=False))
    ep = evasion_potential(X, ep_rows, seed)
    high = high_ep_mask(ep, invariant_cols, n_features)
    Xs = surrogate_rows(X, sets, fams, seed, high)
    Xt = np.vstack([X[idx], Xs])
    yt = np.concatenate([(y[idx] > 0).astype(int), np.full(len(Xs), 2, dtype=int)])
    m = xgb_binary(seed, objective="multi:softprob", num_class=N_CLASSES, eval_metric="mlogloss").fit(Xt, yt)

    def score(Z, m=m):
        P = np.asarray(m.predict_proba(np.asarray(Z, dtype=float)), dtype=np.float64)
        p0 = np.clip(P[:, 0], 1e-12, 1.0 - 1e-12)
        return np.log1p(-p0) - np.log(p0)

    info = {"n_surrogate": int(len(Xs)), "n_high_ep": int(high.sum()), "n_train": int(len(Xt))}
    return score, info, high
