"""Action-monotone feature sets for the monotone certified GBDT (B1) and for MOSAIC (docs/design_revision.md B1).

Every feature belongs to one of three sets, by the action it responds to under the packet-level generator P:

  MONO       non-decreasing under every increase-only action (delay, padding, insertion);
  INVARIANT  unchanged by every action (server sizes and counts, window sizes, SYN/FIN/RST counts);
  NONMONO    every other client-dependent feature (means, deviations, minima, rates, derived IAT, ...).

``MONO_PRIME`` is the reduced set used by a seed whose inner validation shows that constraining MONO costs more than
0.10 macro clean recall at FPR 1e-3 (docs/prereg_revision.md, fallback rule).

Features that fail the test (a MONO feature decreasing under a generator) move to NONMONO. Moves are listed in
``MOVED`` and in docs/baselines_2026.md; the test in tests/test_revision_monotone.py checks the sets on G1 and G2.
"""

from __future__ import annotations

import numpy as np

MONO = (
    "Flow Duration", "Total Fwd Packets", "Total Length of Fwd Packets", "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Fwd Packet Length Max", "Max Packet Length", "Fwd IAT Total", "Fwd Header Length", "act_data_pkt_fwd",
    "ACK Flag Count", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Max", "Bwd IAT Min",
)
INVARIANT = (
    "Total Backward Packets", "Total Length of Bwd Packets", "Bwd Packet Length Max", "Bwd Packet Length Min",
    "Bwd Packet Length Mean", "Bwd Packet Length Std", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Bwd Header Length", "Init_Win_bytes_forward", "Init_Win_bytes_backward", "min_seg_size_forward",
    "SYN Flag Count", "FIN Flag Count", "RST Flag Count",
)
MONO_PRIME = (
    "Total Fwd Packets", "Total Length of Fwd Packets", "Subflow Fwd Packets", "Subflow Fwd Bytes",
    "Fwd Header Length",
)
# features that failed the monotonicity test on G1 or G2 and were moved to NONMONO (filled by the T2 check)
MOVED: tuple = ()


def _mono_set(features, names):
    missing = [n for n in names if n not in features]
    if missing:
        raise KeyError(f"not in the feature list: {missing}")
    return [features.index(n) for n in names]


def mono_index(features, names=None, exclude=()) -> np.ndarray:
    """Column indices of the MONO set (or of ``names``), minus the names in ``exclude``."""
    names = MONO if names is None else names
    keep = [n for n in names if n not in set(exclude) and n not in MOVED]
    return np.array(sorted(_mono_set(list(features), keep)), dtype=int)


def invariant_index(features) -> np.ndarray:
    return np.array(sorted(_mono_set(list(features), INVARIANT)), dtype=int)


def nonmono_index(features) -> np.ndarray:
    used = set(MONO) | set(INVARIANT) | set(MOVED)
    names = [f for f in features if f not in used or f in MOVED]
    return np.array([list(features).index(n) for n in names], dtype=int)


def abbasi_spec(features, names=None, exclude=()) -> np.ndarray:
    """Constraint vector over ``features``: +1 on the MONO set (kept as MONO ∪ INVARIANT by the paper's spec, with
    INVARIANT at 0 because no action moves it), 0 elsewhere. ``names`` replaces MONO (for MONO′)."""
    c = np.zeros(len(features), dtype=int)
    c[mono_index(features, names=names, exclude=exclude)] = 1
    return c


def violation_rate(X, Y, mono_idx, tol: float = 1e-9) -> float:
    """Share of mutated states Y (of original states X) in which some MONO feature decreased.

    The comparison is ``Y < X - tol * max(|X|, 1)``, so float round-off never counts as a decrease.
    """
    X = np.asarray(X, dtype=float)
    Y = np.asarray(Y, dtype=float)
    idx = np.asarray(mono_idx, dtype=int)
    if len(idx) == 0 or len(X) == 0:
        return 0.0
    x, y = X[:, idx], Y[:, idx]
    dec = y < x - tol * np.maximum(np.abs(x), 1.0)
    return float(np.mean(dec.any(axis=1)))


def per_feature_decrease(X, Y, mono_idx, features, tol: float = 1e-9) -> dict:
    """Share of states in which each MONO feature decreased (used to move features to NONMONO)."""
    X = np.asarray(X, dtype=float)
    Y = np.asarray(Y, dtype=float)
    out = {}
    for j in mono_idx:
        dec = Y[:, j] < X[:, j] - tol * np.maximum(np.abs(X[:, j]), 1.0)
        out[features[j]] = float(np.mean(dec))
    return out
