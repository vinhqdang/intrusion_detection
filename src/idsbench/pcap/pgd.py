"""Constraint-projected PGD for the adversarial-training baselines B2 (docs/design_revision.md B2).

Attack space: the controllable primitive columns of the G1 group index, multiplicative and increase-only: x' = x exp(d)
with d in [0, log m] (so x' in [x, m x]; a zero value stays zero). After each step ``project`` applies, in order:
  1. freeze every non-controllable column to its original value;
  2. clip to the box [x, m x];
  3. cap the length columns at 1500 (never below the original value);
  4. round packet counts up to integers (never above floor(m x));
  5. recompute the dependent features with ``consistency``.

``consistency(X0, X)`` recomputes the rates (flow/fwd/bwd packets per second, flow bytes per second), Fwd Packet Length
Mean, Avg Fwd Segment Size, Fwd IAT Mean, and Packet Length Mean and Average Packet Size (delta form relative to X0,
as in ``econ.mutation``).

``mlp_pgd_at`` trains the MLP with on-the-fly adversarial training: in each batch, every attack row is replaced by its
PGD version with probability 0.5. It reuses ``models.fit_neural`` through its ``batch_hook`` argument.
"""

from __future__ import annotations

import math

import numpy as np

from ..econ.mutation import build_group_index
from .extract import FEATURES

LEN_CAP = 1500.0
_GI = None


def group_index():
    global _GI
    if _GI is None:
        _GI = build_group_index(FEATURES)
    return _GI


def consistency(X0: np.ndarray, X: np.ndarray, gi=None) -> np.ndarray:
    """Recompute the dependent features of X from the primitives of X, with X0 as the reference for the delta forms."""
    gi = gi or group_index()
    X0 = np.asarray(X0, dtype=float)
    Y = np.array(X, dtype=float, copy=True)
    dc = gi.col("flow duration")
    tf, tb = gi.col("total fwd packets"), gi.col("total backward packets")
    bf, bb = gi.col("total length of fwd packets"), gi.col("total length of bwd packets")
    if dc is not None and tf is not None and tb is not None:
        dur = Y[:, dc] / 1e6
        pos = dur > 0
        for name, num in (("flow packets/s", Y[:, tf] + Y[:, tb]), ("fwd packets/s", Y[:, tf]),
                          ("bwd packets/s", Y[:, tb])):
            c = gi.col(name)
            if c is not None:
                Y[pos, c] = num[pos] / dur[pos]
        if bf is not None and bb is not None and gi.col("flow bytes/s") is not None:
            Y[pos, gi.col("flow bytes/s")] = (Y[:, bf] + Y[:, bb])[pos] / dur[pos]
    if tf is not None and bf is not None:
        ok = Y[:, tf] > 0
        mean = np.where(ok, Y[:, bf] / np.where(ok, Y[:, tf], 1.0), 0.0)
        for name in ("fwd packet length mean", "avg fwd segment size"):
            c = gi.col(name)
            if c is not None:
                Y[ok, c] = mean[ok]
    fi_tot, fi_mean = gi.col("fwd iat total"), gi.col("fwd iat mean")
    if tf is not None and fi_tot is not None and fi_mean is not None:
        ok = Y[:, tf] >= 2
        Y[ok, fi_mean] = Y[ok, fi_tot] / (Y[ok, tf] - 1.0)
    if None not in (tf, tb, bf, bb):
        n_old = X0[:, tf] + X0[:, tb]
        n_new = Y[:, tf] + Y[:, tb]
        b_old = X0[:, bf] + X0[:, bb]
        b_new = Y[:, bf] + Y[:, bb]
        ok = (n_old > 0) & (n_new > 0)
        d = np.zeros(len(Y))
        d[ok] = b_new[ok] / n_new[ok] - b_old[ok] / n_old[ok]
        for name in ("packet length mean", "average packet size"):
            c = gi.col(name)
            if c is not None:
                Y[:, c] = X0[:, c] + d
    return Y


def _length_cols(gi):
    """Primitive length columns, capped at LEN_CAP. The mean of the forward lengths is derived (see consistency)
    and is not capped here."""
    return gi.idx(["fwd packet length max", "fwd packet length min", "max packet length", "min packet length",
                   "bwd packet length max", "bwd packet length min"])


def project(X0: np.ndarray, X: np.ndarray, m: float, gi=None) -> np.ndarray:
    """Projection onto the constraint set of the B2 attack (steps 1 to 5 of the module docstring)."""
    gi = gi or group_index()
    X0 = np.asarray(X0, dtype=float)
    Y = np.array(X, dtype=float, copy=True)
    ctrl = gi.controllable_idx()
    frozen = np.setdiff1d(np.arange(Y.shape[1]), ctrl)
    Y[:, frozen] = X0[:, frozen]
    upper = np.where(X0 > 0, X0 * m, X0)
    Y[:, ctrl] = np.clip(Y[:, ctrl], X0[:, ctrl], upper[:, ctrl])
    lc = np.intersect1d(_length_cols(gi), ctrl)
    if len(lc):
        cap = np.maximum(LEN_CAP, X0[:, lc])
        Y[:, lc] = np.maximum(np.minimum(Y[:, lc], cap), X0[:, lc])
    pk = np.intersect1d(gi.packets, ctrl)
    if len(pk):
        Y[:, pk] = np.clip(np.ceil(Y[:, pk] - 1e-9), X0[:, pk], np.maximum(np.floor(upper[:, pk] + 1e-9), X0[:, pk]))
    return consistency(X0, Y, gi)


def _torch_signed_log(x):
    import torch

    return torch.sign(x) * torch.log1p(torch.abs(x))


def pgd_attack(net, std, X: np.ndarray, ctrl_idx=None, m: float = 5.0, steps: int = 10,
               step: float | None = None, rand_start: bool = True, seed: int = 0, gi=None) -> np.ndarray:
    """Constraint-projected PGD that minimises the MLP logit (evasion of an attack flow).

    net: torch MLP on standardised signed-log inputs; std: ``models._Standard`` (mu, sd). Every iterate is a projected
    point (``project``). The step is multiplicative: x <- x exp(-step sign(dS/dx)) on the free columns, which is a
    signed step in log space (x' = x exp(d), d in [0, log m]). The projected iterate with the lowest score is returned
    per row.
    """
    import torch

    gi = gi or group_index()
    step = math.log(m) / 4 if step is None else step
    X0 = np.asarray(X, dtype=float)
    ctrl = gi.controllable_idx() if ctrl_idx is None else np.asarray(ctrl_idx)
    mask = np.zeros(X0.shape[1], dtype=bool)
    mask[ctrl] = True
    free = mask[None, :] & (X0 > 0)
    rng = np.random.default_rng([seed, 2025])
    hi = math.log(m)
    d0 = rng.uniform(0.0, hi, size=X0.shape) if rand_start else np.zeros(X0.shape)
    cur = project(X0, X0 * np.exp(np.where(free, d0, 0.0)), m, gi)
    best = cur.copy()
    best_s = np.full(len(X0), np.inf)
    mu = torch.tensor(np.asarray(std.mu), dtype=torch.float32)
    sd = torch.tensor(np.asarray(std.sd), dtype=torch.float32)
    free_t = torch.tensor(free, dtype=torch.float32)
    net.eval()
    for _ in range(steps + 1):
        xt = torch.tensor(cur, dtype=torch.float32, requires_grad=True)
        s = net((_torch_signed_log(xt) - mu) / sd)
        g, = torch.autograd.grad(s.sum(), xt)
        sv = s.detach().numpy().astype(float)
        better = sv < best_s
        best_s = np.where(better, sv, best_s)
        best[better] = cur[better]
        if _ == steps:
            break
        sign = torch.sign(g) * free_t
        nxt = cur * np.exp(-step * sign.numpy().astype(float))
        cur = project(X0, nxt, m, gi)
    return best


def fit_mlp_pgd_at(X, y, seed: int, log=None, m: float = 5.0, steps: int = 10, p: float = 0.5):
    """MLP with on-the-fly PGD adversarial training (mlp_pgd_at): each attack row of a batch is replaced by its PGD
    version with probability p. Returns the score function of ``models.fit``."""
    from . import models

    X = np.asarray(X, dtype=float)
    y = np.asarray(y)
    gi = group_index()
    rng_hook = np.random.default_rng([seed, 4242])
    box = {}

    def hook(b, net, std):
        rows = np.asarray(b)
        raw = X[rows]
        att = (y[rows] == 1) & (rng_hook.uniform(size=len(rows)) < p)
        if not att.any():
            return None
        adv = pgd_attack(net, std, raw[att], m=m, steps=steps, seed=seed, gi=gi)
        Z = std(raw)
        Z[att] = std(adv)
        return Z

    return models.fit_neural("mlp", X, y, seed, log, batch_hook=hook)
