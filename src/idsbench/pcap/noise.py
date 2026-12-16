"""Random-noise augmentation for the ROBUSTIDS baseline B3 (docs/design_revision.md B3).

``noise_mutate(X, rng, regime)`` returns increase-only mutated copies with the dependent features recomputed by
``pgd.consistency``.

  regime "realizable" (sensitivity analysis): only Flow Duration, Total Fwd Packets and Total Length of Fwd Packets
      grow, each by a multiplier drawn from U(1, 1.2).
  regime "budget" (primary, budget-matched): every controllable primitive grows by U(1, m), with m drawn per row from
      {1.5, 2, 5}. Each primitive draws its own factor.

Packet counts are rounded up to integers, as in the PGD projection.
"""

from __future__ import annotations

import numpy as np

from .pgd import consistency, group_index

BUDGET_MULTIPLIERS = (1.5, 2.0, 5.0)
REALIZABLE_COLS = ("flow duration", "total fwd packets", "total length of fwd packets")
REALIZABLE_MAX = 1.2


def noise_mutate(X, rng: np.random.Generator, regime: str = "budget", gi=None) -> np.ndarray:
    gi = gi or group_index()
    X0 = np.asarray(X, dtype=float)
    Y = np.array(X0, copy=True)
    n = len(X0)
    if regime == "realizable":
        cols = [gi.col(c) for c in REALIZABLE_COLS]
        mult = rng.uniform(1.0, REALIZABLE_MAX, size=(n, len(cols)))
        Y[:, cols] = X0[:, cols] * mult
    elif regime == "budget":
        ctrl = gi.controllable_idx()
        m = rng.choice(np.asarray(BUDGET_MULTIPLIERS), size=n)
        mult = 1.0 + rng.uniform(size=(n, len(ctrl))) * (m[:, None] - 1.0)
        Y[:, ctrl] = X0[:, ctrl] * mult
        pk = np.intersect1d(gi.packets, ctrl)
        Y[:, pk] = np.ceil(Y[:, pk] - 1e-9)
    else:
        raise ValueError(regime)
    return consistency(X0, Y, gi)
