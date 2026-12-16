"""T2: MONO / INVARIANT / NONMONO sets and the violation rate (docs/design_revision.md B1)."""

from pathlib import Path

import numpy as np
import pytest

from idsbench.pcap import monotone as M
from idsbench.pcap.extract import FEATURES

CACHE = Path("data/pcap/cache/tuesday.npz")


def test_sets_are_disjoint_and_cover_the_features():
    assert set(M.MONO).isdisjoint(M.INVARIANT)
    assert set(M.MONO_PRIME) <= set(M.MONO)
    mono = set(M.mono_index(FEATURES).tolist())
    inv = set(M.invariant_index(FEATURES).tolist())
    non = set(M.nonmono_index(FEATURES).tolist())
    assert mono.isdisjoint(inv) and mono.isdisjoint(non) and inv.isdisjoint(non)
    assert mono | inv | non == set(range(len(FEATURES)))
    assert len(mono) == 15 and len(inv) == 15 and len(non) == len(FEATURES) - 30


def test_abbasi_spec_is_plus_one_on_mono_only():
    spec = M.abbasi_spec(list(FEATURES))
    assert set(np.unique(spec).tolist()) == {0, 1}
    assert spec.sum() == len(M.MONO)
    assert spec[FEATURES.index("Flow Duration")] == 1
    assert spec[FEATURES.index("SYN Flag Count")] == 0


def test_violation_rate_counts_decreases_only():
    X = np.ones((10, len(FEATURES))) * 5.0
    Y = X.copy()
    idx = M.mono_index(FEATURES)
    assert M.violation_rate(X, Y, idx) == 0.0
    Y[:4, idx[0]] -= 1.0
    assert M.violation_rate(X, Y, idx) == pytest.approx(0.4)
    Y = X.copy()
    Y[:, FEATURES.index("Total Backward Packets")] -= 3.0   # not a MONO column: no violation
    assert M.violation_rate(X, Y, idx) == 0.0


@pytest.mark.skipif(not CACHE.exists(), reason="packet cache not present")
def test_g1_and_g2_never_decrease_a_mono_feature():
    """Certificate check: zero violations under G1 and G2 over cached rows and all 21 budgets (T2)."""
    from idsbench.econ.mutation import apply_group, build_group_index
    from idsbench.pcap.build import load_cache
    from idsbench.robust.defenders import fixed_budget_mutate
    from idsbench.robust.gen2 import BUDGETS, G2

    X = load_cache(("tuesday",))["X"]
    rng = np.random.default_rng(0)
    X0 = X[np.sort(rng.choice(len(X), size=200, replace=False))]
    gi = build_group_index(FEATURES)
    g2 = G2(FEATURES)
    mono = M.mono_index(FEATURES)
    for ap in (lambda Z, g, lv: apply_group(Z, gi, g, lv), g2.apply):
        for groups, mult in BUDGETS:
            Y = fixed_budget_mutate(ap, X0, groups, mult)
            assert M.violation_rate(X0, Y, mono) == 0.0
