"""T6 and T7: MOSAIC calibration and selection, and the HA2 candidate search (docs/prereg_revision.md)."""

import numpy as np

from idsbench.pcap import heldout, mosaic
from idsbench.pcap.monotone import MONO, MONO_PRIME


def test_mutation_aware_threshold_is_the_max_of_the_order_statistics():
    rng = np.random.default_rng(0)
    clean = rng.normal(0, 1, 20000)
    pool = {"G1": rng.normal(0.5, 1, 20000), "P": rng.normal(1.0, 1, 20000)}
    t, ok = mosaic.mutation_aware_threshold(clean, pool, alpha=1e-3)
    assert ok
    t_clean, _, _, _ = mosaic.plateau_threshold(clean, 1e-3)
    t_p, _, _, _ = mosaic.plateau_threshold(pool["P"], 1e-3)
    assert t >= t_clean
    assert t == max(t_clean, mosaic.plateau_threshold(pool["G1"], 1e-3)[0], t_p)


def test_select_worst_picks_the_lowest_base_score_per_flow():
    cache = {"copies": {"G1": (np.array([[1.0], [2.0], [3.0]]), np.array([0.5, 0.9, 0.1])),
                        "P": (np.array([[10.0], [20.0], [30.0]]), np.array([0.2, 0.4, 0.8]))}}
    out = mosaic.select_worst(cache, ["G1", "P"])
    assert out.ravel().tolist() == [10.0, 20.0, 3.0]


def test_mono_sets_are_nested():
    assert set(MONO_PRIME) <= set(MONO)


def test_candidate_vectors_are_the_level_grid():
    vecs = heldout.candidate_vectors(("timing", "length", "count"), 5.0)
    assert len(vecs) == 64
    levels = {v for vec in vecs for v in vec.values()}
    assert np.allclose(sorted(levels), [1.0, 7 / 3, 11 / 3, 5.0])
    assert len(heldout.candidate_vectors(("timing",), 2.0)) == 4


def test_apply_vector_applies_each_group_once_in_canonical_order():
    calls = []

    def apply(Z, g, lv):
        calls.append((g, lv))
        return Z

    heldout.apply_vector(apply, np.zeros((2, 3)), {"count": 2.0, "timing": 1.5})
    assert calls == [("timing", 1.5), ("count", 2.0)]


def test_benign_copies_split_equally_over_the_training_generators():
    X = np.abs(np.random.default_rng(1).normal(5, 1, (300, 76)))
    sets = {"Benign": {"train": np.arange(300)}}

    def ident(Z, g, lv):
        return Z

    out = mosaic.benign_copies(X, sets, 0, ["G1", "G2", "P"],
                               {"G1": ident, "G2": ident, "P": ident}, 10, np.arange(300))
    assert len(out) == 10
