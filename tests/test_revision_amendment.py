"""Amendment tests (docs/baselines_2026.md deviations 17 to 28): H3 and H4 statistics, HA2 grouping, unattainable
thresholds, the mix split, B4 per-fold PS, B5 construction and the run-directory guard."""

import numpy as np
import pandas as pd
import pytest

from idsbench.feasibility.common import BENIGN
from idsbench.pcap import had, heldout, mosaic, report_rev, revision
from idsbench.pcap.baselines2026 import ps_drop_columns, ps_fold, ps_share
from idsbench.pcap.extract import FEATURES
from idsbench.robust.evaluate import budget_label
from idsbench.robust.gen2 import BUDGETS


# ---------------------------------------------------------------- deviation 22: unattainable thresholds
def test_uap_eval_gives_nan_for_an_unattainable_threshold_not_zero():
    class Ap:
        def __call__(self, X, group, level):
            return np.asarray(X, dtype=float) * 1.0

    X = np.random.default_rng(0).uniform(size=(40, len(FEATURES)))
    sets = {"fam": {"test": np.arange(40)}}
    vectors = {("fam", budget_label(g, m)): {} for g, m in BUDGETS}
    rows = heldout.uap_eval(Ap(), vectors, X, sets, ["fam"], 10, 0,
                            {"d": lambda Z: np.zeros(len(Z))},
                            {"d": {"plateau": float("inf"), "mut": 0.5}})
    plateau = [r for r in rows if r["mode"] == "plateau"]
    mut = [r for r in rows if r["mode"] == "mut"]
    assert plateau and all(np.isnan(r["recall_uap"]) for r in plateau)
    assert mut and all(r["recall_uap"] == 0.0 for r in mut)


# ---------------------------------------------------------------- deviation 23: the mix split
def test_mix_split_gives_each_generator_half_of_every_family():
    fam = np.array(["A"] * 6 + ["B"] * 4 + ["C"] * 5, dtype=object)
    parts = mosaic.mix_split(fam, ["G1", "G2"], seed=3)
    assert sorted(np.concatenate(parts).tolist()) == list(range(len(fam)))      # a partition of the flows
    for f in ("A", "B", "C"):
        n = [int(np.sum(fam[p] == f)) for p in parts]
        assert abs(n[0] - n[1]) <= 1 and sum(n) == int(np.sum(fam == f))


def test_mix_split_is_seeded():
    fam = np.array(["A"] * 20, dtype=object)
    a = mosaic.mix_split(fam, ["G1", "G2"], seed=1)
    b = mosaic.mix_split(fam, ["G1", "G2"], seed=1)
    c = mosaic.mix_split(fam, ["G1", "G2"], seed=2)
    assert all(np.array_equal(x, y) for x, y in zip(a, b))
    assert not all(np.array_equal(x, y) for x, y in zip(a, c))


# ---------------------------------------------------------------- deviation 20: B4 per fold
def test_ps_fold_uses_only_the_generators_of_the_fold():
    shares = {"G1": np.array([1.0, 0.0]), "G2": np.array([0.0, 1.0]), "P": np.array([0.5, 0.5])}
    np.testing.assert_allclose(ps_fold(shares, ("G1", "P")), [0.75, 0.25])
    np.testing.assert_allclose(ps_fold(shares, ("G1", "G2")), [0.5, 0.5])
    np.testing.assert_allclose(ps_fold(shares, ("G2", "P")), [0.25, 0.75])


def test_ps_share_is_the_changed_share_and_resets_the_generator():
    calls = {"reset": 0}

    class Ap:
        def reset(self):
            calls["reset"] += 1

        def __call__(self, X, group, level):
            Y = np.array(X, dtype=float)
            Y[: len(Y) // 2, 0] *= 2.0            # half of the rows change feature 0 under every budget
            return Y

    X = np.ones((10, 3))
    s = ps_share(Ap(), X)
    assert s.shape == (3,) and s[0] == pytest.approx(0.5) and s[1] == 0.0
    assert calls["reset"] > 0


def test_ps_drop_columns_are_above_the_median():
    ps = np.array([0.0, 0.2, 0.4, 0.6, 0.8])
    assert ps_drop_columns(ps).tolist() == [3, 4]


# ---------------------------------------------------------------- deviation 19: B5 construction
def test_high_ep_mask_is_above_the_median_of_the_non_invariant_features():
    ep = np.array([0.1, 0.9, 0.5, 0.7, 0.3, 0.2])
    invariant = np.array([0])                      # feature 0 is invariant and never selected
    high = had.high_ep_mask(ep, invariant, 6)
    nonin = [1, 2, 3, 4, 5]
    med = np.median(ep[nonin])                     # 0.3
    assert not high[0]
    assert high.tolist() == [False] + [bool(ep[j] > med) for j in range(1, 6)]


def test_log_change_is_finite_at_zero_and_zero_without_change():
    X0 = np.array([[0.0, 2.0]])
    assert np.all(np.isfinite(had.log_change(X0, X0 * 3)))
    assert np.allclose(had.log_change(X0, X0), 0.0)


def test_fit_had_trains_a_three_class_model_on_the_surrogate_class():
    rng = np.random.default_rng(0)
    n, d = 900, len(FEATURES)
    X = rng.uniform(0.5, 2.0, size=(n, d))
    y = np.zeros(n, dtype=int)
    y[n // 2:] = 1
    idx_b = np.arange(0, n // 2)
    idx_a = np.arange(n // 2, n)
    sets = {BENIGN: {"train": idx_b}, "fam": {"train": idx_a}}
    score, info, high = had.fit_had(X, y, sets, ["fam"], seed=0, features=FEATURES)
    s = score(X[:50])
    assert s.shape == (50,) and np.all(np.isfinite(s))
    assert info["n_surrogate"] == len(idx_a)
    assert high.shape == (d,)


# ---------------------------------------------------------------- deviations 21 and 17: H3 and H4
def _mutben(rows):
    return pd.DataFrame(rows)


def test_h3_ratio_of_mean_fprs_and_zero_base_is_reported_not_floored():
    rows = []
    for seed in (0, 1):
        for g in ("G1", "G2", "P", "P2"):
            for mode in ("random", "fixed"):
                r = {"seed": seed, "generator": g, "mode_budget": mode}
                for t in ("G1G2", "G1P", "G2P"):
                    r[f"fpr_MOSAIC_{t}|mut|0.001"] = 0.002
                r["fpr_xgb|plateau|0.001"] = 0.001 if seed == 0 else 0.0
                rows.append(r)
    rows.append({"seed": 0, "generator": "none", "mode_budget": "clean"})
    h3 = report_rev.h3_table(_mutben(rows))
    assert len(h3) == 2
    s0 = h3[h3["seed"] == 0].iloc[0]
    assert s0["ratio"] == pytest.approx(2.0)
    s1 = h3[h3["seed"] == 1].iloc[0]
    assert bool(s1["zero_base"]) and np.isnan(s1["ratio"])


def test_h4_raises_on_an_empty_arm_and_reads_the_HA2_rows():
    e4_rows = []
    rng = np.random.default_rng(0)
    e4 = pd.DataFrame(e4_rows, columns=["seed", "model", "mode", "generator", "family", "attacker", "fpr",
                                        "recall_after"])
    uap = pd.DataFrame({"seed": [0] * 4, "model": ["MOSAIC_all"] * 4, "mode": ["mut"] * 4, "generator": ["P2"] * 4,
                        "family": ["A", "A", "B", "B"], "recall_uap": [0.9, 0.8, 0.7, 0.6]})
    wcr = report_rev.wcr_long(e4, uap)
    ha2 = wcr[(wcr["attacker"] == "HA2")]
    assert len(ha2) == 1 and ha2["gen"].iloc[0] == "P2"          # HA2 rows carry their generator, not NaN
    assert ha2["wcr"].iloc[0] == pytest.approx(0.5 * (0.8 + 0.6))
    with pytest.raises(RuntimeError, match="H4 arm P2 is empty"):
        report_rev.h4_arms(wcr)


def test_unattainable_threshold_propagates_nan_into_the_wcr():
    e4 = pd.DataFrame({"seed": [0, 0], "model": ["d", "d"], "mode": ["plateau", "plateau"], "generator": ["G1", "G1"],
                       "family": ["A", "A"], "attacker": ["greedy", "greedy"], "fpr": [1e-3, 1e-3],
                       "recall_after": [float("nan"), 0.4]})
    w = report_rev.wcr_long(e4, pd.DataFrame())
    assert np.isnan(w["wcr"].iloc[0])


def test_e1_excludes_a_seed_with_any_nan_fold_and_counts_it():
    wcr = pd.DataFrame([
        {"seed": 0, "model": "B1", "mode": "plateau", "gen": g, "attacker": "all", "wcr": v}
        for g, v in (("P", 0.2), ("G2", 0.4), ("G1", 0.6))] + [
        {"seed": 1, "model": "B1", "mode": "plateau", "gen": g, "attacker": "all", "wcr": v}
        for g, v in (("P", 0.2), ("G2", float("nan")), ("G1", 0.6))])
    e1, _, excluded = report_rev.e1_by_seed(wcr, "free", "B1", "plateau")
    assert excluded == 1 and e1.index.tolist() == [0] and e1.iloc[0] == pytest.approx(0.4)


# ---------------------------------------------------------------- deviation 27: run-directory guard
def test_existing_results_are_refused_without_overwrite(tmp_path):
    d = tmp_path / "run"
    d.mkdir()
    (d / "e4.csv").write_text("a\n1\n")
    with pytest.raises(SystemExit, match="--overwrite"):
        revision.check_outdir(d, overwrite=False)
    revision.check_outdir(d, overwrite=True)
    assert not (d / "e4.csv").exists()


def test_empty_directory_is_accepted(tmp_path):
    d = tmp_path / "new"
    revision.check_outdir(d, overwrite=False)          # does not exist yet
    d.mkdir()
    revision.check_outdir(d, overwrite=False)          # exists and is empty


def test_out_dir_must_lie_under_results_revision():
    with pytest.raises(SystemExit):
        revision.out_dir("pcap2017", "xgb", "full", False, out="/tmp/elsewhere")
