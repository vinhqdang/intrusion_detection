"""The F1 to F3 checks of the replication summary on a tiny synthetic table."""
import pandas as pd
import pytest

from idsbench.pcap import replication as RP

SEEDS = range(10)


def _frame(model, base, naive_fpr_seeds, f1_base, sym, symp, naive_above=None):
    """One family's headline rows (variant 'all') for 10 seeds. ``sym`` and ``symp`` are (worst_G1, worst_G2, worst_P)
    of adv_sym_G1G2 and adv_sym_P; ``naive_above`` is how many seeds the naive defender's P-mutated FPR exceeds base."""
    rows = []
    for s in SEEDS:
        base_fpr = 0.001
        naive_fpr = 0.002 if s < naive_above else 0.001
        rows.append({"seed": s, "model": base, "clean_recall": 0.9, "worst_P": f1_base, "worst_G1": 0.9,
                     "worst_G2": 0.9, "mutben_fpr_P": base_fpr})
        rows.append({"seed": s, "model": f"{model}_adv_naive_G1", "clean_recall": 0.9, "worst_P": 0.9,
                     "worst_G1": 0.9, "worst_G2": 0.9, "mutben_fpr_P": naive_fpr})
        rows.append({"seed": s, "model": f"{model}_adv_sym_G1G2", "clean_recall": 0.9, "worst_P": sym[2],
                     "worst_G1": sym[0], "worst_G2": sym[1], "mutben_fpr_P": base_fpr})
        rows.append({"seed": s, "model": f"{model}_adv_sym_P", "clean_recall": 0.9, "worst_P": symp[1],
                     "worst_G1": symp[0], "worst_G2": symp[0], "mutben_fpr_P": base_fpr})
    return pd.DataFrame(rows)


def _check(frame, model="lgbm", ds="pcap2017"):
    out = RP.checks({(ds, model): frame})
    assert len(out) == 1
    return out.iloc[0]


def test_all_three_checks_true_when_all_conditions_hold():
    h = _frame("lgbm", "lgbm", None, f1_base=0.2, sym=(0.9, 0.9, 0.5), symp=(0.3, 0.9), naive_above=10)
    r = _check(h)
    assert r.F1_collapse and r.F2_fingerprint and r.F3a_sym_G1G2 and r.F3b_symP and r.F3_specificity


def test_all_three_checks_false_when_none_holds():
    h = _frame("lgbm", "lgbm", None, f1_base=0.8, sym=(0.9, 0.9, 0.9), symp=(0.9, 0.9), naive_above=0)
    r = _check(h)
    assert not (r.F1_collapse or r.F2_fingerprint or r.F3a_sym_G1G2 or r.F3b_symP or r.F3_specificity)


def test_f1_is_strict_below_half_clean_recall():
    # worst P of exactly 0.5 x clean recall (0.45) is not a collapse
    assert not _check(_frame("lgbm", "lgbm", None, f1_base=0.45, sym=(0.9, 0.9, 0.9), symp=(0.9, 0.9),
                             naive_above=0)).F1_collapse
    assert _check(_frame("lgbm", "lgbm", None, f1_base=0.44, sym=(0.9, 0.9, 0.9), symp=(0.9, 0.9),
                         naive_above=0)).F1_collapse


def test_f2_needs_eight_of_ten_seeds():
    assert _check(_frame("lgbm", "lgbm", None, 0.8, (0.9, 0.9, 0.9), (0.9, 0.9), naive_above=8)).F2_fingerprint
    r = _check(_frame("lgbm", "lgbm", None, 0.8, (0.9, 0.9, 0.9), (0.9, 0.9), naive_above=7))
    assert not r.F2_fingerprint and r.naive_P_fpr_above_base_seeds == 7 and r.seeds_required_F2 == 8


def test_f3a_uses_the_smaller_of_the_two_group_recalls():
    # min(worst G1, worst G2) = 0.5, so 0.8 x 0.5 = 0.4: worst P 0.45 is not a specificity failure, 0.35 is
    assert not _check(_frame("lgbm", "lgbm", None, 0.8, (0.5, 0.9, 0.45), (0.9, 0.9), 0)).F3a_sym_G1G2
    assert _check(_frame("lgbm", "lgbm", None, 0.8, (0.5, 0.9, 0.35), (0.9, 0.9), 0)).F3a_sym_G1G2


def test_f3b_compares_sym_p_worst_g1_with_its_worst_p():
    # worst P 0.9, so the threshold is 0.8 x 0.9 = 0.72: a worst G1 of 0.73 is not below it, 0.71 is
    assert not _check(_frame("lgbm", "lgbm", None, 0.8, (0.9, 0.9, 0.9), (0.73, 0.9), 0)).F3b_symP
    assert _check(_frame("lgbm", "lgbm", None, 0.8, (0.9, 0.9, 0.9), (0.71, 0.9), 0)).F3b_symP


def test_interpretability_column_marks_2018_as_negative_control():
    h = _frame("lgbm", "lgbm", None, 0.2, (0.9, 0.9, 0.5), (0.3, 0.9), 10)
    r17 = _check(h, ds="pcap2017")
    r18 = _check(h, ds="pcap2018")
    assert r17.interpretable and r17.interpretable_reason == ""
    assert not r18.interpretable and "negative control" in r18.interpretable_reason


def test_iot_is_not_a_dataset_of_the_tables():
    assert "pcapiot" not in RP.DATASETS
    assert "pcapiot" not in RP.BASE_OF
