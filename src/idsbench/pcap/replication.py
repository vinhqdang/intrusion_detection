"""Cross-dataset replication summary (design/design_pcap2.md section 3).

Reads the headline tables written by ``run_all`` (xgb) and ``replicate`` (new families) and writes
results/replication/: the cross-dataset table, the F1 to F3 checks per dataset and model family, and SUMMARY.md.
Every number is computed from those CSV files.

CIC-IoT2023 is not in the tables: its gate G3 fails (results/pcapiot/SUMMARY.md), so no family is evaluated.

Rules (per dataset and model family, using that family's own clean base):
  F1 collapse      base worst-case P recall < 0.5 x base clean recall (means over seeds).
  F2 fingerprint   adv_naive_G1's P-mutated-benign FPR is above the base's on at least 80% of the seeds (8 of 10).
  F3 specificity   (a) adv_sym_G1G2 worst P < 0.8 x its worst G1G2, where worst G1G2 = min(worst G1, worst G2);
                   (b) adv_sym_P worst G1 < 0.8 x its worst P. Both on means over seeds.
Failed checks are reported as failed.

Interpretability: F1 to F3 are read as robustness only where benign and attack come from one capture vantage point
and protocol mix. On CSE-CIC-IDS2018 they do not (results/pcap2018/confound.csv), so the 2018 checks are a negative
control and the column ``interpretable`` is False there.

Status (column ``status``): ``interpretable``, ``negative_control`` or ``inconclusive``. A dataset whose FPR 1e-3 is not
resolvable (fewer than 10,000 benign test flows, screen.resolvable; deviation 17, post-hoc) is ``inconclusive`` whatever
its other evidence, and its checks are excluded from the replication claims. ``interpretable`` is True only for
status ``interpretable``.
"""

from __future__ import annotations

import json
import math
from pathlib import Path

import numpy as np
import pandas as pd

from idsbench.robust.run_all import boot_ci  # noqa: F401  (kept with the study's shared statistics helpers)

OUT = Path("results/replication")
NEW = ("lgbm", "cat", "mlp", "ftt")
SCREENED_RUNS = ("cicids2017_wed", "ctu13")     # screened datasets that passed S1 to S4 (results/screen/SUMMARY.md)
DATASETS = ("pcap2017", *SCREENED_RUNS, "pcap2018")   # CIC-IoT2023 (pcapiot) is a no-go; TON_IoT fails S4 (no run)
BASE_OF = {"pcap2017": Path("results/pcap"), "pcap2018": Path("results/pcap2018"),
           **{d: Path(f"results/pcap_{d}") for d in SCREENED_RUNS}}
DATASET_LABEL = {"pcap2017": "CIC-IDS2017 (packets, Tuesday and Friday)",
                 "pcap2018": "CSE-CIC-IDS2018 (packets)",
                 "cicids2017_wed": "CIC-IDS2017 Wednesday (packets, D1; a separate analysis of the same capture environment)",
                 "ctu13": "CTU-13 scenario 53, NSIS.ay (packets, D5)"}
_INTERP_BASE = {
    "pcap2017": ("interpretable", ""),
    "pcap2018": ("negative_control", "negative control: on this packet set benign and attack come from different capture vantage "
                        "points and protocols (all flows of SSH-Bruteforce, GoldenEye and Slowloris are on the victim-server "
                        "capture, 99.6% of benign flows are on client-host captures, and no attack family has UDP flows; "
                        "see results/pcap2018/confound.csv); the separating information lies in features the client-side "
                        "generators cannot change (the P-invariant model reaches recall 1.0), so F1 to F3 False does not "
                        "measure robustness"),
}


_DECISION_STATUS = {"interpretable": "interpretable", "negative control": "negative_control",
                    "inconclusive (underpowered)": "inconclusive"}


def _thresholds_path(ds: str) -> Path:
    """The threshold table of a dataset's analysis: the S4 run of a screened dataset, else its base run."""
    if ds in SCREENED_RUNS:
        return Path("results/screen") / ds / "s4" / "pcap_thresholds.csv"
    return BASE_OF[ds] / "pcap_thresholds.csv"


def status(ds: str) -> tuple[str, str]:
    """(status, reason) of a dataset: interpretable, negative_control or inconclusive.

    Screened datasets: the S4 decision in results/screen/<ds>/s4.json. The other datasets: their base status, made
    inconclusive when FPR 1e-3 is not resolvable on their benign test split (deviation 17).
    """
    from .screen import RESOLVE_BENIGN_EVENTS, RESOLVE_FPR, min_benign_test, resolvable

    if ds in SCREENED_RUNS:
        s4 = json.loads((Path("results/screen") / ds / "s4.json").read_text())
        st = _DECISION_STATUS[s4["decision"]]
        why = (f"S4 decision {s4['decision']}: ratio {s4['ratio']:.3f} (xgb_robust over xgb, macro clean recall at FPR "
               f"1e-3; interpretable if at most 0.8); FPR 1e-3 resolvable: {s4['resolvable']} (smallest benign test split "
               f"{s4['min_benign_test']}, needs {int(RESOLVE_BENIGN_EVENTS / RESOLVE_FPR):,}; results/screen/{ds}/s4.json)")
        return st, why
    st, why = _INTERP_BASE[ds]
    thr = pd.read_csv(_thresholds_path(ds))
    if not resolvable(thr):
        n = min_benign_test(thr)
        return "inconclusive", (f"underpowered: FPR 1e-3 needs {int(RESOLVE_BENIGN_EVENTS / RESOLVE_FPR):,} benign test "
                                f"flows, the split has {n:,} (deviation 17)")
    return st, why


def interpretable(ds: str) -> tuple[bool, str]:
    """Whether F1 to F3 are read as robustness on a dataset: status 'interpretable'."""
    st, why = status(ds)
    return st == "interpretable", why


def _headline(path: Path) -> pd.DataFrame | None:
    if not path.exists():
        return None
    h = pd.read_csv(path)
    return h[h["variant"] == "all"].copy()


def sources() -> dict:
    """(dataset, model) -> headline table (variant 'all'), for every run that exists."""
    out = {}
    for ds in DATASETS:
        base = BASE_OF[ds]
        h = _headline(base / "pcap_headline.csv")
        if h is not None:
            out[(ds, "xgb")] = h
        for m in NEW:
            h = _headline(base / m / "pcap_headline.csv")
            if h is not None:
                out[(ds, m)] = h
    return out


def _defenders(model: str) -> dict:
    """Role of each defender of a model family in the checks."""
    if model == "xgb":
        return {"base": "xgb", "naive": "adv_naive_G1", "sym_g1g2": "adv_sym_G1G2", "sym_p": "adv_sym_P",
                "robust": "xgb_robust", "sym_g1": "adv_sym_G1"}
    return {"base": model, "naive": f"{model}_adv_naive_G1", "sym_g1g2": f"{model}_adv_sym_G1G2",
            "sym_p": f"{model}_adv_sym_P"}


def _seed_frame(h: pd.DataFrame, model: str, col: str) -> pd.Series:
    return h[h["model"] == model].set_index("seed")[col].sort_index()


def cross_table(srcs: dict) -> pd.DataFrame:
    rows = []
    for (ds, model), h in srcs.items():
        for dname in sorted(h["model"].unique()):
            d = h[h["model"] == dname]
            base_model = _defenders(model)["base"]
            base_p = _seed_frame(h, base_model, "mutben_fpr_P")
            r = {"dataset": ds, "family": model, "defender": dname, "n_seeds": int(d["seed"].nunique())}
            for c in ("clean_recall", "worst_G1", "worst_G2", "worst_P"):
                r[c] = float(d[c].mean())
            dp = _seed_frame(h, dname, "mutben_fpr_P")
            r["mutben_fpr_P"] = float(dp.mean())
            r["mutben_fpr_P_base"] = float(base_p.mean())
            r["mutben_fpr_P_ratio_to_base"] = float(dp.mean() / base_p.mean()) if base_p.mean() > 0 else float("nan")
            rows.append(r)
    return pd.DataFrame(rows)


def checks(srcs: dict) -> pd.DataFrame:
    rows = []
    for (ds, model), h in srcs.items():
        roles = _defenders(model)
        b = roles["base"]
        if b not in set(h["model"]):
            continue
        n = int(h["seed"].nunique())
        need = math.ceil(0.8 * n)
        clean_b = _seed_frame(h, b, "clean_recall")
        worst_p_b = _seed_frame(h, b, "worst_P")
        f1 = bool(worst_p_b.mean() < 0.5 * clean_b.mean())
        naive_fpr = _seed_frame(h, roles["naive"], "mutben_fpr_P")
        base_fpr = _seed_frame(h, b, "mutben_fpr_P")
        above = int(np.sum(naive_fpr.to_numpy() > base_fpr.to_numpy()))
        f2 = bool(above >= need)
        g1g2 = _seed_frame(h, roles["sym_g1g2"], "worst_G1").to_numpy()
        g2 = _seed_frame(h, roles["sym_g1g2"], "worst_G2").to_numpy()
        wp_sym = _seed_frame(h, roles["sym_g1g2"], "worst_P").to_numpy()
        worst_g1g2 = float(np.mean(np.minimum(g1g2, g2)))
        f3a = bool(float(wp_sym.mean()) < 0.8 * worst_g1g2)
        sp_g1 = float(_seed_frame(h, roles["sym_p"], "worst_G1").mean())
        sp_p = float(_seed_frame(h, roles["sym_p"], "worst_P").mean())
        f3b = bool(sp_g1 < 0.8 * sp_p)
        st, why = status(ds)
        interp = st == "interpretable"
        rows.append({
            "dataset": ds, "family": model, "base": b, "n_seeds": n,
            "base_clean": float(clean_b.mean()), "base_worst_P": float(worst_p_b.mean()),
            "F1_collapse": f1,
            "naive_P_fpr_above_base_seeds": above, "seeds_required_F2": need, "F2_fingerprint": f2,
            "sym_G1G2_worst_P": float(wp_sym.mean()), "sym_G1G2_worst_G1G2": worst_g1g2,
            "F3a_sym_G1G2": f3a,
            "symP_worst_G1": sp_g1, "symP_worst_P": sp_p, "F3b_symP": f3b,
            "F3_specificity": bool(f3a and f3b),
            "status": st, "interpretable": interp, "interpretable_reason": why,
        })
    return pd.DataFrame(rows)


def write(srcs: dict | None = None) -> dict:
    srcs = sources() if srcs is None else srcs
    OUT.mkdir(parents=True, exist_ok=True)
    cross = cross_table(srcs)
    chk = checks(srcs)
    cross.to_csv(OUT / "cross_dataset.csv", index=False)
    chk.to_csv(OUT / "replication_checks.csv", index=False)
    return {"cross": cross, "checks": chk}
