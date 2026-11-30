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
"""

from __future__ import annotations

import math
from pathlib import Path

import numpy as np
import pandas as pd

from idsbench.robust.run_all import boot_ci  # noqa: F401  (kept with the study's shared statistics helpers)

OUT = Path("results/replication")
NEW = ("lgbm", "cat", "mlp", "ftt")
DATASETS = ("pcap2017", "pcap2018")       # CIC-IoT2023 (pcapiot) is a no-go dataset and is not tabulated
BASE_OF = {"pcap2017": Path("results/pcap"), "pcap2018": Path("results/pcap2018")}
DATASET_LABEL = {"pcap2017": "CIC-IDS2017 (packets, Tuesday and Friday)",
                 "pcap2018": "CSE-CIC-IDS2018 (packets)"}
INTERPRETABLE = {
    "pcap2017": (True, ""),
    "pcap2018": (False, "negative control: on this packet set benign and attack come from different capture vantage "
                        "points and protocols (all flows of SSH-Bruteforce, GoldenEye and Slowloris are on the victim-server "
                        "capture, 99.6% of benign flows are on client-host captures, and no attack family has UDP flows; "
                        "see results/pcap2018/confound.csv); the separating information lies in features the client-side "
                        "generators cannot change (the P-invariant model reaches recall 1.0), so F1 to F3 False does not "
                        "measure robustness"),
}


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
        interp, why = INTERPRETABLE[ds]
        rows.append({
            "dataset": ds, "family": model, "base": b, "n_seeds": n,
            "base_clean": float(clean_b.mean()), "base_worst_P": float(worst_p_b.mean()),
            "F1_collapse": f1,
            "naive_P_fpr_above_base_seeds": above, "seeds_required_F2": need, "F2_fingerprint": f2,
            "sym_G1G2_worst_P": float(wp_sym.mean()), "sym_G1G2_worst_G1G2": worst_g1g2,
            "F3a_sym_G1G2": f3a,
            "symP_worst_G1": sp_g1, "symP_worst_P": sp_p, "F3b_symP": f3b,
            "F3_specificity": bool(f3a and f3b),
            "interpretable": interp, "interpretable_reason": why,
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
