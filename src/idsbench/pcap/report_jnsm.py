"""Tables of the JNSM extensions (docs/jnsm_extensions.md): experiment B (reach_defences) and the detector part of
experiment A (timeout_sweep detect).

    python -I -m idsbench.pcap.report_jnsm
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

RD = Path("results/reach_defences")
TS = Path("results/timeout_sweep")
DEFS = ("Monotone", "Removal", "Symmetric", "Combined")
GENS = ("G1", "G2", "P", "P2")
BOOT = 10_000


def _ci(x, rng=None):
    x = np.asarray(x, dtype=float)
    x = x[np.isfinite(x)]
    if len(x) == 0:
        return float("nan"), float("nan"), float("nan")
    rng = rng or np.random.default_rng(0)
    b = rng.choice(x, size=(BOOT, len(x)), replace=True).mean(axis=1)
    return float(x.mean()), float(np.quantile(b, 0.025)), float(np.quantile(b, 0.975))


def load_rd(name, root=RD):
    parts = [pd.read_csv(p / f"{name}.csv") for p in sorted(root.glob("seed*")) if (p / "done.json").exists()]
    return pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()


def wcr_table(e4: pd.DataFrame) -> pd.DataFrame:
    """Per seed, model and generator: min over budgets and strategies per family, mean over families."""
    e4 = e4.copy()
    e4["worst"] = e4[["greedy", "strong", "transfer"]].min(axis=1)
    per_f = e4.groupby(["seed", "model", "generator", "family"])["worst"].min().reset_index()
    return per_f.groupby(["seed", "model", "generator"])["worst"].mean().reset_index()


def report_b(root=RD) -> None:
    e4, mb, cl, info = (load_rd(n, root) for n in ("e4", "mutben", "clean", "info"))
    if e4.empty:
        print("no finished seed under", RD)
        return
    seeds = sorted(e4["seed"].unique())
    w = wcr_table(e4)
    W = w.pivot_table(index=["seed", "model"], columns="generator", values="worst").reset_index()
    F = mb.pivot_table(index=["seed", "model"], columns="generator", values="fpr").reset_index()
    rec = cl[cl["metric"] == "clean_recall"].groupby(["seed", "model"])["value"].mean().reset_index()
    rows = []
    models = ["xgb"] + [f"{d}-{s}" for d in DEFS for s in ("FS", "PK", "BOTH")]
    for m in models:
        wm, fm, rm = W[W["model"] == m], F[F["model"] == m], rec[rec["model"] == m]
        if wm.empty:
            continue
        r = {"model": m, "n_seeds": len(wm), "clean_recall": rm["value"].mean()}
        for g in GENS:
            r[f"wcr_{g}"] = wm[g].mean()
            r[f"fpr_{g}"] = fm[g].mean()
        r["worst_fpr"] = max(fm[g].mean() for g in GENS)
        src = m.split("-")[-1] if "-" in m else ""
        unseen = {"FS": ("P", "P2"), "PK": ("G1", "G2", "P2"), "BOTH": ("P2",)}.get(src, GENS)
        r["heldout_wcr"] = float(np.mean([wm[g].mean() for g in unseen]))
        rows.append(r)
    t = pd.DataFrame(rows)
    out = root / "summary.csv"
    t.to_csv(out, index=False)
    pd.set_option("display.width", 250)
    print(f"B: seeds {seeds}")
    print(t.to_string(index=False, float_format=lambda x: f"{x:.4f}"))
    # paired PK - FS differences per defence
    diffs = []
    for d in DEFS:
        if W[W["model"] == f"{d}-PK"].empty:
            continue
        a = W[W["model"] == f"{d}-PK"].set_index("seed")
        b = W[W["model"] == f"{d}-FS"].set_index("seed")
        fa = F[F["model"] == f"{d}-PK"].set_index("seed")
        fb = F[F["model"] == f"{d}-FS"].set_index("seed")
        for g in GENS:
            m, lo, hi = _ci((a[g] - b[g]).dropna())
            diffs.append({"defence": d, "metric": f"wcr_{g}", "PK_minus_FS": m, "ci_lo": lo, "ci_hi": hi})
        wf_a = fa[list(GENS)].mean().max()
        wf_b = fb[list(GENS)].mean().max()
        diffs.append({"defence": d, "metric": "worst_fpr", "PK_minus_FS": wf_a - wf_b, "ci_lo": float("nan"),
                      "ci_hi": float("nan")})
    dt = pd.DataFrame(diffs)
    dt.to_csv(root / "diffs.csv", index=False)
    print(dt.to_string(index=False, float_format=lambda x: f"{x:.4f}"))
    if not info.empty:
        for item in ("mono_dropped", "removal_drop_FS", "removal_drop_PK"):
            v = info[info["item"] == item]["value"].fillna("")
            n = v.map(lambda s: len([x for x in str(s).split("|") if x]))
            print(item, "count per seed:", n.tolist())


def report_a_detect() -> None:
    p = TS / "detect.csv"
    if not p.exists():
        print("no", p)
        return
    d = pd.read_csv(p)
    rows = []
    for (cfg, m), g in d.groupby(["config", "model"]):
        r = {"config": cfg, "model": m, "n_seeds": g["seed"].nunique()}
        r["clean_recall"] = g[g["metric"] == "clean_recall"].groupby("seed")["value"].mean().mean()
        r["fpr_clean"] = g[g["metric"] == "fpr_clean_test"]["value"].mean()
        for gen in ("P", "P2"):
            x = g[(g["metric"] == "wcr") & (g["generator"] == gen)].groupby("seed")["value"].mean()
            r[f"wcr_{gen}"] = x.mean()
            r[f"fpr_{gen}"] = g[(g["metric"] == "fpr_altered_benign") & (g["generator"] == gen)]["value"].mean()
        rows.append(r)
    t = pd.DataFrame(rows)
    t.to_csv(TS / "detect_summary.csv", index=False)
    print("A detect")
    print(t.to_string(index=False, float_format=lambda x: f"{x:.4f}"))


if __name__ == "__main__":
    report_a_detect()
    report_b()
    report_b(Path("results/reach_defences_both"))
