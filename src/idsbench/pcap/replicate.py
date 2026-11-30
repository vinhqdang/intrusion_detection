"""Replication driver (design/design_pcap2.md sections 2 and 4). One dataset and one model family per call.

    python -I -m idsbench.pcap.replicate --dataset pcap2018 --model xgb
    python -I -m idsbench.pcap.replicate --dataset pcap2018 --model lgbm --seeds 10 --flows 300

``xgb`` runs the full defender set of the CIC-IDS2017 study through ``run_all`` (primary analysis). ``lgbm``, ``cat``,
``mlp`` and ``ftt`` run ``evaluate_family.run_seed_family`` (four defenders on the family's own base). Outputs go to
results/<dataset>/ for xgb and results/<dataset>/<model>/ for the new families. The headline table has the same
columns for both, so ``replication`` can read them together.

Dataset rules:
  pcap2017  CIC-IDS2017 caches (data/pcap/cache), families of the study, no gate.
  pcap2018  CSE-CIC-IDS2018 caches (data/pcap2018/cache); families are those kept by the gate
            (results/pcap2018/gate.json) and with at least MIN_FAMILY_ROWS rows after dedup (families below that are
            listed in families_used.csv and not evaluated).
  pcapiot   CIC-IoT2023: a no-go dataset (results/pcapiot/gate.json, G3 behaviour check). No family is evaluated.

Every family list (the analysed families, the brute-force variant and the no-bot variant) is passed explicitly from
the dataset's definition in ``dataset_lists``. The CIC-IDS2017 lists in ``run_all`` are not used for other datasets.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd

from idsbench.econ import mutation as _mutation

from . import run_all as R
from .build import load_cache
from .evaluate import FPRS, FPR_REF, MIN_FAMILY_ROWS, Config, family_names, select_view
from .evaluate_family import defender_names, run_seed_family
from .label import LABELS

DAYS_2018 = ("Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018", "Thursday-22-02-2018",
             "Friday-23-02-2018", "Friday-02-03-2018")
REDUCED_E4_FLOWS = 300
REDUCED_STRONG_LEVELS = 5
REDUCED_STRONG_RESTARTS = 1
OUT_OF = {"pcap2017": Path("results/pcap"), "pcap2018": Path("results/pcap2018"), "pcapiot": Path("results/pcapiot")}
POOL_NAMES = {"thr": "pcap_thresholds.csv", "clean": "pcap_clean.csv", "e4": "pcap_e4.csv",
              "mutben": "pcap_mutben.csv", "stats": "pcap_resplit.csv", "fits": "pcap_fits.csv"}


# Screened datasets (design/design_pcap3.md): families, kinds and cache come from results/screen/<name>/screen.json.
SCREENED = ("ctu13", "toniot", "cicids2017_wed", "cicids2017_thu", "z24560977", "hikari")


def screened_lists(name: str):
    """Kept families of a screened dataset, its brute-force variant and its no-bot variant (kind 'c2' is a botnet)."""
    sc = json.loads((Path("results/screen") / name / "screen.json").read_text())
    kept = tuple(sc["kept_families"])
    kind = {f: sc["S1"][f]["kind"] for f in kept}
    brute = tuple(f for f in kept if kind[f] == "brute")
    nobot = tuple(f for f in kept if kind[f] != "c2")
    return kept, brute, nobot


def dataset_lists(name: str):
    """(output directory, candidate families, brute-force variant, no-bot variant) of a dataset, without its cache."""
    if name in SCREENED:
        fams, brute, nobot = screened_lists(name)
        return Path(f"results/pcap_{name}"), fams, brute, nobot
    if name == "pcap2017":
        fams = tuple(x for x in LABELS if x != "BENIGN")
        return OUT_OF[name], fams, ("FTP-Patator", "SSH-Patator"), tuple(f for f in fams if f != "Bot")
    if name == "pcap2018":
        gate = json.loads((OUT_OF[name] / "gate.json").read_text())
        keep = tuple(f for f, v in gate.items() if v["decision"] == "kept")
        return OUT_OF[name], keep, ("FTP-BruteForce", "SSH-Bruteforce"), tuple(f for f in keep if f != "Bot")
    if name == "pcapiot":
        gate = json.loads((OUT_OF[name] / "gate.json").read_text())
        keep = tuple(f for f, v in gate.items() if v["decision"] == "kept")
        if not keep:
            raise SystemExit("CIC-IoT2023 is a no-go dataset (results/pcapiot/SUMMARY.md): no family passes G1-G3")
        return OUT_OF[name], keep, ("DictionaryBruteForce",), tuple(f for f in keep if f != "Bot")
    raise ValueError(name)


def load_dataset(name: str):
    """(cache, output directory, families of the analysis, brute-force variant, no-bot variant)."""
    out, fams, brute, nobot = dataset_lists(name)
    if name in SCREENED:
        from . import build2018 as B
        from .screen import pick_fpr_grid, set_fpr_grid

        cache = B.load_dataset((name,), fams, root=Path(f"data/{name}/cache"))
        grid, n_benign = pick_fpr_grid(cache, fams)     # deviation 12: see screen.BENIGN_FOR_1E4
        set_fpr_grid(grid)
        print(f"[{name}] FPR grid {grid} (benign connection rows after dedup: {n_benign})", flush=True)
        return cache, out, fams, brute, nobot
    if name == "pcap2017":
        return load_cache(("tuesday", "friday")), out, fams, brute, nobot
    from . import build2018 as B

    days = tuple(d for d in DAYS_2018 if (B.CACHE / f"{d}.npz").exists())
    return B.load_dataset(days, fams), out, fams, brute, nobot


def analysis_families(cache, fams: tuple[str, ...], min_rows: int = MIN_FAMILY_ROWS):
    """Families with at least ``min_rows`` connection rows in the analysis view (after dedup); others are excluded."""
    view, X, label, _ = select_view(cache, "connection", "primary")
    names = family_names(cache)
    counts = {f: int(np.sum(names[label] == f)) for f in fams}
    used = tuple(f for f in fams if counts[f] >= min_rows)
    table = pd.DataFrame([{"family": f, "rows_after_dedup": counts[f], "evaluated": f in used,
                           "reason": "" if f in used else f"fewer than {min_rows} rows after dedup"} for f in fams])
    return used, table, view, X, label


def variant_lists(used: tuple[str, ...], brute: tuple[str, ...], nobot: tuple[str, ...]):
    """The brute-force and no-bot variants restricted to the evaluated families."""
    return tuple(f for f in brute if f in used), tuple(f for f in nobot if f in used)


def headline_generic(clean, e4, mutben, thr, models, fams: tuple[str, ...], brute: tuple[str, ...],
                     nobot: tuple[str, ...], fpr: float = FPR_REF) -> pd.DataFrame:
    """The columns of ``run_all.headline`` for an arbitrary list of defenders and of the dataset's family variants."""
    out = []
    w = R.per_family_worst(e4, fpr)
    c = clean[np.isclose(clean.fpr, fpr)]
    mb = mutben[(mutben["mode"] == "random") & mutben.generator.isin(("G1", "G2", "P"))]
    t = thr[np.isclose(thr.fpr, fpr)]
    for variant, vfams in (("all", fams), ("no_bot", nobot), ("bruteforce", brute)):
        cm = c[c.family.isin(vfams) & c.model.isin(models)].groupby(["seed", "model"]).recall.mean().reset_index(
            name="clean_recall")
        for g in ("G1", "G2", "P"):
            wg = w[(w.generator == g) & w.family.isin(vfams) & w.model.isin(models)].groupby(["seed", "model"]).worst.mean()
            cm = cm.merge(wg.reset_index(name=f"worst_{g}"), on=["seed", "model"], how="left")
        for g in ("G1", "G2", "P"):
            vals = mb[mb.generator == g]
            long = vals.melt(id_vars="seed", value_vars=[f"fpr_{m}_{fpr:g}" for m in models], var_name="k",
                             value_name=f"mutben_fpr_{g}")
            long["model"] = long.k.str.replace("fpr_", "", regex=False).str.replace(f"_{fpr:g}", "", regex=False)
            cm = cm.merge(long[["seed", "model", f"mutben_fpr_{g}"]], on=["seed", "model"], how="left")
        cm = cm.merge(t[["seed", "model", "fpr_test_realised"]], on=["seed", "model"], how="left")
        cm["variant"] = variant
        out.append(cm)
    return pd.concat(out, ignore_index=True)


def write_headline(outdir: Path, family: str, tabs: dict, fams, brute, nobot) -> pd.DataFrame:
    """Headline and curve tables of a family run from its merged tables, with explicit family lists."""
    head = headline_generic(tabs["clean"], tabs["e4"], tabs["mutben"], tabs["thr"], defender_names(family),
                            fams, brute, nobot)
    head.to_csv(outdir / "pcap_headline.csv", index=False)
    R.curves(tabs["e4"]).to_csv(outdir / "pcap_curves.csv", index=False)
    return head


def run_family(cache, out: Path, family: str, n_seeds: int, n_flows: int, n_aug: int, fams: tuple[str, ...],
               brute: tuple[str, ...], nobot: tuple[str, ...], log, seed_start: int = 0,
               part: str | None = None) -> dict:
    outdir = out / family if part is None else out / family / part
    outdir.mkdir(parents=True, exist_ok=True)
    used, table, view, X, label = analysis_families(cache, fams)
    brute_u, nobot_u = variant_lists(used, brute, nobot)
    table.to_csv(outdir / "families_used.csv", index=False)
    log(f"[{family}] families evaluated: {', '.join(used)}")
    acc = {k: [] for k in ("thr", "clean", "e4", "mutben", "stats", "fits")}
    t0 = time.time()
    for seed in range(seed_start, n_seeds):
        rows = run_seed_family(view, X, label, Config(seed=seed, n_flows=n_flows, n_aug=n_aug), family, log)
        for k, v in rows.items():
            acc[k].extend(v)
        pd.DataFrame(acc["fits"]).to_csv(outdir / "pcap_fits.csv", index=False)
    tabs = {k: pd.DataFrame(v) for k, v in acc.items()}
    for k, f in POOL_NAMES.items():
        tabs[k].to_csv(outdir / f, index=False)
    write_headline(outdir, family, tabs, used, brute_u, nobot_u)
    run = {"family": family, "seeds": n_seeds, "n_flows": n_flows, "n_aug": n_aug, "families": list(used),
           "seconds": round(time.time() - t0, 1), "rows_analysis": int(len(X)),
           "strong_levels": _mutation.STRONG_LEVELS, "strong_restarts": _mutation.STRONG_RESTARTS}
    (outdir / "run.json").write_text(json.dumps(run, indent=2))
    log(f"[{family}] done in {run['seconds']} s")
    return run


def run_xgb(cache, out: Path, fams, brute, nobot, n_seeds: int, n_flows: int, n_aug: int, log) -> dict:
    R.set_families(fams, brute, nobot)
    cfg = {"population": "connection", "rule": "primary", "dir": out}
    run: dict = {}
    R.run_config("primary", cfg, cache, n_seeds, n_flows, n_aug, run, log)
    run["seeds"], run["n_flows"], run["n_aug"] = n_seeds, n_flows, n_aug
    (out / "pcap_run.json").write_text(json.dumps(run, indent=2, default=float))
    return run


def evaluated_families(outdir: Path) -> tuple[str, ...]:
    """Families evaluated in a family run (from its families_used.csv)."""
    return tuple(pd.read_csv(outdir / "families_used.csv").query("evaluated")["family"])


def merge_parts(outdir: Path, family: str, parts: list[str], fams: tuple[str, ...], brute: tuple[str, ...],
                nobot: tuple[str, ...]) -> dict:
    """Concatenate the per-seed tables of the extra seed runs into the family directory and rebuild the headline.

    Seeds are independent (each seed's rows depend only on that seed), so the merged tables are the tables of the
    full seed range. The part directories are kept as they were written. ``fams``, ``brute`` and ``nobot`` are the
    dataset's family lists (the analysed families are those of the family directory's families_used.csv).
    """
    tabs = {}
    for k, f in POOL_NAMES.items():
        frames = [pd.read_csv(outdir / f)] + [pd.read_csv(outdir / p / f) for p in parts]
        tabs[k] = pd.concat(frames, ignore_index=True)
        tabs[k].to_csv(outdir / f, index=False)
    used = evaluated_families(outdir)
    brute_u, nobot_u = variant_lists(used, brute, nobot)
    write_headline(outdir, family, tabs, used, brute_u, nobot_u)
    seeds = sorted(tabs["thr"]["seed"].unique().tolist())
    run = json.loads((outdir / "run.json").read_text())
    run.update({"seeds": len(seeds), "seed_list": [int(x) for x in seeds], "merged_parts": parts})
    (outdir / "run.json").write_text(json.dumps(run, indent=2))
    return run


def rehead(dataset: str, family: str) -> None:
    """Recompute the headline and curve tables of a family run from its merged tables, with the dataset's family lists
    (the merge process itself does not know them)."""
    out, fams, brute, nobot = dataset_lists(dataset)
    outdir = out / family
    used = evaluated_families(outdir)
    brute_u, nobot_u = variant_lists(used, brute, nobot)
    tabs = {k: pd.read_csv(outdir / f) for k, f in POOL_NAMES.items() if k in ("clean", "e4", "mutben", "thr")}
    write_headline(outdir, family, tabs, used, brute_u, nobot_u)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.replicate")
    ap.add_argument("--dataset", required=True, choices=("pcap2017", "pcap2018", "pcapiot") + SCREENED)
    ap.add_argument("--model", required=True, choices=("xgb", "lgbm", "cat", "mlp", "ftt"))
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--flows", type=int, default=REDUCED_E4_FLOWS)
    ap.add_argument("--n-aug", type=int, default=2000)
    ap.add_argument("--quick", action="store_true", help="one seed, 100 flows, 300 augmentation copies, 10 levels")
    ap.add_argument("--seed-start", type=int, default=0, help="first seed of a new-family run (extra seeds)")
    ap.add_argument("--merge-parts", nargs="*", default=None, help="merge seed part directories into the family")
    ap.add_argument("--rehead", action="store_true", help="recompute the headline of a merged family run")
    args = ap.parse_args(argv)
    log = lambda m: print(m, flush=True)
    if args.quick:
        args.seeds, args.flows, args.n_aug = 1, 100, 300
    else:
        _mutation.STRONG_LEVELS = REDUCED_STRONG_LEVELS
        _mutation.STRONG_RESTARTS = REDUCED_STRONG_RESTARTS
    if args.rehead:
        rehead(args.dataset, args.model)
        print(f"[{args.model}] headline recomputed for {args.dataset}", flush=True)
        return
    if args.merge_parts:
        out, fams, brute, nobot = dataset_lists(args.dataset)
        run = merge_parts(out / args.model, args.model, args.merge_parts, fams, brute, nobot)
        log(f"[{args.model}] merged {run['seeds']} seeds: {run['seed_list']}")
        return
    cache, out, fams, brute, nobot = load_dataset(args.dataset)
    if args.model == "xgb":
        if args.dataset == "pcap2017":
            raise SystemExit("the CIC-IDS2017 xgb run is kept as it is (results/pcap); use the new families for 2017")
        used, table, *_ = analysis_families(cache, fams)
        out.mkdir(parents=True, exist_ok=True)
        table.to_csv(out / "families_used.csv", index=False)
        brute_u, nobot_u = variant_lists(used, brute, nobot)
        run = run_xgb(cache, out, used, brute_u, nobot_u, args.seeds, args.flows, args.n_aug, log)
        log(f"[xgb] written to {out}: {run.get('primary', {})}")
    else:
        part = f"seeds_{args.seed_start}_{args.seeds - 1}" if args.seed_start else None
        run = run_family(cache, out, args.model, args.seeds, args.flows, args.n_aug, fams, brute, nobot, log,
                         seed_start=args.seed_start, part=part)
        log(f"[{args.model}] {run}")


if __name__ == "__main__":
    main()
