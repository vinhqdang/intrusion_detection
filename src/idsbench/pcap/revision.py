"""Driver of the revision study (docs/design_revision.md section 5, T9; docs/prereg_revision.md section 4).

    python -I -m idsbench.pcap.revision --dataset pcap2017 --model xgb --set full --pilot
    python -I -m idsbench.pcap.revision --dataset pcap2017 --model xgb --set full --seeds 10
    python -I -m idsbench.pcap.revision --dataset pcap2017 --model mlp --set reduced --seeds 10
    python -I -m idsbench.pcap.revision --dataset cicids2017_wed --model xgb --set full --seeds 10   (secondary)

``--set full`` (xgb) builds every fold-free and fold-specific defender, with the MOSAIC ablations. ``--set reduced``
(lgbm, cat, mlp) builds the reduced list of the plan. ``--pilot`` runs seeds 100 and 101 with 100 E4 flows and 300
augmentation copies. Pilot outputs go to results/revision/pilot/ and never to a seed-0 to 9 directory.

Output: results/revision/<dataset>/<model>_<set>/ (or results/revision/pilot/...), one CSV per table, plus run.json.
A run directory that already holds results is refused unless ``--overwrite`` is given (deviation 27). ``--out`` (under
results/revision/ only) is for smoke tests.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import pandas as pd

from idsbench.econ import mutation as _mutation

from .evaluate import Config
from .replicate import analysis_families, dataset_lists, load_dataset
from .evaluate_rev import ps_documentation, run_seed_rev

OUT_ROOT = Path("results/revision")
TABLES = ("thr", "clean", "e4", "mutben", "mono", "uap", "pgd", "shap", "stats", "fits", "mosaic", "ps")
DATASETS = ("pcap2017", "cicids2017_wed")
PILOT_SEEDS = (100, 101)
PILOT_FLOWS = 100
PILOT_AUG = 300
E4_FLOWS = 300
STRONG_LEVELS = 5           # as in the replication run (replicate.main, non-quick)
STRONG_RESTARTS = 1


def check_outdir(outdir: Path, overwrite: bool) -> None:
    """Refuse to write into a run directory that already holds results, unless overwriting is requested.
    With ``overwrite`` the old tables of the directory are removed first, so no stale table survives."""
    if not outdir.exists():
        return
    stale = [p for p in outdir.iterdir() if p.suffix in (".csv", ".json")]
    if not stale:
        return
    if not overwrite:
        raise SystemExit(f"{outdir} already holds results ({len(stale)} files); pass --overwrite to replace them")
    for p in stale:
        p.unlink()


def load_resume(outdir: Path):
    """Tables and run.json of a partly finished run (seeds are independent and seeded, so finished seeds are kept
    and only the missing ones are run). Returns None when there is nothing to resume."""
    meta_p = outdir / "run.json"
    if not meta_p.exists():
        return None
    meta = json.loads(meta_p.read_text())
    tables = {k: pd.read_csv(outdir / f"{k}.csv") for k in TABLES if (outdir / f"{k}.csv").exists()}
    return meta, tables


def _write(outdir: Path, acc: dict) -> None:
    for k in TABLES:
        if acc.get(k):
            pd.DataFrame(acc[k]).to_csv(outdir / f"{k}.csv", index=False)


def run(dataset: str, model: str, model_set: str, seeds: list[int], n_flows: int, n_aug: int, outdir: Path,
        log=print, overwrite: bool = False, resume: bool = False) -> dict:
    prev = load_resume(outdir) if resume else None
    if prev is None:
        # with --resume and no finished seed, only stale partial tables can be present: start afresh
        check_outdir(outdir, overwrite or resume)
    outdir.mkdir(parents=True, exist_ok=True)
    cache, _, fams, brute, nobot = load_dataset(dataset)
    used, table, view, X, label = analysis_families(cache, fams)
    table.to_csv(outdir / "families_used.csv", index=False)
    log(f"[revision] {dataset} {model} {model_set}: families {', '.join(used)}; seeds {seeds}")
    acc = {k: [] for k in TABLES}
    t0 = time.time()
    per_seed = []
    if prev is not None:
        meta, tables = prev
        if (meta["dataset"], meta["model"], meta["set"], meta["n_flows"], meta["n_aug"]) != (
                dataset, model, model_set, n_flows, n_aug):
            raise SystemExit(f"--resume: {outdir} holds a run with different settings")
        per_seed = list(meta["seeds_done"])
        for k, df in tables.items():
            acc[k] = df.to_dict("records")
        log(f"[revision] resuming: seeds already done {[d['seed'] for d in per_seed]}")
    done = {d["seed"] for d in per_seed}
    for seed in seeds:
        if seed in done:
            continue
        ts = time.time()
        rows = run_seed_rev(view, X, label, Config(seed=seed, n_flows=n_flows, n_aug=n_aug), model, model_set, log)
        for k, v in rows.items():
            acc[k].extend(v)
        _write(outdir, acc)
        per_seed.append({"seed": seed, "seconds": round(time.time() - ts, 1)})
        log(f"[revision] seed {seed} done in {per_seed[-1]['seconds']} s")
        (outdir / "run.json").write_text(json.dumps({
            "dataset": dataset, "model": model, "set": model_set, "seeds_done": per_seed,
            "n_flows": n_flows, "n_aug": n_aug, "families": list(used), "strong_levels": _mutation.STRONG_LEVELS,
            "strong_restarts": _mutation.STRONG_RESTARTS, "total_seconds": round(time.time() - t0, 1),
            "rows_analysis": int(len(X))}, indent=2))
    return {"seeds": per_seed, "total_seconds": round(time.time() - t0, 1)}


def out_dir(dataset: str, model: str, model_set: str, pilot: bool, out: str | None = None) -> Path:
    if out is not None:
        path = Path(out).resolve()
        if OUT_ROOT.resolve() not in (path, *path.parents):
            raise SystemExit(f"--out must lie under {OUT_ROOT}/")
        return path
    if pilot:
        return OUT_ROOT / "pilot" / f"{dataset}_{model}_{model_set}"
    return OUT_ROOT / dataset / f"{model}_{model_set}"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.revision")
    ap.add_argument("--dataset", required=True, choices=DATASETS)
    ap.add_argument("--model", choices=("xgb", "lgbm", "cat", "mlp"))
    ap.add_argument("--set", dest="model_set", choices=("full", "reduced"))
    ap.add_argument("--seeds", type=int, default=10, help="number of seeds starting at --seed-start")
    ap.add_argument("--seed-start", type=int, default=0)
    ap.add_argument("--flows", type=int, default=E4_FLOWS)
    ap.add_argument("--n-aug", type=int, default=2000)
    ap.add_argument("--pilot", action="store_true", help="seeds 100-101, 100 flows, 300 augmentation copies")
    ap.add_argument("--overwrite", action="store_true", help="replace the tables of an existing run directory")
    ap.add_argument("--resume", action="store_true", help="keep the finished seeds of an interrupted run")
    ap.add_argument("--out", default=None, help="run directory under results/revision/ (smoke tests)")
    ap.add_argument("--ps-config", action="store_true",
                    help="write configs/ps_cicflowmeter.csv (PS proxy per fold, seed 0) and exit")
    args = ap.parse_args(argv)
    if args.ps_config:
        from idsbench.pcap.baselines2026 import write_ps_config
        from .replicate import analysis_families as _af
        cache, _, fams, _, _ = load_dataset(args.dataset)
        used, _, view, X, label = _af(cache, fams)
        ps = ps_documentation(view, X, label, seed=0)
        write_ps_config(Path("configs/ps_cicflowmeter.csv"), ps,
                        source=f"{args.dataset}, seed 0 training split; share of rows changed under G1, G2, P "
                               f"budgets (proxy, deviation 20)")
        print("written configs/ps_cicflowmeter.csv", flush=True)
        return
    if args.model is None or args.model_set is None:
        ap.error("--model and --set are required for a run")
    if args.model == "xgb" and args.model_set == "reduced":
        raise SystemExit("xgb runs the full set")
    if args.model != "xgb" and args.model_set == "full":
        raise SystemExit("lgbm, cat and mlp run the reduced set")
    _mutation.STRONG_LEVELS = STRONG_LEVELS
    _mutation.STRONG_RESTARTS = STRONG_RESTARTS
    if args.pilot:
        seeds = list(PILOT_SEEDS)
        n_flows, n_aug = PILOT_FLOWS, PILOT_AUG
    else:
        seeds = list(range(args.seed_start, args.seed_start + args.seeds))
        n_flows, n_aug = args.flows, args.n_aug
    outdir = out_dir(args.dataset, args.model, args.model_set, args.pilot, args.out)
    res = run(args.dataset, args.model, args.model_set, seeds, n_flows, n_aug, outdir,
              log=lambda m: print(m, flush=True), overwrite=args.overwrite, resume=args.resume)
    print(f"[revision] written to {outdir}: {res['total_seconds']} s", flush=True)


if __name__ == "__main__":
    main()
