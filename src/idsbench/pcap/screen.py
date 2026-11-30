"""Screening stage S0-S4 for the datasets of design/design_pcap3.md (section 2).

    python -I -m idsbench.pcap.screen build  --dataset hikari     # S0 provenance check and cache build
    python -I -m idsbench.pcap.screen check  --dataset hikari     # S1 (join, behaviour), S2 (population), S3 (vantage)
    python -I -m idsbench.pcap.screen s4     --dataset hikari     # S4 (xgb vs xgb_robust, 3 seeds)
    python -I -m idsbench.pcap.screen decide --dataset ctu13      # re-derive the S4 decision from the existing S4 files
    python -I -m idsbench.pcap.screen table                       # results/screen/SUMMARY.md, all datasets

Decision rules (fixed before any result was seen):
  S1  a family's attack match rate (matched CSV rows / CSV rows of the family) is at least 0.9, and its behaviour check
      passes: brute force and slow-DoS and web kinds (client payload above 0 in at least 0.5 / 0.9 of the flows; flow
      duration above the benign median in at least 0.5 of the flows for slow DoS); C2 kind (at least half of the
      infected hosts have at least 2 distinct connection start times).
  S2  a family has at least 500 connection flows after dedup (decided before results; the design says 300, the full runs use 500) (``evaluate.dedup_indices``).
  S3  the share of a family's flows whose capture contains at least 1,000 benign connection flows is at least 0.9.
  A family that fails a screen is dropped and recorded; a dataset passes S1-S3 when at least one family remains.
  S4  with the remaining families, the macro clean recall at FPR 1e-3 of xgb_robust (3 seeds) is at most 0.8 times
      that of xgb. Otherwise the dataset is a negative control.
  Resolution (post-hoc, conservative, deviation 17): FPR 1e-3 is resolvable only if the benign test split has at least
      10 / 1e-3 = 10,000 benign flows (the minimum n_benign_test over the seeds of the S4 thresholds). A dataset that is
      not resolvable is INCONCLUSIVE (underpowered) whatever its S4 ratio, and its runs are excluded from the claims.
  Decision values: "interpretable", "negative control", "inconclusive (underpowered)".
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from . import build2018 as B
from . import extract as E
from .build_screen import build_dataset

SCREEN = Path("results/screen")
MATCH_MIN = 0.9
POP_MIN = 500          # S2: same as MIN_FAMILY_ROWS of the full runs (deviation from the design's 300, decided before results)
VANTAGE_SHARE_MIN = 0.9
VANTAGE_BENIGN_MIN = 1000
BEHAVIOUR_MIN = {"brute": 0.5, "slow": 0.5, "web": 0.9}
C2_HOST_MIN = 0.5
S4_SEEDS = 3
S4_RATIO = 0.8
FI = {n: i for i, n in enumerate(E.FEATURES)}


_cic_lab: dict = {}


def _registry() -> dict:
    from . import label_cic2017 as CIC
    from . import label_ctu as CT
    from . import label_hikari as HK

    ctu_raw = Path("data/ctu13/raw")
    ctu_scen = (  # (capture name, folder, binetflow file, family, family code); the family is the scenario's malware
        ("capture20110815-2.truncated.pcap", "s46", "capture20110815-2.binetflow.2format", "Virut"),
        ("capture20110816-2.truncated.pcap", "s48", "capture20110816-2.binetflow.2format", "Sogou"),
        ("capture20110818-2.truncated.pcap", "s52", "capture20110818-2.binetflow.2format", "RBot"),
        ("capture20110819.truncated.pcap", "s53", "capture20110819.binetflow.2format", "NSIS.ay"),
    )
    ctu_fams = tuple(f for *_, f in ctu_scen)
    ctu_lab = {}
    for k, (cap, folder, bf, fam) in enumerate(ctu_scen):
        ctu_lab[cap] = CT.make_labeller(ctu_raw / folder / bf, k + 1, fam)

    hk_dir = Path("data/hikari/raw")
    reg = {}
    for key, day, fname, label in (
            ("cicids2017_wed", "wednesday", "Wednesday-workingHours.pcap", "CIC-IDS2017 Wednesday (packets, D1)"),
            ("cicids2017_thu", "thursday", "Thursday-WorkingHours.pcap", "CIC-IDS2017 Thursday (packets, D2)")):
        raw = Path(f"data/{key}/raw")
        fams = CIC.DAY_FAMILIES[day]
        _cic_lab[day] = CIC.make_labeller(day)
        reg[key] = {
            "label": label, "raw": raw, "cache": Path(f"data/{key}/cache"),
            "captures": [(fname, raw / fname)], "families": fams,
            "kinds": {f: CIC.KIND[f] for f in fams}, "min_conn": CIC.MIN_CONN_FAMILY,
            "labeller": (lambda d: (lambda cname, pk, meta: _cic_lab[d](cname, pk, meta)))(day),
        }
    from . import label_toniot as TI

    ton_raw = Path("data/toniot/raw")
    ton_csv = [ton_raw / f"Network_dataset_{i}.csv" for i in (11, 18, 20, 22)]
    ton_caps = (("password_normal1.pcap", "password"), ("injection_normal1.pcap", "injection"),
                ("normal_XSS3.pcap", "xss"), ("normal_backdoor.pcap", "backdoor"))
    reg["toniot"] = {
        "label": "TON_IoT network traffic (packets, mtasfi/ton-iot-with-pcap-payload, D4)",
        "raw": ton_raw, "cache": Path("data/toniot/cache"),
        "captures": [(n, ton_raw / n) for n, _ in ton_caps], "families": TI.FAMILIES,
        "kinds": {"password": "brute", "xss": "web", "injection": "web", "backdoor": "c2"},
        "labeller": (lambda lab: (lambda cname, pk, meta: lab(cname, pk, meta)))(TI.make_labeller(ton_csv)),
    }
    from . import label_z24560977 as ZD

    z_bf = Path("data/z24560977/raw/bf")
    reg["z24560977"] = {
        "label": "Zenodo 24560977 lab captures (packets, brute force; slow DoS not labelable from the logs, D6)",
        "raw": z_bf, "cache": Path("data/z24560977/cache"),
        "captures": [("capture-bruteforce.pcap", z_bf / "capture-bruteforce.pcap"),
                     ("capture-benign.pcap", z_bf / "capture-benign.pcap")],
        "families": (ZD.FAMILY,), "kinds": {ZD.FAMILY: "brute"},
        "labeller": lambda cname, pk, meta: ZD.labeller(cname, pk, meta),
    }
    return {**reg, **{
        "ctu13": {
            "label": "CTU-13 (packets, truncated captures of scenarios 5, 7, 11, 12)",
            "raw": ctu_raw,
            "cache": Path("data/ctu13/cache"),
            "captures": [(cap, ctu_raw / folder / cap) for cap, folder, _, _ in ctu_scen],
            "families": ctu_fams,
            "kinds": {f: "c2" for f in ctu_fams},
            "labeller": lambda cname, pk, meta: ctu_lab[cname](cname, pk, meta),
        },
        "hikari": {
            "label": "HIKARI-2021 (packets, Zenodo 5199540)",
            "raw": hk_dir,
            "cache": Path("data/hikari/cache"),
            "captures": [("Monday_2021-04-12_0611.pcap", hk_dir / "Monday_2021-04-12_0611.pcap"),
                         ("Saturday_2021-04-17_0357.pcap", hk_dir / "Saturday_2021-04-17_0357.pcap"),
                         ("Sunday_2021-04-11_2154.pcap", hk_dir / "Sunday_2021-04-11_2154.pcap")],
            "families": HK.FAMILIES,
            "kinds": {"Bruteforce": "brute", "Bruteforce-XML": "brute"},
            "labeller": lambda cname, pk, meta: HK.labeller(cname, pk, meta),
        },
    }}


def spec(name: str) -> dict:
    reg = _registry()
    if name not in reg:
        raise SystemExit(f"unknown screening dataset {name!r}; registered: {', '.join(reg)}")
    sp = reg[name]
    sp["name"] = name
    sp["results"] = SCREEN / name
    return sp


def _build_json(sp) -> dict:
    return json.loads((sp["results"] / f"build_{sp['name']}.json").read_text())


def _s1(sp, z, build) -> dict:
    fam_all = [str(x) for x in z["families_all"]]
    label, X, conn, cap = z["label"], z["X"], z["connection"], z["capture"]
    benign = (label == 0) & conn
    med_dur = float(np.median(X[benign, FI["Flow Duration"]])) if benign.any() else np.nan
    out = {}
    for k, f in enumerate(fam_all):
        if k == 0:
            continue
        m = label == k
        j = build.get("join", {}).get(f, {"csv_rows": 0, "matched_rows": 0})
        rate = j["matched_rows"] / j["csv_rows"] if j["csv_rows"] else float("nan")
        kind = sp["kinds"][f]
        rec = {"family": f, "kind": kind, "flows_cached": int(m.sum()), "csv_rows": j["csv_rows"],
               "matched_rows": j["matched_rows"], "match_rate": rate,
               "match_ok": bool(rate >= MATCH_MIN)}
        if m.sum() == 0:
            rec.update({"behaviour_share": float("nan"), "behaviour_ok": False})
        elif kind == "c2":
            hosts = z["src"][m]
            times = z["first_ts"][m] // 1_000_000
            df = pd.DataFrame({"h": hosts, "t": times}).drop_duplicates()
            per_host = df.groupby("h").size()
            share = float((per_host >= 2).mean())
            rec.update({"behaviour_share": share, "behaviour_ok": bool(share >= C2_HOST_MIN),
                        "infected_hosts": int(len(per_host))})
        elif kind == "slow":
            share = float((X[m, FI["Flow Duration"]] > med_dur).mean())
            rec.update({"behaviour_share": share, "behaviour_ok": bool(share >= BEHAVIOUR_MIN["slow"])})
        else:
            share = float((X[m, FI["Total Length of Fwd Packets"]] > 0).mean())
            rec.update({"behaviour_share": share, "behaviour_ok": bool(share >= BEHAVIOUR_MIN[kind])})
        rec["s1_ok"] = bool(rec["match_ok"] and rec["behaviour_ok"])
        out[f] = rec
    return out


def _s2(sp) -> dict:
    from .replicate import analysis_families

    cache = B.load_dataset((sp["name"],), tuple(sp["families"]), root=sp["cache"])
    _, table, *_ = analysis_families(cache, tuple(sp["families"]), min_rows=0)
    need = sp.get("min_conn", {})
    return {r.family: {"rows_after_dedup": int(r.rows_after_dedup),
                       "s2_ok": bool(r.rows_after_dedup >= need.get(r.family, POP_MIN)),
                       "s2_threshold": int(need.get(r.family, POP_MIN))}
            for r in table.itertuples()}


def _s3(sp, z, build) -> dict:
    fam_all = [str(x) for x in z["families_all"]]
    label, cap, X, proto, conn = z["label"], z["capture"], z["X"], z["proto"], z["connection"]
    rich = np.array([c.get("benign_connection_flows", 0) >= VANTAGE_BENIGN_MIN for c in build["captures"]])
    out = {}
    benign = label == 0
    for k, f in enumerate(fam_all):
        if k == 0:
            continue
        m = label == k
        if m.sum() == 0:
            out[f] = {"share_in_rich_captures": float("nan"), "s3_ok": False}
            continue
        share = float(rich[cap[m]].mean())
        rec = {"share_in_rich_captures": share, "s3_ok": bool(share >= VANTAGE_SHARE_MIN),
               "udp_share_connection": float((proto[m & conn] == E.UDP).mean()) if (m & conn).any() else float("nan"),
               "auroc_init_win_fwd": float("nan")}
        if benign.any() and m.any():
            sel = benign | m
            y = m[sel].astype(int)
            rec["auroc_init_win_fwd"] = float(roc_auc_score(y, X[sel, FI["Init_Win_bytes_forward"]]))
        out[f] = rec
    out["_benign"] = {"udp_share_connection": float((proto[benign & conn] == E.UDP).mean())
                      if (benign & conn).any() else float("nan")}
    return out


def check(name: str) -> dict:
    """S1-S3 on the cache; writes results/screen/<name>/screen.json."""
    sp = spec(name)
    build = _build_json(sp)
    z = np.load(sp["cache"] / f"{name}.npz")
    s1 = _s1(sp, z, build)
    s2 = _s2(sp)
    s3 = _s3(sp, z, build)
    fams = {}
    for f in sp["families"]:
        a = s1.get(f, {"s1_ok": False})
        b = s2.get(f, {"s2_ok": False, "rows_after_dedup": 0})
        c = s3.get(f, {"s3_ok": False})
        fams[f] = {"s1_ok": a["s1_ok"], "s2_ok": b["s2_ok"], "s3_ok": c["s3_ok"],
                   "kept": bool(a["s1_ok"] and b["s2_ok"] and c["s3_ok"])}
    kept = [f for f in sp["families"] if fams[f]["kept"]]
    res = {"dataset": name, "label": sp["label"], "S1": s1, "S2": s2, "S3": s3, "families": fams,
           "kept_families": kept, "passes_S1_S3": bool(kept),
           "vantage_udp_benign": s3["_benign"]["udp_share_connection"], "build_json": str(sp["results"] / f"build_{name}.json")}
    sp["results"].mkdir(parents=True, exist_ok=True)
    (sp["results"] / "screen.json").write_text(json.dumps(res, indent=2, default=float))
    print(json.dumps({"kept": kept, "families": fams}, indent=2, default=float), flush=True)
    return res


FPR_GRID_ALL = (1e-4, 1e-3, 1e-2)
BENIGN_FOR_1E4 = 60_000   # deviation 12 (post-hoc, recorded): calibration is about 1/6 of benign rows; 1e-4 needs 10,000


def pick_fpr_grid(cache, fams: tuple[str, ...]) -> tuple[float, ...]:
    """The FPR grid of a screened dataset. The protocol grid (1e-4, 1e-3, 1e-2) needs at least ``BENIGN_FOR_1E4``
    benign connection rows after dedup; below that 1e-4 is not attainable (the seed run aborts), and the grid is
    (1e-3, 1e-2). The choice is written to the dataset's ``fpr_grid.json``."""
    from .replicate import analysis_families
    from .evaluate import BENIGN, family_names

    _, _, view, X, label = analysis_families(cache, fams, min_rows=0)
    names = family_names(cache)
    n_benign = int(np.sum(names[label] == BENIGN))
    return FPR_GRID_ALL if n_benign >= BENIGN_FOR_1E4 else (1e-3, 1e-2), n_benign


def set_fpr_grid(grid) -> None:
    """Set the FPR grid used by the seed runs (the name is imported by three modules; all are patched)."""
    from . import evaluate as EV, evaluate_family as EF, run_all as RA

    for m in (EV, EF, RA):
        m.FPRS = tuple(grid)


def s4(name: str, seeds: int = S4_SEEDS, log=print) -> dict:
    """S4: xgb and xgb_robust on the kept families, ``seeds`` seeds of the full split protocol."""
    from . import replicate as RP
    from . import run_all as R
    from .evaluate import Config  # noqa: F401  (imported for the protocol constants)
    from idsbench.econ import mutation as _mutation

    sp = spec(name)
    sc = json.loads((sp["results"] / "screen.json").read_text())
    kept = tuple(sc["kept_families"])
    if not kept:
        return {"dataset": name, "interpretable": False, "reason": "no family passes S1-S3"}
    cache = B.load_dataset((name,), kept, root=sp["cache"])
    grid, n_benign = pick_fpr_grid(cache, kept)
    set_fpr_grid(grid)
    log(f"[{name}] FPR grid {grid} (benign connection rows after dedup: {n_benign})")
    out = sp["results"] / "s4"
    _mutation.STRONG_LEVELS = RP.REDUCED_STRONG_LEVELS
    _mutation.STRONG_RESTARTS = RP.REDUCED_STRONG_RESTARTS
    t0 = time.time()
    used, table, *_ = RP.analysis_families(cache, kept, min_rows=POP_MIN)
    brute = tuple(f for f in used if sp["kinds"][f] == "brute")
    nobot = tuple(used)
    RP.run_xgb(cache, out, used, brute, nobot, seeds, RP.REDUCED_E4_FLOWS, 300, log)
    rec = s4_record(out, {"dataset": name, "families": list(used), "seeds": seeds,
                          "seconds": round(time.time() - t0, 1), "fpr_grid": list(grid),
                          "benign_rows_after_dedup": n_benign})
    (sp["results"] / "s4.json").write_text(json.dumps(rec, indent=2, default=float))
    return rec


RESOLVE_FPR = 1e-3
RESOLVE_BENIGN_EVENTS = 10     # FPR 1e-3 is resolvable with at least 10 / FPR benign test flows (10,000)
DECISIONS = ("interpretable", "negative control", "inconclusive (underpowered)")


def min_benign_test(thresholds: pd.DataFrame, fpr: float = RESOLVE_FPR) -> int:
    """Smallest benign test split (n_benign_test) over the seeds and models of the threshold table at ``fpr``."""
    t = thresholds[np.isclose(thresholds["fpr"], fpr)]
    return int(t["n_benign_test"].min()) if len(t) else 0


def resolvable(thresholds: pd.DataFrame, fpr: float = RESOLVE_FPR) -> bool:
    """Whether ``fpr`` is resolvable: the benign test split holds at least RESOLVE_BENIGN_EVENTS / fpr flows."""
    return min_benign_test(thresholds, fpr) >= RESOLVE_BENIGN_EVENTS / fpr


def decide(ratio: float, is_resolvable: bool) -> str:
    """S4 decision. An unresolvable FPR gives 'inconclusive (underpowered)' whatever the ratio."""
    if not is_resolvable:
        return "inconclusive (underpowered)"
    return "interpretable" if ratio <= S4_RATIO else "negative control"


def s4_record(out: Path, extra: dict) -> dict:
    """The S4 record of a finished S4 run in ``out``: macro recall and ratio, resolvability and decision."""
    rec = {**extra, **macro_ratio(out / "pcap_clean.csv")}
    thr = pd.read_csv(out / "pcap_thresholds.csv")
    ok = resolvable(thr)
    rec.update({"min_benign_test": min_benign_test(thr), "resolvable": ok,
                "resolvable_min_benign_test": RESOLVE_BENIGN_EVENTS / RESOLVE_FPR})
    rec["decision"] = decide(rec["ratio"], ok)
    rec["interpretable"] = rec["decision"] == "interpretable"
    return rec


def decide_existing(name: str) -> dict:
    """Re-derives the S4 record of a finished S4 run from its files (no training) and rewrites s4.json."""
    sp = spec(name)
    path = sp["results"] / "s4.json"
    rec = s4_record(sp["results"] / "s4", json.loads(path.read_text()))
    path.write_text(json.dumps(rec, indent=2, default=float))
    return rec


def macro_ratio(clean_csv: Path, fpr: float = 1e-3) -> dict:
    """Macro clean recall at ``fpr`` of xgb and xgb_robust over the families, and the S4 ratio."""
    t = pd.read_csv(clean_csv)
    t = t[np.isclose(t.fpr, fpr) & t.model.isin(["xgb", "xgb_robust"])]
    per = t.groupby(["model", "family"]).recall.mean().unstack(0)
    macro = per.mean(axis=0)
    x, r = float(macro.get("xgb", np.nan)), float(macro.get("xgb_robust", np.nan))
    ratio = r / x if x and x == x else float("nan")
    return {"macro_clean_recall_xgb": x, "macro_clean_recall_xgb_robust": r, "ratio": ratio,
            "per_family": {f: {"xgb": float(per.loc[f, "xgb"]), "xgb_robust": float(per.loc[f, "xgb_robust"])}
                           for f in per.index},
            "interpretable": bool(ratio <= S4_RATIO)}


def build(name: str, log=print) -> dict:
    sp = spec(name)
    sp["results"].mkdir(parents=True, exist_ok=True)
    missing = [str(p) for _, p in sp["captures"] if not Path(p).exists()]
    if missing:
        raise SystemExit(f"captures not on disk: {missing}")
    return build_dataset(name, sp["captures"], tuple(sp["families"]), sp["labeller"], sp["cache"], sp["results"], log)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.screen")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("build", "check", "s4", "decide"):
        p = sub.add_parser(c)
        p.add_argument("--dataset", required=True)
    sub.add_parser("table")
    args = ap.parse_args(argv)
    log = lambda m: print(m, flush=True)
    if args.cmd == "build":
        build(args.dataset, log)
    elif args.cmd == "check":
        check(args.dataset)
    elif args.cmd == "s4":
        print(json.dumps(s4(args.dataset, log=log), indent=2, default=float))
    elif args.cmd == "decide":
        print(json.dumps(decide_existing(args.dataset), indent=2, default=float))
    else:
        from .screen_table import write_table

        write_table()


if __name__ == "__main__":
    main()
