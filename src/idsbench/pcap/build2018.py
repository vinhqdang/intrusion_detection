"""Cache build for CSE-CIC-IDS2018 (design/design_pcap2.md sections 1.1 and 4).

    python -I -m idsbench.pcap.build2018 --day Wednesday-14-02-2018

For one day, the captures are the victim server capture(s) of the day, the infected-host captures for the Bot day, and
eight host captures drawn at random (seeded). Each capture is read twice:
  pass 1  extracts the flows and labels them by the rules of ``label2018``; benign flows with connection status are
          counted over the day;
  pass 2  re-extracts the capture (deterministic) and keeps every attack flow plus the sampled benign connection flows
          (at most 300,000 per day), with their packets for the packet-level generator.
The day cache holds the features and packets of all candidate families. The family gate (per-minute correlation with
the CSV, ``label2018.MIN_CORR``) is applied when the cache is loaded (``load_day_filtered``), so dropped families never
enter the evaluation. Raw captures are deleted after the cache is written; their SHA-256 digests stay in the provenance
log.
"""

from __future__ import annotations

import argparse
import json
import os
import pickle
import time
from pathlib import Path

import numpy as np

from . import extract as E
from . import label2018 as L
from .build import consistency_check, read_packets
from .sources import safe_name

RAW = Path("data/pcap2018/raw")
CACHE = Path("data/pcap2018/cache")
RESULTS = Path("results/pcap2018")
PROVENANCE = RESULTS / "provenance.jsonl"
SEED = 2018
BENIGN_CAP = 300_000
HOST_SAMPLE = 8
VICTIM_MEMBERS = {
    "Wednesday-14-02-2018": ("pcap/UCAP172.31.69.25",),
    "Thursday-15-02-2018": ("pcap/UCAP172.31.69.25",),
    "Friday-16-02-2018": ("pcap/UCAP172.31.69.25-part1.pcap", "pcap/UCAP172.31.69.25-part2.pcap"),
    "Thursday-22-02-2018": ("pcap/UCAP172.31.69.28",),
    "Friday-23-02-2018": ("pcap/UCAP172.31.69.28",),
}
DAY_INDEX = {d: i for i, d in enumerate(("Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018",
                                         "Thursday-22-02-2018", "Friday-23-02-2018", "Friday-02-03-2018"))}
# archive members that are not packet captures (scan of the 02-03 archive: an invalid header or a 13-byte file)
UNREADABLE = {"pcap/capEC2AMAZ-O4EL3NG-172.31.69.24 - Shortcut.lnk", "pcap/UCAP172.31.69.18", "pcap/UCAP172.31.69.27"}
PKT_DTYPES = {"ts": np.int64, "dir": np.int8, "pay": np.int32, "ipl": np.int32, "hdr": np.int16, "tph": np.int16,
              "flg": np.int16, "win": np.int32, "proto": np.int16}


def family_list() -> tuple[str, ...]:
    """All candidate families of the 2018 study, BENIGN first (the gate is applied at load time)."""
    return (L.BENIGN,) + L.family_names()


def host_members(members: list[tuple[str, int]], exclude: set[str], day: str) -> list[str]:
    """Seeded random sample of ordinary host captures (not the victims, not already chosen)."""
    pool = sorted(n for n, _ in members if n.startswith("pcap/cap") and n not in exclude)
    rng = np.random.default_rng([SEED, DAY_INDEX[day]])
    pick = rng.choice(len(pool), size=min(HOST_SAMPLE, len(pool)), replace=False)
    chosen = [pool[i] for i in pick]
    # members that are not captures (for example a shortcut file in the archive) are replaced, in order
    spare = [n for n in pool if n not in chosen and n not in UNREADABLE]
    chosen = [n for n in chosen if n not in UNREADABLE]
    while len(chosen) < min(HOST_SAMPLE, len(pool)) and spare:
        chosen.append(spare.pop(0))
    return sorted(chosen)


def provenance_for(name: str) -> dict:
    """The provenance record of a fetched member, by its file name."""
    if not PROVENANCE.exists():
        return {}
    out = {}
    for line in PROVENANCE.read_text().splitlines():
        r = json.loads(line)
        if safe_name(r["member"]) == name or Path(r["file"]).name == name:
            out = r
    return out


def capture_flows(path: str, log=print):
    pk, skips = read_packets(path, log)
    pk = E.sort_packets(pk)
    fid, F = E.split_flows(pk["k1"], pk["k2"], pk["ts"], pk["src"], pk["proto"], pk["flg"])
    X, meta, d_all = E.extract_flows(pk, fid, F)
    return pk, X, meta, d_all, skips


def codes_of(meta: dict, names: tuple[str, ...], day: str) -> np.ndarray:
    return L.rule_codes(day, meta["init_src"], meta["init_dst"], meta["init_dport"], meta["proto"],
                        meta["first_ts"], names)


def gather_packets(pk, d_all, starts, n_pkt, flows):
    """Packet columns of the given flows (in the given order) and their offsets."""
    lens = n_pkt[flows]
    off = np.zeros(len(flows) + 1, dtype=np.int64)
    off[1:] = np.cumsum(lens)
    gather = np.repeat(starts[flows] - off[:-1], lens) + np.arange(off[-1], dtype=np.int64)
    arrays = {
        "pkt_ts": pk["ts"][gather].astype(np.int64), "pkt_dir": d_all[gather].astype(np.int8),
        "pkt_pay": pk["pay"][gather].astype(np.int32), "pkt_ipl": pk["ipl"][gather].astype(np.int32),
        "pkt_hdr": pk["hdr"][gather].astype(np.int16), "pkt_tph": pk["tph"][gather].astype(np.int16),
        "pkt_flg": pk["flg"][gather].astype(np.int16), "pkt_win": pk["win"][gather].astype(np.int32),
        "pkt_proto": pk["proto"][gather].astype(np.int16),
    }
    return off, arrays


def validate_day(day: str, all_codes: list, metas: list, log=print) -> dict:
    """Per-family validation of the day against the CSV: minute series, shift and correlation."""
    names = family_list()
    fam_of_day = L.families_for_day(day)
    if not fam_of_day:
        return {}
    csv_name = fam_of_day[0].csv_file
    csv_path = Path("data/cicids2018/raw/data") / csv_name
    ours_t = {n: [] for n in names[1:]}
    for codes, meta in zip(all_codes, metas):
        for k, n in enumerate(names):
            if k == 0:
                continue
            m = codes == k
            if m.any():
                ours_t[n].append(meta["first_ts"][m])
    csv_series = {}
    csv_info = {}
    for a in fam_of_day:
        cnt, info = L.csv_minutes(str(csv_path), a.csv_label, a.csv_port)
        csv_series[a.family] = cnt
        csv_info[a.family] = info
    ours_series = {}
    for n in ours_t:
        if ours_t[n]:
            t = np.concatenate(ours_t[n])
            ours_series[n] = t
    # one shift per day: measured on the union of the day's attack families against the union of their CSV rows
    import pandas as pd

    union_o = pd.concat([pd.Series(1, index=(v // 60_000_000)).groupby(level=0).sum() for v in ours_series.values()]) \
        if ours_series else pd.Series(dtype=float)
    union_o = union_o.groupby(level=0).sum() if len(union_o) else union_o
    union_c = pd.concat(list(csv_series.values())).groupby(level=0).sum() if csv_series else pd.Series(dtype=float)
    shift = L.measure_shift(union_o, union_c) if len(union_o) and len(union_c) else {"shift_hours": float("nan")}
    val = {"day": day, "csv_file": csv_name, "csv_rows": csv_info, "shift": shift, "families": {}}
    for a in fam_of_day:
        if a.family not in ours_series:
            continue
        ours = ours_series[a.family]
        r_day = L.validate_family(ours, csv_series[a.family], shift.get("shift_hours", 0.0))
        r_day["csv_truncated"] = csv_info[a.family]["csv_rows_truncated"]
        val["families"][a.family] = r_day
    return val


def build_day(day: str, log=print) -> dict:
    t0 = time.time()
    members = provenance_members(day)
    victims = list(VICTIM_MEMBERS.get(day, ()))
    extra = list(extra_members(day))
    hosts = host_members(members, set(victims) | set(extra), day)
    names = victims + extra + hosts
    raw_dir = RAW / day
    paths = {n: str(raw_dir / safe_name(n)) for n in names}
    missing = [n for n in names if not Path(paths[n]).exists()]
    if missing:
        raise FileNotFoundError(f"{day}: captures not on disk: {missing}")
    log(f"[{day}] captures: {len(names)} ({len(victims)} victim, {len(extra)} other, {len(hosts)} host)")

    # pass 1: labels and the benign connection population
    codes_l, metas_l, benign_conn_counts = [], [], []
    stats = {"day": day, "captures": []}
    for n in names:
        pk, X, meta, d_all, skips = capture_flows(paths[n], log)
        codes = codes_of(meta, family_list(), day)
        codes_l.append(codes)
        metas_l.append({k: meta[k] for k in ("first_ts", "init_src", "init_dst", "init_dport", "proto", "connection",
                                              "n_packets", "k1", "k2", "starts")})
        s = {"capture": n, "flows": int(len(codes)), "connection_flows": int(meta["connection"].sum()),
             "attack_flows_by_family": {family_list()[k]: int((codes == k).sum()) for k in range(1, len(family_list()))},
             "packets": int(len(pk["ts"]))}
        stats["captures"].append(s)
        log(f"  pass1 {n}: flows {len(codes):,}, attack {int((codes > 0).sum()):,}")
        benign_conn_counts.append(int(((codes == 0) & meta["connection"]).sum()))
        del pk, X, d_all
    total_bc = sum(benign_conn_counts)
    rng = np.random.default_rng([SEED, DAY_INDEX[day], 1])
    n_keep = min(BENIGN_CAP, total_bc)
    chosen = np.sort(rng.choice(total_bc, size=n_keep, replace=False)) if n_keep else np.zeros(0, np.int64)
    stats.update({"benign_connection_flows": total_bc, "benign_sampled": int(n_keep)})

    # pass 2: features and packets of the kept flows
    cols = {k: [] for k in ("X", "label", "connection", "k1", "k2", "first_ts", "n_packets", "capture")}
    pkts = {c: [] for c in PKT_DTYPES}
    off_all = [np.zeros(1, dtype=np.int64)]
    offset = 0
    bounds = np.cumsum([0] + benign_conn_counts)
    for ci, n in enumerate(names):
        lo, hi = bounds[ci], bounds[ci + 1]
        sel_here = chosen[(chosen >= lo) & (chosen < hi)] - lo
        codes = codes_l[ci]
        meta_c = metas_l[ci]
        ben_conn_idx = np.flatnonzero((codes == 0) & meta_c["connection"])
        keep = np.flatnonzero(codes > 0)
        keep = np.union1d(keep, ben_conn_idx[sel_here]).astype(np.int64)
        if len(keep) == 0:
            continue
        pk, X, meta, d_all, _ = capture_flows(paths[n], lambda m: None)
        assert np.array_equal(codes_of(meta, family_list(), day), codes), "pass 2 labels differ from pass 1"
        off, arrays = gather_packets(pk, d_all, meta["starts"], meta["n_packets"], keep)
        chk = keep[: min(300, len(keep))]
        rel = consistency_check(X, pk, meta["starts"], meta["n_packets"], chk, d_all)
        stats["captures"][ci]["reextraction_max_rel_diff"] = rel
        cols["X"].append(X[keep])
        cols["label"].append(codes[keep])
        cols["connection"].append(meta["connection"][keep])
        cols["k1"].append(meta["k1"][keep])
        cols["k2"].append(meta["k2"][keep])
        cols["first_ts"].append(meta["first_ts"][keep])
        cols["n_packets"].append(meta["n_packets"][keep])
        cols["capture"].append(np.full(len(keep), ci, dtype=np.int16))
        for c in PKT_DTYPES:
            pkts[c].append(arrays[f"pkt_{c}"])
        off_all.append(off[1:] + offset)
        offset += off[-1]
        stats["captures"][ci]["kept_flows"] = int(len(keep))
        log(f"  pass2 {n}: kept {len(keep):,} ({time.time() - t0:.0f}s)")
        del pk, X, d_all, meta

    out = {k: np.concatenate(v) for k, v in cols.items()}
    n_rows = len(out["label"])
    CACHE.mkdir(parents=True, exist_ok=True)
    np.savez(
        CACHE / f"{day}.npz", X=out["X"], label=out["label"], label_drop=out["label"],
        connection=out["connection"], k1=out["k1"], k2=out["k2"], first_ts=out["first_ts"],
        n_packets=out["n_packets"], capture=out["capture"],
        pool_row=np.arange(n_rows, dtype=np.int64), pkt_off=np.concatenate(off_all),
        families_all=np.array(family_list()),
        **{f"pkt_{c}": np.concatenate(pkts[c]) for c in PKT_DTYPES},
    )
    # validation (uses the labels of all candidate families, before the gate)
    val = validate_day(day, codes_l, metas_l, log)
    with open(CACHE / f"{day}_validation.pkl", "wb") as fh:
        pickle.dump(val, fh)
    stats["validation"] = val
    stats["rows_cached"] = int(n_rows)
    stats["cache_file"] = str(CACHE / f"{day}.npz")
    stats["runtime_s"] = round(time.time() - t0, 1)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"build_{day}.json").write_text(json.dumps(stats, indent=2, default=float))
    log(f"[{day}] cache written: {n_rows:,} rows in {stats['runtime_s']} s")
    return stats


def provenance_members(day: str) -> list[tuple[str, int]]:
    """Member list of the day, from the archive directory (read once and stored with the provenance)."""
    p = RESULTS / f"members_{day}.json"
    if p.exists():
        return [tuple(x) for x in json.loads(p.read_text())]
    from .sources import zip_members

    mem = zip_members(day)
    RESULTS.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(mem))
    return mem


def extra_members(day: str) -> tuple[str, ...]:
    """Infected-host captures of a day (filled in after the Bot scan)."""
    p = RESULTS / f"extra_members_{day}.json"
    return tuple(json.loads(p.read_text())) if p.exists() else ()


def load_day_filtered(day: str, keep_families: tuple[str, ...], root: Path = CACHE) -> dict:
    """Cache arrays of one day restricted to the kept families and remapped to ``(BENIGN,) + keep_families``.

    Packets are gathered again for the kept rows, so the result has the layout of ``build.load_cache`` for one day.
    """
    z = np.load(root / f"{day}.npz")
    all_fams = tuple(str(x) for x in z["families_all"])
    remap = np.full(len(all_fams), -1, dtype=np.int64)
    remap[0] = 0
    for k, f in enumerate(all_fams):
        if f in keep_families:
            remap[k] = (keep_families.index(f) + 1)
    lab = remap[z["label"]]
    keep = np.flatnonzero(lab >= 0)
    off = z["pkt_off"]
    lens = (off[1:] - off[:-1])[keep]
    new_off = np.zeros(len(keep) + 1, dtype=np.int64)
    new_off[1:] = np.cumsum(lens)
    gather = np.repeat(off[keep] - new_off[:-1], lens) + np.arange(new_off[-1], dtype=np.int64)
    out = {"X": z["X"][keep], "label": lab[keep], "label_drop": lab[keep], "connection": z["connection"][keep],
           "k1": z["k1"][keep], "k2": z["k2"][keep], "first_ts": z["first_ts"][keep],
           "n_packets": z["n_packets"][keep], "pool_row": np.arange(len(keep), dtype=np.int64), "pkt_off": new_off}
    for c in PKT_DTYPES:
        out[f"pkt_{c}"] = z[f"pkt_{c}"][gather]
    out["day"] = np.zeros(len(keep), dtype=np.int8)
    return out


def fetch_day(day: str, log=print) -> list[str]:
    """Download the day's captures that are not on disk yet: victims, infected hosts and the seeded host sample."""
    from .sources import fetch_zip_member

    members = provenance_members(day)
    victims = list(VICTIM_MEMBERS.get(day, ()))
    extra = list(extra_members(day))
    hosts = host_members(members, set(victims) | set(extra), day)
    fetched = []
    for n in victims + extra + hosts:
        dest = RAW / day / safe_name(n)
        if dest.exists():
            continue
        rec = fetch_zip_member(day, n, RAW / day)
        with open(PROVENANCE, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        fetched.append(n)
        log(f"  fetched {day} {n} {rec['bytes']:,} bytes sha256 {rec['sha256'][:16]} {rec['seconds']} s")
    return fetched


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.build2018")
    ap.add_argument("--day", required=True, choices=sorted(DAY_INDEX))
    ap.add_argument("--fetch-only", action="store_true")
    args = ap.parse_args(argv)
    log = lambda m: print(m, flush=True)
    fetch_day(args.day, log)
    if not args.fetch_only:
        build_day(args.day, log=log)


if __name__ == "__main__":
    main()


# ----------------------------------------------------------------------------- gate and loader
def _day_series(day: str, fam_name: str):
    """Our per-minute counts (UTC epoch minutes) of one family in one day cache, from the stored labels."""
    z = np.load(CACHE / f"{day}.npz")
    all_fams = tuple(str(x) for x in z["families_all"])
    if fam_name not in all_fams:
        return None
    k = all_fams.index(fam_name)
    lab = z["label"]
    t = z["first_ts"][lab == k]
    return t


def gate(days: tuple[str, ...], min_corr: float = L.MIN_CORR, log=print) -> dict:
    """Family gate (design section 1.1): per-minute correlation with the CSV, combined over the days of a family.

    For each day the UTC offset is the measured one (validation pickle). For each family the minute series of all its
    days are concatenated before the correlation, so a family split over two days is judged once. Returns a dict per
    family with the correlation, the counts and the decision.
    """
    import pandas as pd

    names = L.family_names()
    decisions = {}
    for fam in names:
        ours_parts, csv_parts, rows = [], [], {}
        shifts = {}
        for day in days:
            fa = [a for a in L.families_for_day(day) if a.family == fam]
            if not fa:
                continue
            a = fa[0]
            with open(CACHE / f"{day}_validation.pkl", "rb") as fh:
                val = pickle.load(fh)
            shift = val["shift"]["shift_hours"]
            shifts[day] = shift
            t = _day_series(day, fam)
            if t is None or len(t) == 0:
                continue
            ours_parts.append(pd.Series(1, index=t // 60_000_000).groupby(level=0).sum())
            cnt, info = L.csv_minutes(str(Path("data/cicids2018/raw/data") / a.csv_file), a.csv_label, a.csv_port)
            # shift each day's CSV to UTC minutes so that days can be concatenated on one axis
            csv_parts.append((cnt, shift, info))
            rows[day] = {"ours_flows": int(len(t)), "csv_rows": int(cnt.sum()), "csv_truncated": info["csv_rows_truncated"]}
        if not ours_parts:
            decisions[fam] = {"decision": "dropped", "reason": "no flows", "days": rows}
            continue
        ours = pd.concat(ours_parts).groupby(level=0).sum()
        csv_utc = pd.concat([c.set_axis(c.index + int(round(s * 60))) for c, s, _ in csv_parts]).groupby(level=0).sum()
        # correlation on UTC minutes: shift the CSV counts by the measured offset of each day (above)
        r = L._corr(ours, csv_utc, 0)
        keep = bool(np.isfinite(r) and r >= min_corr)
        decisions[fam] = {"decision": "kept" if keep else "dropped",
                          "reason": "" if keep else f"per-minute correlation {r:.3f} < {min_corr}",
                          "corr": float(r), "ours_flows": int(ours.sum()), "csv_rows": int(csv_utc.sum()),
                          "shift_hours": shifts, "days": rows}
        log(f"  gate {fam}: corr {r:.4f} -> {decisions[fam]['decision']}")
    return decisions


def load_dataset(days: tuple[str, ...], keep: tuple[str, ...], root: Path = CACHE) -> dict:
    """Concatenated cache of the given days restricted to the kept families (layout of ``build.load_cache``)."""
    parts = [load_day_filtered(d, keep, root) for d in days]
    out = {"X": np.vstack([p["X"] for p in parts])}
    for k in ("label", "label_drop", "connection", "k1", "k2", "first_ts", "n_packets"):
        out[k] = np.concatenate([p[k] for p in parts])
    out["day"] = np.concatenate([np.full(len(p["label"]), i, dtype=np.int8) for i, p in enumerate(parts)])
    pool_rows, off_all, pool_off = [], [np.zeros(1, dtype=np.int64)], 0
    for p in parts:
        pr = p["pool_row"].copy()
        pr[pr >= 0] += pool_off
        pool_rows.append(pr)
        off = p["pkt_off"]
        off_all.append(off[1:] + off_all[-1][-1])
        pool_off += len(off) - 1
    out["pool_row"] = np.concatenate(pool_rows)
    out["pkt_off"] = np.concatenate(off_all)
    for c in PKT_DTYPES:
        out[f"pkt_{c}"] = np.concatenate([p[f"pkt_{c}"] for p in parts])
    out["features"] = E.FEATURES
    out["families"] = (L.BENIGN,) + tuple(keep)
    return out
