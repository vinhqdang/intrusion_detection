"""Rule-based labels for CSE-CIC-IDS2018 packets, and their validation against the CIC CSVs (design/design_pcap2.md 1.1).

The 2018 CSVs carry no source address or flow id, so the CIC-IDS2017 table join does not apply. A flow is an attack
when its initiator is the attacker of a family, its responder is the victim, its destination port is the family's
port, and its first packet falls in the attack window. Attackers, ports and windows are read from the traffic (the
busiest attacker-to-victim bursts on the attack port). The evidence behind each window (SYN counts per attacker on
the attack port inside and outside the window, from the captures) is written by ``write_attack_windows`` to
``results/pcap2018/attack_windows.csv``. The processed CSV is used only for validation.

CSV timestamps are local time on a 12-hour clock without AM/PM (hours 1 to 12 only). Hours 1 to 7 are read as 13 to 19;
hours 8 to 12 are kept. The UTC offset is measured by ``measure_shift`` (UTC minus local, hours), not assumed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from .extract import TCP

BENIGN = "BENIGN"
CSV_TRUNCATION_ROWS = (1_048_574, 1_048_575)     # the CSVs stop at the spreadsheet row limit
MIN_CORR = 0.8                                   # gate: per-minute correlation with the CSV


@dataclass(frozen=True)
class Attack:
    family: str          # family name used in the study
    day: str             # capture day (archive folder)
    csv_file: str        # processed CSV that carries the label
    csv_label: str       # label text in that CSV
    csv_port: int        # destination port written in the CSV
    attacker: str | tuple[str, ...]   # one address, or the infected hosts of a botnet
    victim: str
    port: int            # destination port of the attack flows (as observed in the traffic)
    start_utc: str       # inclusive, "YYYY-MM-DD HH:MM:SS"
    end_utc: str         # exclusive


ATTACKS = (
    Attack("FTP-BruteForce", "Wednesday-14-02-2018", "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",
           "FTP-BruteForce", 21, "18.221.219.4", "172.31.69.25", 21, "2018-02-14 14:33:00", "2018-02-14 16:11:00"),
    Attack("SSH-Bruteforce", "Wednesday-14-02-2018", "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv",
           "SSH-Bruteforce", 22, "13.58.98.64", "172.31.69.25", 22, "2018-02-14 18:01:00", "2018-02-14 19:33:00"),
    Attack("GoldenEye", "Thursday-15-02-2018", "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
           "DoS attacks-GoldenEye", 80, "18.219.211.138", "172.31.69.25", 80, "2018-02-15 13:27:00",
           "2018-02-15 13:58:00"),
    Attack("Slowloris", "Thursday-15-02-2018", "Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv",
           "DoS attacks-Slowloris", 80, "18.217.165.70", "172.31.69.25", 80, "2018-02-15 15:00:00",
           "2018-02-15 15:42:00"),
    Attack("Hulk", "Friday-16-02-2018", "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
           "DoS attacks-Hulk", 80, "18.219.193.20", "172.31.69.25", 80, "2018-02-16 17:45:00",
           "2018-02-16 17:59:00"),
    Attack("SlowHTTPTest", "Friday-16-02-2018", "Friday-16-02-2018_TrafficForML_CICFlowMeter.csv",
           "DoS attacks-SlowHTTPTest", 21, "13.59.126.31", "172.31.69.25", 21, "2018-02-16 14:12:00",
           "2018-02-16 15:06:00"),
    Attack("BruteForce-Web", "Thursday-22-02-2018", "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
           "Brute Force -Web", 80, "18.218.115.60", "172.31.69.28", 80, "2018-02-22 14:13:00", "2018-02-22 15:24:00"),
    Attack("BruteForce-XSS", "Thursday-22-02-2018", "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
           "Brute Force -XSS", 80, "18.218.115.60", "172.31.69.28", 80, "2018-02-22 17:51:00", "2018-02-22 18:29:00"),
    Attack("SQLInjection", "Thursday-22-02-2018", "Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv",
           "SQL Injection", 80, "18.218.115.60", "172.31.69.28", 80, "2018-02-22 20:14:00", "2018-02-22 20:28:00"),
    Attack("BruteForce-Web", "Friday-23-02-2018", "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv",
           "Brute Force -Web", 80, "18.218.115.60", "172.31.69.28", 80, "2018-02-23 14:04:00", "2018-02-23 15:03:00"),
    Attack("BruteForce-XSS", "Friday-23-02-2018", "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv",
           "Brute Force -XSS", 80, "18.218.115.60", "172.31.69.28", 80, "2018-02-23 17:01:00", "2018-02-23 18:11:00"),
    Attack("SQLInjection", "Friday-23-02-2018", "Friday-23-02-2018_TrafficForML_CICFlowMeter.csv",
           "SQL Injection", 80, "18.218.115.60", "172.31.69.28", 80, "2018-02-23 19:05:00", "2018-02-23 19:18:00"),
    Attack("Bot", "Friday-02-03-2018", "Friday-02-03-2018_TrafficForML_CICFlowMeter.csv", "Bot", 8080,
           tuple("172.31.69.%d" % i for i in (6, 8, 10, 12, 14, 17, 23, 26, 29, 30)), "18.219.211.138", 8080,
           "2018-03-02 14:13:00", "2018-03-02 19:55:00"),
)


def _ip(s: str) -> int:
    return int.from_bytes(bytes(int(x) for x in s.split(".")), "big")


def utc_us(text: str) -> int:
    return int(pd.Timestamp(text).value // 1000)


def families_for_day(day: str) -> tuple[Attack, ...]:
    return tuple(a for a in ATTACKS if a.day == day)


def family_names() -> tuple[str, ...]:
    seen = []
    for a in ATTACKS:
        if a.family not in seen:
            seen.append(a.family)
    return tuple(seen)


def rule_codes(day: str, src, dst, dport, proto, first_ts, names: tuple[str, ...]) -> np.ndarray:
    """Family code per flow (index into ``names``, 0 benign). Flows are described by their initiator endpoints.

    ``names`` lists the family names in order, starting with BENIGN. Families of the day not in ``names`` (dropped at
    the gate) are coded -1 so that their flows are excluded, never labelled benign.
    """
    src = np.asarray(src, np.int64)
    dst = np.asarray(dst, np.int64)
    dport = np.asarray(dport, np.int64)
    proto = np.asarray(proto, np.int64)
    t = np.asarray(first_ts, np.int64)
    code = np.zeros(len(src), dtype=np.int64)
    for a in families_for_day(day):
        lo, hi = utc_us(a.start_utc), utc_us(a.end_utc)
        att = a.attacker if isinstance(a.attacker, tuple) else (a.attacker,)
        m = (np.isin(src, [_ip(x) for x in att]) & (dst == _ip(a.victim)) & (dport == a.port) & (proto == TCP)
             & (t >= lo) & (t < hi))
        if a.family not in names:
            code[m] = -1
        else:
            code[m] = names.index(a.family)
    return code


# ----------------------------------------------------------------------------- CSV validation
def csv_minutes(path: str, csv_label: str, csv_port: int) -> tuple[pd.Series, dict]:
    """Per-minute counts (local time, epoch minutes) of the CSV rows with one label and destination port.

    Also returns the row count and the first/last row time of the file, to report truncation.
    """
    d = pd.read_csv(path, usecols=["Dst Port", "Timestamp", "Label"], dtype=str)
    rows = int(len(d))
    t = pd.to_datetime(d["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
    hour = t.dt.hour
    fix = hour.between(1, 7)
    t = t.where(~fix, t + pd.Timedelta(hours=12))
    sel = (d["Label"] == csv_label) & (d["Dst Port"] == str(csv_port)) & t.notna()
    minutes = (t[sel].astype("datetime64[s]").astype(np.int64) // 60)
    counts = pd.Series(1, index=minutes.to_numpy()).groupby(level=0).sum()
    info = {"csv_rows": rows, "csv_rows_truncated": rows in CSV_TRUNCATION_ROWS,
            "csv_label_rows": int(sel.sum()), "csv_first_row": str(t.iloc[0]), "csv_last_row": str(t.iloc[-1]),
            "csv_unparsed_rows": int(t.isna().sum())}
    return counts, info


def measure_shift(ours_minutes: pd.Series, csv_counts: pd.Series, hours=range(-13, 14)) -> dict:
    """UTC minus local offset (hours) that maximises the correlation of per-minute counts.

    ``ours_minutes``: per-minute counts of our flows on UTC epoch minutes; ``csv_counts``: per-minute counts of the CSV
    on local epoch minutes. A candidate shift s maps our UTC minute m to local minute m - 60 s.
    """
    best = None
    rows = []
    for h in hours:
        r = _corr(ours_minutes, csv_counts, h * 60)
        rows.append((h, r))
        if np.isfinite(r) and (best is None or r > best[1]):
            best = (h, r)
    return {"shift_hours": best[0] if best else float("nan"), "corr_at_shift": best[1] if best else float("nan"),
            "grid": {h: round(float(r), 4) for h, r in rows if np.isfinite(r)}}


def _corr(ours: pd.Series, csv: pd.Series, shift_minutes: int) -> float:
    if len(ours) == 0 or len(csv) == 0:
        return float("nan")
    o = ours.copy()
    o.index = o.index - shift_minutes                 # UTC minute to local minute
    lo = min(o.index.min(), csv.index.min()) - 30
    hi = max(o.index.max(), csv.index.max()) + 30
    grid = np.arange(lo, hi + 1)
    a = o.reindex(grid, fill_value=0).to_numpy(float)
    b = csv.reindex(grid, fill_value=0).to_numpy(float)
    if a.std() == 0 or b.std() == 0:
        return float("nan")
    return float(np.corrcoef(a, b)[0, 1])


def validate_family(ours_utc_us: np.ndarray, csv_counts: pd.Series, shift_hours: float) -> dict:
    """Per-minute correlation of our family flows with the CSV counts, at the given UTC offset (hours)."""
    o = pd.Series(1, index=(np.asarray(ours_utc_us, np.int64) // 60_000_000)).groupby(level=0).sum()
    r = _corr(o, csv_counts, int(round(shift_hours * 60)))
    return {"ours_flows": int(len(ours_utc_us)), "csv_rows": int(csv_counts.sum()),
            "corr": r, "minutes_ours": int(len(o)), "minutes_csv": int(len(csv_counts))}


# ----------------------------------------------------------------------------- window evidence
RAW = Path("data/pcap2018/raw")
CACHE = Path("data/pcap2018/cache")
WINDOWS_OUT = Path("results/pcap2018/attack_windows.csv")


def write_attack_windows(out: Path = WINDOWS_OUT, log=print) -> pd.DataFrame:
    """Evidence of every attack window: per attacker, the SYN openers (SYN without ACK) on the attack port to the
    victim, inside the window and outside it on the same captures, and the SYNs of all sources to that port inside the
    window. Times: UTC from ``ATTACKS``; local time is UTC minus the UTC offset measured for the day (validation files).
    The victim captures of each day and, for Bot, the captures of the infected hosts are read."""
    import pickle

    from .build2018 import VICTIM_MEMBERS, extra_members, safe_name
    from .labeliot import syn_table

    rows = []
    for day in dict.fromkeys(a.day for a in ATTACKS):
        shift = float(pickle.load(open(CACHE / f"{day}_validation.pkl", "rb"))["shift"]["shift_hours"])
        names = list(VICTIM_MEMBERS.get(day, ())) + list(extra_members(day))
        parts = []
        for n in names:
            t = syn_table(str(RAW / day / safe_name(n)))
            parts.append(pd.DataFrame({"src": t["src"].astype(np.int64), "dst": t["dst"].astype(np.int64),
                                       "dport": t["dport"], "ts": t["ts"]}))
            log(f"  {day} {n}: {len(t['src']):,} SYN openers")
        syn = pd.concat(parts, ignore_index=True)
        for a in families_for_day(day):
            lo, hi = utc_us(a.start_utc), utc_us(a.end_utc)
            att = a.attacker if isinstance(a.attacker, tuple) else (a.attacker,)
            on = syn[(syn["dst"] == _ip(a.victim)) & (syn["dport"] == a.port)]
            inwin = on[(on["ts"] >= lo) & (on["ts"] < hi)]
            all_in = int(len(inwin))
            for x in att:
                mine = on[on["src"] == _ip(x)]
                mine_in = int(((mine["ts"] >= lo) & (mine["ts"] < hi)).sum())
                rows.append({
                    "family": a.family, "day": day, "attacker": x, "victim": a.victim, "port": a.port,
                    "window_start_utc": a.start_utc, "window_end_utc": a.end_utc,
                    "window_start_local": str(pd.Timestamp(a.start_utc) - pd.Timedelta(hours=shift)),
                    "window_end_local": str(pd.Timestamp(a.end_utc) - pd.Timedelta(hours=shift)),
                    "utc_minus_local_h": shift,
                    "syn_attacker_in_window": mine_in,
                    "syn_attacker_outside_window": int(len(mine)) - mine_in,
                    "syn_all_sources_in_window": all_in,
                    "attacker_share_of_window_syn": (mine_in / all_in) if all_in else float("nan"),
                })
            log(f"  {a.family} ({day}): {len(att)} attacker(s), {all_in:,} SYN openers to {a.victim}:{a.port} in window")
    df = pd.DataFrame(rows)
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    return df


if __name__ == "__main__":
    print(write_attack_windows(log=lambda m: print(m, flush=True)).to_string(), flush=True)
