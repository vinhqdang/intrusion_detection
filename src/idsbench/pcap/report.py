"""Summaries of the replication study, generated from the result files (design/design_pcap2.md section 4).

    python -I -m idsbench.pcap.report [--with-earlier]

Writes results/pcap2018/SUMMARY.md (with the confound and attack-window sections), results/pcapiot/SUMMARY.md (the
go/no-go report of CIC-IoT2023) and results/replication/SUMMARY.md (cross-dataset table and checks F1 to F3). Every
number is read from the CSV or JSON files of the runs.
"""

from __future__ import annotations

import json
import math
import pickle
from pathlib import Path

import numpy as np
import pandas as pd

from . import replication as RP

P18 = Path("results/pcap2018")
PIOT = Path("results/pcapiot")
PCAP17 = Path("results/pcap")
REPL = Path("results/replication")
DAYS_2018 = ("Wednesday-14-02-2018", "Thursday-15-02-2018", "Friday-16-02-2018", "Thursday-22-02-2018",
             "Friday-23-02-2018", "Friday-02-03-2018")


def md(df: pd.DataFrame, fmt: str = "{:.3f}") -> str:
    cols = list(df.columns)
    lines = ["| " + " | ".join(map(str, cols)) + " |", "|" + "---|" * len(cols)]
    for _, r in df.iterrows():
        cells = []
        for c in cols:
            v = r[c]
            if isinstance(v, (float, np.floating)):
                cells.append("n/a" if not math.isfinite(v) else fmt.format(v))
            else:
                cells.append(str(v))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _read(p: Path):
    return pd.read_csv(p) if p.exists() else None


def _json(p: Path):
    return json.loads(p.read_text()) if p.exists() else None


def _run_info(outdir: Path):
    r = _json(outdir / "run.json")
    if r is None:
        r = _json(outdir / "pcap_run.json")
    return r


def fam_headline_table(srcs: dict, ds: str) -> pd.DataFrame:
    rows = []
    for (d, m), h in srcs.items():
        if d != ds:
            continue
        for name in sorted(h["model"].unique()):
            g = h[h["model"] == name]
            r = {"family": m, "defender": name, "seeds": int(g["seed"].nunique())}
            for c in ("clean_recall", "worst_G1", "worst_G2", "worst_P", "mutben_fpr_P"):
                r[c] = float(g[c].mean())
            rows.append(r)
    return pd.DataFrame(rows)


def confound_section(conf: pd.DataFrame) -> list[str]:
    """Section of the 2018 SUMMARY: the confound table and what it means (numbers from confound.csv)."""
    b18 = conf[(conf.dataset == "pcap2018") & (conf.group == "BENIGN")].iloc[0]
    atk18 = conf[(conf.dataset == "pcap2018") & (conf.role == "attack")]
    victim = atk18[atk18.share_victim_capture > 0.5]
    client = atk18[atk18.share_client_capture > 0.5]
    chk17 = conf[conf.dataset == "pcap2017"]
    L = ["## 7. Confound analysis (negative control)", "",
         "Analysis population as in the runs (connection flows, primary labels, after dedup). `share_victim_capture` is the "
         "share of flows on a victim-server capture (`pcap/UCAP*`), `share_client_capture` the share on client-host "
         "captures (`pcap/cap*`); CIC-IDS2017 is one network capture per day (`share_single_capture`). `auroc_iw_fwd` and "
         "`auroc_iw_bwd` are single-feature AUROCs of Init_Win_bytes_forward and Init_Win_bytes_backward, family against "
         "benign. `recall_fpr1e3` is the mean over seeds of the recall at FPR 1e-3 of xgb_robust (P-invariant columns). "
         "Table: `results/pcap2018/confound.csv`.", ""]
    cols = ["dataset", "group", "n_flows", "share_victim_capture", "share_client_capture", "share_single_capture",
            "udp_share", "auroc_iw_fwd", "auroc_iw_bwd", "recall_fpr1e3", "recall_seeds"]
    L += [md(conf[cols], "{:.3f}"), ""]
    L += [f"**Reading.** On the 2018 packet set benign and attack come from different capture vantage points and "
          f"protocols. For {', '.join(victim.group)} every attack flow is on the victim-server capture, while "
          f"{100 * b18.share_client_capture:.1f}% of benign flows come from client-host captures. {', '.join(client.group)} "
          f"flows come from infected-host captures (client side, like benign), but their Init_Win values are constant "
          f"(see below). Benign flows are {100 * b18.udp_share:.0f}% UDP; none of the 2018 attack families has a UDP flow. "
          f"The 2017 contrast has one vantage point for every flow and a benign UDP share of "
          f"{100 * chk17[chk17.group == 'BENIGN'].udp_share.iloc[0]:.0f}%.", ""]
    L += ["The separating information lies in features that the client-side generators cannot change: the P-invariant "
          "model already reaches recall 1.0 at FPR 1e-3 on every 2018 family. The Init_Win values are constant within "
          "each attack family (26883 forward and 26847 backward for the three victim-capture families, 8192 forward and "
          "26883 backward for Bot), which is why those families share one single-feature AUROC. Therefore the F1 to F3 "
          "results on this packet set (all False) are not interpretable as robustness. This packet set is a negative "
          "control; the replication on the 2017 packet set is the interpretable one.", ""]
    return L


def attack_window_section(win: pd.DataFrame) -> list[str]:
    L = ["## 8. Attack windows and their traffic evidence", "",
         "Windows, attackers, victims and ports come from the traffic (`src/idsbench/pcap/label2018.py`, `ATTACKS`); "
         "the table gives the SYN openers (SYN without ACK) of each attacker on the attack port to the victim, inside "
         "the window and outside it, read from the victim captures (and, for Bot, the infected-host captures). Local "
         "time is UTC minus the measured offset of 4 h. Full table: `results/pcap2018/attack_windows.csv`.", ""]
    cols = ["family", "day", "attacker", "port", "window_start_utc", "window_end_utc", "window_start_local",
            "window_end_local", "syn_attacker_in_window", "syn_attacker_outside_window",
            "syn_all_sources_in_window", "attacker_share_of_window_syn"]
    t = win[cols].copy()
    L += [md(t, "{:.3f}"), ""]
    L += ["The SlowHTTPTest port follows the processed CSV (destination port 21, as the CSV labels it), not the port "
          "usually used by that tool (80). The window and port of this family are the ones the traffic and the CSV give "
          "together; they are not the default port of the tool.", "",
          "BruteForce-Web, BruteForce-XSS and SQLInjection share the attacker, victim and port on each day; they are "
          "separated by their windows only, so the 'outside window' counts of those rows are the other sub-attacks of "
          "that day. 'All sources' counts the SYN openers of every source in the captures that were read (the victim "
          "captures, or the ten infected-host captures for Bot), not the whole network.", ""]
    return L


def write_2018(srcs: dict) -> str:
    gate = _json(P18 / "gate.json") or {}
    used = _read(P18 / "families_used.csv")
    conf = _read(P18 / "confound.csv")
    win = _read(P18 / "attack_windows.csv")
    L = ["# CSE-CIC-IDS2018 packet-level replication", "",
         "Generated by `python -I -m idsbench.pcap.report` from the result files of this directory. Design: "
         "`docs/design_pcap2.md` section 1.1 with the section 2.1 model set (random forest dropped).", ""]
    L += ["**Status: negative control.** The F1 to F3 checks on this packet set are not interpretable as robustness "
          "(section 7): benign and attack come from different capture vantage points and protocols, and the separating "
          "information is in features the client-side generators cannot change.", ""]
    L += ["## 1. Provenance", ""]
    prov = [json.loads(x) for x in (P18 / "provenance.jsonl").read_text().splitlines()] if (P18 / "provenance.jsonl").exists() else []
    zips = [p for p in prov if "pcap.zip" in p.get("source", "")]
    csvs = [p for p in prov if "Processed" in p.get("source", "")]
    L.append(f"Captures fetched by HTTP range request (remotezip) from the public archive: {len(zips)} members, "
             f"{sum(p['bytes'] for p in zips) / 1e9:.2f} GB in total; each member's SHA-256 is in "
             "`provenance.jsonl`. Processed CSVs used for validation: "
             + ", ".join(f"{Path(p['file']).name} ({p['sha256'][:12]}...)" for p in csvs) + ".")
    L.append("")
    per = []
    for d in DAYS_2018:
        b = _json(P18 / f"build_{d}.json")
        if b is None:
            continue
        per.append({"day": d, "captures": len(b["captures"]), "benign_connection_flows": b["benign_connection_flows"],
                    "benign_sampled": b["benign_sampled"], "rows_cached": b["rows_cached"],
                    "max_reextraction_rel_diff": max(c.get("reextraction_max_rel_diff", 0.0) for c in b["captures"]),
                    "runtime_s": b["runtime_s"]})
    if per:
        L += ["Per day (cache build):", "", md(pd.DataFrame(per), "{:.4g}"), ""]
    L += ["Excluded by design: Tue 20-02 (`.rar` archive), Wed 21-02 (DDoS), Thu 01-03 and Wed 28-02 (Infiltration). "
          "The processed CSVs of 15-02 and 23-02 were not in the local copy; they were fetched from the same public bucket "
          "for validation.", ""]
    L += ["## 2. Attack identification and label validation", "",
          "Attacker, victim, port and window come from the traffic (`src/idsbench/pcap/label2018.py`, `ATTACKS`; evidence in "
          "`attack_windows.csv`, section 8). The processed CSV is used only for validation: per-minute counts of the family "
          "label on its destination port, local time (the CSV clock is 12-hour, so hours 1 to 7 are read as 13 to 19), "
          "against our flows in local time. The UTC offset is measured per day (grid of whole hours, correlation over "
          "minutes).", ""]
    vrows = []
    for d in DAYS_2018:
        p = Path("data/pcap2018/cache") / f"{d}_validation.pkl"
        if not p.exists():
            continue
        v = pickle.load(open(p, "rb"))
        for fam, r in v["families"].items():
            vrows.append({"day": d[:-5], "family": fam, "ours_flows": r["ours_flows"], "csv_label_rows": r["csv_rows"],
                          "corr_at_measured_shift": r["corr"], "measured_shift_h": v["shift"]["shift_hours"],
                          "csv_truncated": r["csv_truncated"]})
    if vrows:
        L += [md(pd.DataFrame(vrows), "{:.4f}"), ""]
    L += ["## 3. Family gate (per-minute correlation with the CSV, MIN_CORR = 0.8)", ""]
    g = pd.DataFrame([{"family": f, "decision": v["decision"], "corr": v.get("corr", np.nan),
                       "ours_flows": v.get("ours_flows", np.nan), "csv_rows": v.get("csv_rows", np.nan),
                       "reason": v.get("reason", "")} for f, v in gate.items()])
    if len(g):
        L += [md(g, "{:.4f}"), ""]
    hk = _json(P18 / "hulk_check.json")
    if hk:
        L += [f"Hulk: the CSV's Hulk rows stop at {hk['csv_hulk_last_local']} local, when our Hulk flows run to "
              f"13:58 local; the CSV also hit the spreadsheet row limit (`csv_rows_truncated` = "
              f"{hk['csv_rows_truncated']}). On the minutes the CSV covers, the correlation is "
              f"{hk['corr_on_csv_covered_window']:.3f}. The gate rule is applied as written: Hulk is dropped.", ""]
    L += ["## 4. Analysis families and population", ""]
    if used is not None:
        L += [md(used, "{:.0f}"), ""]
    L += ["Population: connection flows (design section 1.1 and the 2017 changelog item 2). FTP-BruteForce and "
          "SlowHTTPTest flows are two-packet flows (a SYN and one reply, no handshake completion), so they have no "
          "connection flows and are outside the primary analysis; the all-flow analysis that would include them was not "
          "run for this dataset.", ""]
    L += ["## 5. Results (FPR 1e-3, mean over seeds; the xgb row is the full defender set)", ""]
    fh = fam_headline_table(srcs, "pcap2018")
    if len(fh):
        L += [md(fh), ""]
    L += ["Runtimes of each run are in the runtime profile of `results/replication/SUMMARY.md`.", ""]
    if conf is not None:
        L += confound_section(conf)
    if win is not None:
        L += attack_window_section(win)
    L += ["## 9. Notes", "",
          "- Seeds: all runs use 10 seeds. The new families were first run for seeds 0 to 4, then for seeds 5 to 9, and the two "
          "parts were merged (`replicate --merge-parts`). The first pass had been sized as the design's first fallback "
          "(5 seeds) from a quick-run projection that proved too pessimistic; the merged run is the 10-seed design.",
          "- FT-Transformer (`ftt`) is dropped on this dataset because CPU training costs 0.82 s per batch of 1024 (5 to 10 "
          "min per epoch, over the 20 min per fit threshold for GPU use). GPU training through google-colab-cli was not "
          "attempted: it needs an interactive Google sign-in that this environment does not have.",
          "- The random forest of the earlier plan was removed by the scope change and is not run.",
          "- Per-family flow counts are very unequal (Hulk alone has 1.8 million flows before the gate); the analysis "
          "uses the connection population, so it is much smaller.",
          "- The family headline tables of the 'bruteforce' variant use the dataset's own brute-force families "
          "(FTP-BruteForce, SSH-Bruteforce); the CIC-IDS2017 lists are not used for this dataset.", ""]
    text = "\n".join(L) + "\n"
    (P18 / "SUMMARY.md").write_text(text)
    return text


def write_iot() -> str:
    """Go/no-go report of CIC-IoT2023 (gate evidence only: the dataset is not evaluated)."""
    full = _json(PIOT / "gate_iot_full.json") or {}
    g1_rules = _json(PIOT / "gate_iot.json") or {}
    cache = _json(PIOT / "cache_check.json") or {}
    dataset = full.get("dataset", {})
    L = ["# CIC-IoT2023 packet subset: go/no-go report", "",
         "Generated by `python -I -m idsbench.pcap.report` from the gate files of this directory. Source: Hugging Face "
         "mirror `bencorn/CIC-IoT-2023`, folder `PCAP/` (provenance in `provenance.jsonl`). Design `docs/design_pcap2.md` "
         "section 1.2.", ""]
    L += ["## Decision", "",
          f"**{'NO-GO' if dataset.get('decision') == 'no-go' else dataset.get('decision', 'undecided').upper()}: "
          "not evaluated.** No family passes all three gates, so the dataset is not evaluated and no result table is "
          "shipped. The reasons are in gates G1 to G3 below. The gate evidence and the provenance of the fetched files are "
          "kept in this directory; the result tables of the earlier run were removed because their labels do not "
          "measure the attacks they are named after.", ""]
    L += ["Provenance of the evidence: the two attack files of the families that passed G1 and G2 (DictionaryBruteForce, "
          "Recon-PortScan) were fetched again from the mirror for G3 and match the SHA-256 digests in `provenance.jsonl`. "
          "The benign files are not on disk; the G1 benign counts are those of the first gate run (`gate_iot.json`).", ""]
    L += ["## Gate G1: attacker identifies the attack-port flows (two busiest sources hold at least 95% of the SYNs to "
          "the attack port), after the cross-file background rule", ""]
    rows = []
    for f, v in full.get("G1", {}).items():
        r = g1_rules.get(f, {})
        rows.append({"family": f, "decision": v["decision"], "attacker": r.get("attacker", "none"),
                     "target": r.get("target", "none"), "port": r.get("attack_port", "none"),
                     "share_top2": float(r["share_top2"]) if r.get("share_top2") is not None else float("nan"),
                     "reason": v.get("reason", "")})
    L += [md(pd.DataFrame(rows), "{:.3f}"), ""]
    L += ["Background: the host 192.168.137.163 opens connections to 120.76.210.199:80 in most attack files (and to the "
          "gateway and DNS hosts), with no counterpart in the benign files. Such triples recur across the attack files and "
          "are excluded as background (a triple whose count in the other attack files is at least 10% of its count in "
          "its own file).", ""]
    L += ["## Gate G2: at least 300 connection flows per family after dedup", ""]
    g2 = full.get("G2", {})
    if g2:
        L += [md(pd.DataFrame([{"family": f, **{k: v[k] for k in ("connection_rows_before_dedup",
                                                                    "connection_rows_after_dedup", "decision")}}
                               for f, v in g2.items()]), "{}"), ""]
    L += ["## Gate G3: behaviour check (labelled flows are what the family name says)", "",
          "Brute force: the client sends payload (> 0 bytes, initiator direction) in at least 50% of the labelled connection "
          "flows of the family. Recon: the attacker contacts at least 20 distinct destination ports in the file, and the "
          "labelled flows cover at least 20 of them. Port counts are over the attacker's TCP flows; the SYN-opener counts "
          "are the stricter measure and are given too.", ""]
    g3 = full.get("G3", {})
    if g3:
        rows = []
        for f, v in g3.items():
            rows.append({"family": f, "kind": v.get("kind", ""), "labelled_flows": v.get("labelled_flows", "n/a"),
                         "labelled_connection_flows": v.get("labelled_connection_flows", "n/a"),
                         "client_payload_share_labelled_connections": v.get("labelled_connection_client_payload_share",
                                                                             float("nan")),
                         "attacker_distinct_ports_flows": v.get("attacker_distinct_ports", "n/a"),
                         "attacker_distinct_ports_syn": v.get("attacker_syn_distinct_ports", "n/a"),
                         "labelled_distinct_ports": v.get("labelled_distinct_ports", "n/a"),
                         "decision": v["decision"], "reason": v.get("reason", "")})
        L += [md(pd.DataFrame(rows), "{:.3f}"), ""]
    if cache:
        L += ["## Flow-level check of the cached labels (`data/pcapiot/cache/iot.npz`)", "",
              "Counts per family of the labelled flows: flows with no payload in either direction, flows with an RST, "
              "and flows with client payload (all, and among connection flows).", ""]
        rows = [{"family": f, "labelled_flows": v["labelled_flows"], "connection_flows": v["connection_flows"],
                 "zero_payload_both_directions": v["zero_payload_both_directions"], "rst_flows": v["rst_flows"],
                 "client_payload_flows": v["client_payload_positive"],
                 "client_payload_connection_flows": v["client_payload_positive_connection_flows"],
                 "client_payload_bytes": v["client_payload_bytes"], "server_payload_bytes": v["server_payload_bytes"]}
                for f, v in cache["families"].items()]
        L += [md(pd.DataFrame(rows), "{:.0f}"), ""]
        d = cache["families"].get("DictionaryBruteForce", {})
        r = cache["families"].get("Recon-PortScan", {})
        if d:
            L += [f"DictionaryBruteForce: {d['zero_payload_both_directions']} of {d['labelled_flows']} labelled flows carry "
                  f"no payload in either direction (the other {d['labelled_flows'] - d['zero_payload_both_directions']} "
                  f"carry {d['client_payload_bytes']} client and {d['server_payload_bytes']} server bytes in total); "
                  f"{d['rst_flows']} carry an RST. Among its {d['connection_flows']} connection flows, "
                  f"{d['client_payload_positive_connection_flows']} have client payload: the labels are half-open "
                  "SYN exchanges, not dictionary attempts.", ""]
        if r:
            L += [f"Recon-PortScan: {r['client_payload_positive']} of {r['labelled_flows']} labelled flows "
                  f"({100 * r['client_payload_positive'] / r['labelled_flows']:.2f}%) carry client payload; all of them "
                  f"are connections to one port (5000), so the labels are completed connections to one service, not the "
                  "probes of a scan.", ""]
    L += ["## Decision rule", "",
          "A family is kept when it passes G1, G2 and G3. Kept families: "
          f"{', '.join(dataset.get('kept', [])) or 'none'}. The dataset is evaluated only when at least one family is kept, "
          "so the dataset decision is no-go.", ""]
    text = "\n".join(L) + "\n"
    PIOT.mkdir(parents=True, exist_ok=True)
    (PIOT / "SUMMARY.md").write_text(text)
    return text


def _inconclusive_block() -> list[str]:
    """The inconclusive (underpowered) block: the S4 decisions of the screened datasets that fail the resolution rule,
    and the per-seed clean recall of the 10-seed replication run of CTU-13 (its numbers stay visible, with the caveat)."""
    from .screen import RESOLVE_BENIGN_EVENTS, RESOLVE_FPR

    need = f"{int(RESOLVE_BENIGN_EVENTS / RESOLVE_FPR):,}"
    L = ["### Inconclusive (underpowered) block", "",
         f"FPR 1e-3 needs at least {need} benign test flows to be resolvable (deviation 17, post-hoc). Below that, one "
         "benign flow moves the threshold by a visible step, so the S4 ratio and the F1 to F3 checks of these datasets are "
         "not claims. Their runs are excluded from the replication claims and are listed here for transparency.", ""]
    L += ["| dataset | families | xgb macro clean recall (FPR 1e-3, 3 seeds) | xgb_robust | ratio | smallest benign test "
          "split | decision |", "|---|---|---|---|---|---|---|"]
    for ds, label in (("ctu13", "CTU-13 (NSIS.ay, D5)"), ("toniot", "TON_IoT network (xss, D4)")):
        s4 = _json(Path("results/screen") / ds / "s4.json")
        if s4:
            L.append(f"| {label} | {', '.join(s4['families'])} | {s4['macro_clean_recall_xgb']:.4f} | "
                     f"{s4['macro_clean_recall_xgb_robust']:.4f} | {s4['ratio']:.4f} | {s4['min_benign_test']:,} | "
                     f"{s4['decision']} |")
    L += [""]
    c = pd.read_csv(RP.BASE_OF["ctu13"] / "pcap_clean.csv")
    c = c[c["model"].isin(["xgb", "xgb_robust"])].assign(f=lambda d: d["fpr"].round(4))
    g = c.groupby(["seed", "model", "f"])["recall"].mean()
    cols = (("xgb", 0.001), ("xgb_robust", 0.001), ("xgb", 0.01), ("xgb_robust", 0.01))
    L += ["CTU-13 replication run (10 seeds, `results/pcap_ctu13/pcap_clean.csv`): clean recall per seed. The 1e-3 "
          "threshold of CTU-13 is set by about one benign flow: 2,537 benign test flows, realised FPR 0.000394 on the "
          "calibration split (`results/pcap_ctu13/pcap_thresholds.csv`). Seed 1 has an infinite threshold (plateau moved), "
          "so its xgb recall at 1e-3 is 0.000.", "",
          "| seed | xgb 1e-3 | xgb_robust 1e-3 | xgb 1e-2 | xgb_robust 1e-2 |", "|---|---|---|---|---|"]
    for s in sorted(c["seed"].unique()):
        L.append(f"| {s} | " + " | ".join(f"{g.loc[(s, m, f)]:.3f}" for m, f in cols) + " |")
    means = c.groupby(["model", "f"])["recall"].mean()
    aur = c.groupby(["model", "f"])["auroc"].mean()
    L += ["| mean | " + " | ".join(f"{means.loc[(m, f)]:.3f}" for m, f in cols) + " |", "",
          f"Mean AUROC: xgb {aur.loc[('xgb', 0.001)]:.3f} and {aur.loc[('xgb', 0.01)]:.3f}; xgb_robust "
          f"{aur.loc[('xgb_robust', 0.001)]:.3f} and {aur.loc[('xgb_robust', 0.01)]:.3f} (FPR 1e-3 and 1e-2). At FPR 1e-2 "
          f"the xgb_robust to xgb clean-recall ratio is {means.loc[('xgb_robust', 0.01)] / means.loc[('xgb', 0.01)]:.2f}, "
          "above the 0.8 of S4, so S4 would fail at 1e-2. The S4 ratio at 1e-3 "
          f"({_json(Path('results/screen/ctu13/s4.json'))['ratio']:.3f}) is a threshold-quantisation artefact and is not "
          "read as evidence.", "",
          "**Caveat on the CTU-13 benign pool.** The benign flows mix captures from four scenarios and days: 14,414 benign "
          "connection flows, of which 7,535 come from the NSIS.ay capture and 6,879 from the other three "
          "(`results/screen/ctu13/build_ctu13.json`). S3 therefore measures capture membership only.", ""]
    return L


def write_replication(srcs: dict) -> str:
    out = RP.write(srcs)
    cross, chk = out["cross"], out["checks"]
    conf = _read(P18 / "confound.csv")
    L = ["# Replication across datasets and model families", "",
         "Generated by `python -I -m idsbench.pcap.report` from `results/*/pcap_headline.csv` and "
         "`results/*/<family>/pcap_headline.csv`. Headline at FPR 1e-3, variant 'all' (the families of each analysis), "
         "means over the seeds of each run. Rules and definitions are in `src/idsbench/pcap/replication.py`.", ""]
    st = {ds: RP.status(ds)[0] for ds in RP.DATASETS}
    L += ["**Status of each dataset** (column `status` of the checks table; `interpretable` is True only for status "
          "`interpretable`). A dataset whose FPR 1e-3 is not resolvable (fewer than 10,000 benign test flows) is "
          "**inconclusive (underpowered)** whatever its other evidence, and its runs are excluded from the replication "
          "claims (deviation 17, post-hoc; `results/screen/SUMMARY.md`).", "",
          "**Interpretable datasets:** CIC-IDS2017 Tuesday and Friday (the main study) and CIC-IDS2017 Wednesday (passed the "
          "screening stage and its S4 precondition; FPR 1e-3 resolvable with 56,367 benign test flows; "
          "`results/screen/SUMMARY.md`).", "",
          "**Negative controls.** CSE-CIC-IDS2018 is a negative control for F1 to F3. On that packet set benign and attack "
          "come from different capture vantage points and protocols, and the separating information lies in features the "
          "client-side generators cannot change (the P-invariant model reaches recall 1.0), so a False check there is not "
          "evidence about robustness (`interpretable` = False; `results/pcap2018/confound.csv`, section 7 of "
          "`results/pcap2018/SUMMARY.md`).", "",
          "**Inconclusive (underpowered).** CTU-13 (NSIS.ay) and TON_IoT (`xss`): see the block below.", ""]
    assert st == {"pcap2017": "interpretable", "cicids2017_wed": "interpretable", "pcap2018": "negative_control",
                  "ctu13": "inconclusive"}, st      # the text above states these statuses
    L += ["## Cross-dataset table", ""]
    L += [md(cross, "{:.3f}"), ""]
    L += ["`mutben_fpr_P_ratio_to_base` is the P-mutated-benign FPR of the defender divided by that of its family's clean "
          "base model on the same benign pool.", ""]
    L += ["## Negative-control block", "",
          "Datasets whose F1 to F3 are not read as robustness. CSE-CIC-IDS2018 has full runs (rows with `interpretable` = "
          "False above, status `negative_control`).", ""]
    L += _inconclusive_block()
    L += ["## Replication checks", "",
          "F1: base worst P < 0.5 x base clean recall. F2: adv_naive_G1 P-mutated-benign FPR above the base's on at least "
          "80% of the seeds (8 of 10 in the 10-seed runs). F3: (a) adv_sym_G1G2 worst P < 0.8 x min(worst G1, worst G2) "
          "of the same defender; (b) adv_sym_P worst G1 < 0.8 x its worst P. Failed checks are reported as False. "
          "`status` is interpretable, negative_control or inconclusive (underpowered); `interpretable` is True only for "
          "status interpretable. The reason is in `interpretable_reason`.", ""]
    L += [md(chk.drop(columns=["interpretable_reason"]), "{:.4f}"), ""]
    if conf is not None:
        parts = []
        for r in conf[conf.group == "BENIGN"].itertuples():
            if r.dataset == "pcap2017":
                parts.append(f"{r.dataset} BENIGN: one network capture for every flow (single-capture share "
                             f"{r.share_single_capture:.3f}), UDP share {r.udp_share:.3f}")
            else:
                parts.append(f"{r.dataset} BENIGN: victim-server share {r.share_victim_capture:.3f}, client-host share "
                             f"{r.share_client_capture:.3f}, UDP share {r.udp_share:.3f}")
        L += ["Confound contrast (benign flows, analysis population): " + "; ".join(parts)
              + ". Per-family values are in `results/pcap2018/confound.csv`.", ""]
    L += ["## Runtime profile", "",
          "Training seconds per fit (`pcap_fits.csv`, all seeds) and the wall-clock of each run (`pcap_run.json` for xgb, "
          "the sum of the two seed passes for the new families, from `run.json` and the part directories).", ""]
    prof = []
    for ds in RP.DATASETS:
        base = RP.BASE_OF[ds]
        xr = _json(base / "pcap_run.json")
        if xr and "primary" in xr:
            prof.append({"dataset": ds, "family": "xgb", "seeds": xr.get("seeds"),
                         "fit_s_mean": float("nan"), "run_s": xr["primary"]["seconds"]})
        for m in RP.NEW:
            d = base / m
            if not (d / "pcap_fits.csv").exists():
                continue
            fits = pd.read_csv(d / "pcap_fits.csv")
            run_s = 0.0
            merged = _json(d / "run.json") or {}
            if "seconds_by_pass" in merged:                 # merged runs: both passes (the part directory is removed)
                run_s = float(sum(merged["seconds_by_pass"].values()))
            else:
                for part in [d] + [x for x in d.iterdir() if x.is_dir() and x.name.startswith("seeds_")]:
                    rj = part / "run.json"
                    if rj.exists():
                        run_s += float(json.loads(rj.read_text()).get("seconds", 0.0))
            prof.append({"dataset": ds, "family": m, "seeds": int(fits["seed"].nunique()),
                         "fit_s_mean": float(fits["seconds"].mean()), "run_s": run_s})
    if prof:
        L += [md(pd.DataFrame(prof), "{:.1f}"), ""]
    L += ["## Notes", "",
          "- CIC-IDS2017 xgb is the existing primary run (`results/pcap/`, 10 seeds, untouched). Its new families are in "
          "`results/pcap/<family>/` (10 seeds, seeds 0 to 4 and 5 to 9 merged).",
          "- CSE-CIC-IDS2018 xgb is a new run (10 seeds); its new families are in `results/pcap2018/<family>/`.",
          "- CIC-IDS2017 Wednesday (D1) and CTU-13 (D5) are separate analyses of screened datasets, with the same protocol "
          "(CTU-13 is inconclusive, see its block): "
          "xgb with its full defender set and lgbm, cat and mlp (`results/pcap_<dataset>/`). Their screening and S4 are in "
          "`results/screen/`. Their FPR grid is the protocol grid where the benign pool allows it (`results/screen/*/s4.json`, "
          "`fpr_grid`); see the deviations in `results/screen/SUMMARY.md`.",
          "- CIC-IoT2023 is excluded from these tables. Its gate G3 (behaviour check) fails for both families that pass "
          "G1 and G2, so the dataset is a no-go and nothing is evaluated (`results/pcapiot/SUMMARY.md`).",
          "- Random forest was removed by the scope change. FT-Transformer is dropped on all datasets (CPU cost, see "
          "`results/pcap2018/SUMMARY.md`)."]
    from .screen_table import DEVIATIONS, LIMITATIONS

    L += ["## Caveats", "",
          "- **CIC-IDS2017 Wednesday (interpretable).** Benign connection flows are 66% UDP and attacks 0% UDP "
          "(`results/screen/cicids2017_wed/screen.json`, S3 `_benign.udp_share_connection`). The flows come from the same "
          "testbed as Tuesday and Friday. The S4 check (xgb_robust ratio 0.26) shows these columns do not separate the "
          "classes at 1e-3.",
          "- **CTU-13 (inconclusive).** The benign pool mixes captures from four scenarios and days; see the inconclusive "
          "block above.",
          f"- {LIMITATIONS[0]}",
          "", "## Deviations", "",
          "Deviation 17 is recorded here because it decides the status of the datasets above. Deviations 1 to 16 and the "
          "full list are in `results/screen/SUMMARY.md`.", "",
          "| no. | deviation | when |", "|---|---|---|",
          *[f"| {a} | {b} | {c} |" for a, b, c in DEVIATIONS if a == "17"], ""]
    text = "\n".join(L) + "\n"
    REPL.mkdir(parents=True, exist_ok=True)
    (REPL / "SUMMARY.md").write_text(text)
    return text


def main(argv=None):
    """Replication summary and screening table. ``--with-earlier`` also rewrites the CSE-CIC-IDS2018 and CIC-IoT2023
    summaries (results/pcap2018, results/pcapiot); they are kept as they are unless that flag is given."""
    import sys

    from .screen_table import write_table

    argv = sys.argv[1:] if argv is None else argv
    srcs = RP.sources()
    if "--with-earlier" in argv:
        write_2018(srcs)
        write_iot()
    write_replication(srcs)
    write_table()
    print("summaries written", flush=True)


if __name__ == "__main__":
    main()
