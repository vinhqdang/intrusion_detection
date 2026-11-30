"""Writes results/screen/SUMMARY.md: the screening table of design/design_pcap3.md (section 2), one table across datasets.

    python -I -m idsbench.pcap.screen table

Screened datasets are read from results/screen/<name>/screen.json (S1 to S3) and s4.json (S4). The three earlier
datasets (CIC-IDS2017 Tuesday and Friday, CSE-CIC-IDS2018, CIC-IoT2023) are not screened again: their outcomes are
taken from their own summaries (results/pcap/SUMMARY.md, results/pcap2018/SUMMARY.md, results/pcapiot/SUMMARY.md).
Every number is read from the JSON files.
"""

from __future__ import annotations

import json
from pathlib import Path

SCREEN = Path("results/screen")
ORDER = (("cicids2017_wed", "CIC-IDS2017 Wednesday (D1)"), ("cicids2017_thu", "CIC-IDS2017 Thursday (D2)"),
         ("hikari", "HIKARI-2021 (D3)"), ("toniot", "TON_IoT network (D4)"), ("ctu13", "CTU-13 (D5)"),
         ("z24560977", "Zenodo 24560977 (D6)"))
EARLIER = (
    ("CIC-IDS2017 Tuesday and Friday", "primary study (go)",
     "analysed in the main study; families FTP-Patator, SSH-Patator, Bot, PortScan, DDoS (results/pcap/SUMMARY.md)"),
    ("CSE-CIC-IDS2018", "negative control",
     "nine families kept by the 2018 gate; the P-invariant model reaches recall 1.0, so F1 to F3 are not interpretable "
     "(results/pcap2018/SUMMARY.md, section 7)"),
    ("CIC-IoT2023", "no-go",
     "no family passes G1 to G3 (results/pcapiot/SUMMARY.md); not evaluated"),
)
REASON = {
    "cicids2017_wed": "S1 to S3 pass for all four families; S4 ratio 0.26; FPR 1e-3 resolvable (56,367 benign test "
                      "flows): interpretable. Benign connection flows are 66% UDP and attacks 0% UDP (S3 vantage columns)",
    "cicids2017_thu": "no family passes S1 to S3: web families have 261, 76 and 9 flows after dedup, Infiltration 5 "
                      "(S2 needs 500); Brute Force and XSS also fail the web behaviour check",
    "hikari": "no family passes S1 and S2: Bruteforce matches 4.8% of its CSV rows (280 flows); Bruteforce-XML has no "
              "flow: all 5,145 of its rows have a 4-tuple in the captures and every one conflicts with a Benign row. "
              "10,749 attack rows share 4-tuple and duration with a Benign row; 49.5% of distinct attack 4-tuples "
              "(51.3% of attack rows) occur in the three captures (results/screen/hikari/evidence.json)",
    "toniot": "xss passes S1 to S3; S4 ratio 0.998, but FPR 1e-3 is not resolvable (8,461 benign test flows, below 10,000; "
              "deviation 17): inconclusive, no full run; password fails S1 (match 0.83), "
              "injection fails the web behaviour check (0.87), backdoor fails S1 (match 0.37) and S2 (241 flows)",
    "ctu13": "scenario 53 (NSIS.ay) passes S1 to S3; S4 ratio 0.35, but FPR 1e-3 is not resolvable (2,537 benign test "
             "flows, below 10,000; deviation 17): inconclusive. The benign pool mixes four captures (7,535 benign flows "
             "from NSIS.ay, 6,879 from the other three). Virut (scenario 46) fails S2 (419 after dedup); Sogou (48) and "
             "RBot (52) fail S1 and S2",
    "z24560977": "brute force passes S1 and S3 but has no connection flow (the capture starts mid-connection, no SYN); "
                 "slow-DoS families have no attacker in the logs and are not built",
}


def _load(name: str, f: str):
    p = SCREEN / name / f
    return json.loads(p.read_text()) if p.exists() else None


def _fmt(x, nd=3):
    if x is None or x != x:
        return "n/a"
    return f"{x:.{nd}f}" if isinstance(x, float) else str(x)


def family_rows() -> list[str]:
    out = ["| dataset | family | kind | S1 csv rows | S1 matched | S1 match | S1 behaviour | S1 | S2 flows after dedup | "
           "S2 | S3 share in rich captures | S3 | S3 UDP share (connection) | kept |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for key, label in ORDER:
        sc = _load(key, "screen.json")
        if sc is None:
            continue
        for fam, s1 in sc["S1"].items():
            s2 = sc["S2"].get(fam, {})
            s3 = sc["S3"].get(fam, {})
            out.append(
                f"| {label} | {fam} | {s1['kind']} | {s1['csv_rows']} | {s1['matched_rows']} | {_fmt(s1['match_rate'])} "
                f"| {_fmt(s1['behaviour_share'])} | {'pass' if s1['s1_ok'] else 'fail'} "
                f"| {s2.get('rows_after_dedup', 'n/a')} | {'pass' if s2.get('s2_ok') else 'fail'} "
                f"| {_fmt(s3.get('share_in_rich_captures'))} | {'pass' if s3.get('s3_ok') else 'fail'} "
                f"| {_fmt(s3.get('udp_share_connection'))} | {'yes' if sc['families'][fam]['kept'] else 'no'} |")
    return out


def dataset_rows() -> list[str]:
    out = ["| dataset | families kept (S1 to S3) | S4 xgb macro clean recall (FPR 1e-3) | S4 xgb_robust | ratio "
           "(interpretable if at most 0.8) | decision | reason |",
           "|---|---|---|---|---|---|---|"]
    for key, label in ORDER:
        sc = _load(key, "screen.json")
        if sc is None:
            continue
        s4 = _load(key, "s4.json")
        kept = ", ".join(sc["kept_families"]) or "none"
        if s4 is None:
            x = r = ratio = "not run"
            decision = "fails S1 to S3" if not sc["kept_families"] else "S4 not run"
        else:
            x, r, ratio = _fmt(s4["macro_clean_recall_xgb"]), _fmt(s4["macro_clean_recall_xgb_robust"]), _fmt(s4["ratio"])
            decision = {"interpretable": "interpretable: full run",
                        "negative control": "negative control (S4 fails)",
                        "inconclusive (underpowered)": "inconclusive (underpowered: FPR 1e-3 not resolvable)"}[s4["decision"]]
        out.append(f"| {label} | {kept} | {x} | {r} | {ratio} | {decision} | {REASON[key]} |")
    out.append("| CIC-IDS2017 Tuesday and Friday | (main study) | | | | primary study (go) | results/pcap/SUMMARY.md |")
    return out


DEVIATIONS = (
    ("1", "Linux cooked captures (link type 113) are rewritten as Ethernet before parsing.", "before results"),
    ("2", "label.py has day prefixes for the CIC-IDS2017 Wednesday (5/7/2017) and Thursday (6/7/2017) captures, and a "
          "non-strict mode for them in which other CIC labels count as excluded.", "before results"),
    ("3", "D1 and D2 use the unambiguous-label rule: a flow whose candidate rows mix an excluded label with a kept label "
          "is ambiguous and excluded (counted as flows_ambiguous in the build).", "before results"),
    ("4", "HIKARI joins on the direction-free endpoint pair; the flow duration breaks ties; conflicting labels are dropped.",
     "before results"),
    ("5", "IPv6 rows and flows are dropped (the IPv4 captures cannot match them).", "before results"),
    ("6", "CTU-13 StartTime is parsed from the Argus text format; the clock offset is estimated per capture in whole hours.",
     "before results"),
    ("7", "S1 match rate = matched rows / rows of the family in the dataset's full label file (for TON_IoT and HIKARI the "
          "whole CSV, which covers captures that were not downloaded), so the rate is a lower bound of the capture-level "
          "rate.", "before results"),
    ("8", "C2 behaviour rule: at least half of the infected hosts have at least 2 distinct connection start seconds.",
     "before results"),
    ("9", "S2 needs 500 connection flows after dedup (the design says 300). Decided before results.", "before results"),
    ("10", "Hulk and GoldenEye are classed as web attacks and Infiltration as C2.", "before results"),
    ("11", "S4 uses 300 E4 flows and 300 augmentation copies per seed (the full runs keep the 2018 settings).",
     "before results"),
    ("12", "Raw IP captures (link type 101) are rewritten as Ethernet, as link type 113 is. Found on the first read of "
           "the Zenodo 24560977 capture; no rule changed.", "parsing fix, found while building D6"),
    ("13", "The FPR grid of a screened dataset keeps 1e-4 only when it has at least 60,000 benign connection rows after "
           "dedup (the calibration split then holds about 10,000). The CTU-13 and TON_IoT S4 runs first aborted with "
           "'xgb at FPR 1e-4 not attainable'; the grid (1e-3, 1e-2) was set after that abort, for CTU-13 (12,685 benign rows) "
           "and TON_IoT (42,305). CIC-IDS2017 Wednesday (281,833) keeps the protocol grid.", "POST-HOC, after the abort"),
    ("14", "Zenodo 24560977: the slow-DoS families (slowloris, slowread, rudy) are not built. Their logs name no attacker "
           "(Suricata alerts are invalid-checksum noise; one DNS alert for rudy). Brute force uses the two sources of the "
           "Hydra requests in the access log, with the window and port taken from the traffic.", "before the D6 build"),
    ("15", "The HIKARI coverage share recorded in an earlier note (about 53% of attack 4-tuples in the captures) is not "
           "reproduced: measured 49.5% of distinct attack 4-tuples (51.3% of attack rows). The measured value is reported.",
     "measured again on re-downloaded captures (SHA-256 checked)"),
    ("16", "CTU-13 fallback (scenarios 42 and 43) not triggered: the family that passes S1 to S3 (NSIS.ay) has 1,771 flows "
           "after dedup, at least 500.", "decided before results"),
    ("17", "Resolution rule: the headline FPR 1e-3 is resolvable only if the benign calibration/test split has at least "
           "10/FPR = 10,000 benign flows. A dataset below that is reported as INCONCLUSIVE (underpowered) and its runs are "
           "excluded from the replication claims. CTU-13 has 2,537 benign test flows (1e-3 is set by about one benign flow: "
           "realised FPR 0.000394 on the calibration split); its S4 ratio of 0.347 is a threshold-quantisation artefact "
           "(per-seed xgb recall at 1e-3 from 0.000 to 0.996; at 1e-2 xgb 0.998 and xgb_robust 0.912, ratio 0.91 > 0.8). "
           "Robustness check: the other datasets have enough benign flows (CIC-IDS2017 Tuesday and Friday 105,820; CSE-CIC-IDS2018 "
           "102,186; Wednesday 56,367; Wednesday at 1e-2 xgb 1.000 vs xgb_robust 0.741, ratio 0.74, still a pass).",
     "POST-HOC, after the S4 results (conservative: the rule can only turn an interpretable verdict into inconclusive)"),
)

LIMITATIONS = (
    "Low-severity code notes, documented as limitations only (no decision changes: HIKARI and Zenodo 24560977 both fail "
    "S2): `label_join.py` has no cap on the duration difference in the HIKARI tie-break (deviation 4); "
    "`label_z24560977.py` labels flows by rule, not from a ground-truth file.",
    "The CTU-13 benign pool mixes captures from four scenarios and days: 14,414 benign connection flows, of which 7,535 "
    "come from the NSIS.ay capture and 6,879 from the other three (results/screen/ctu13/build_ctu13.json). The S3 check "
    "therefore measures capture membership only.",
    "CIC-IDS2017 Wednesday: benign connection flows are 66% UDP and attacks 0% UDP (results/screen/cicids2017_wed/"
    "screen.json, S3 `_benign.udp_share_connection`). The flows come from the same testbed as Tuesday and Friday. The S4 "
    "check (xgb_robust ratio 0.26) shows these columns do not separate the classes at 1e-3.",
)


def dataset_summary(key: str, label: str) -> str:
    """Per-dataset SUMMARY.md of results/screen/<key>/: S0 provenance, S1 to S3 per family, S4, decision."""
    sc = _load(key, "screen.json")
    s4 = _load(key, "s4.json")
    decision = {"interpretable": "interpretable: full run", "negative control": "negative control (S4 fails)",
                "inconclusive (underpowered)": "inconclusive (underpowered)"}
    L = [f"# Screening: {label}", "", f"Generated by `python -I -m idsbench.pcap.screen table`. Decision: "
         + (decision[s4["decision"]] if s4 else
            ("fails S1 to S3" if not sc or not sc["kept_families"] else "S4 not run")) + ".", "",
         f"**Reason.** {REASON.get(key, '')}", ""]
    prov = SCREEN / key / "provenance.jsonl"
    if prov.exists():
        L += ["## S0 provenance", "", "| source | file | bytes | sha256 |", "|---|---|---|---|"]
        for line in prov.read_text().splitlines():
            r = json.loads(line)
            L.append(f"| {r['source']} | {r.get('member', '')} | {r.get('bytes', '')} | {r.get('sha256', '')} |")
        L.append("")
    if sc:
        L += ["## S1 to S3 per family", "", "\n".join(_rows_of(key)), ""]
    if s4:
        L += ["## S4 (3 seeds, xgb and xgb_robust)", "", f"- macro clean recall at FPR 1e-3: xgb {s4['macro_clean_recall_xgb']:.4f}, "
              f"xgb_robust {s4['macro_clean_recall_xgb_robust']:.4f}, ratio {s4['ratio']:.4f} (interpretable at most 0.8).",
              f"- FPR grid: {s4.get('fpr_grid', 'protocol (1e-4, 1e-3, 1e-2)')}; benign rows after dedup: "
              f"{s4.get('benign_rows_after_dedup', 'n/a')}.",
              f"- resolution (deviation 17): min benign test flows over the seeds {s4['min_benign_test']}, resolvable "
              f"(at least 10,000): {'yes' if s4['resolvable'] else 'no'}. Decision: {s4['decision']}.", ""]
    L += ["## Deviations recorded for this screen", "", "| no. | deviation | when |", "|---|---|---|"]
    L += [f"| {a} | {b} | {c} |" for a, b, c in DEVIATIONS]
    return "\n".join(L) + "\n"


def _rows_of(key: str) -> list[str]:
    sc = _load(key, "screen.json")
    out = ["| family | kind | S1 csv rows | S1 matched | S1 match | S1 behaviour | S1 | S2 flows after dedup | S2 | "
           "S3 share in rich captures | S3 | S3 UDP share | kept |",
           "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for fam, s1 in sc["S1"].items():
        s2 = sc["S2"].get(fam, {})
        s3 = sc["S3"].get(fam, {})
        out.append(f"| {fam} | {s1['kind']} | {s1['csv_rows']} | {s1['matched_rows']} | {_fmt(s1['match_rate'])} "
                   f"| {_fmt(s1['behaviour_share'])} | {'pass' if s1['s1_ok'] else 'fail'} "
                   f"| {s2.get('rows_after_dedup', 'n/a')} | {'pass' if s2.get('s2_ok') else 'fail'} "
                   f"| {_fmt(s3.get('share_in_rich_captures'))} | {'pass' if s3.get('s3_ok') else 'fail'} "
                   f"| {_fmt(s3.get('udp_share_connection'))} | {'yes' if sc['families'][fam]['kept'] else 'no'} |")
    return out


def write_table(out: Path = SCREEN / "SUMMARY.md") -> str:
    L = ["# Screening of packet-level datasets (design/design_pcap3.md)", "",
         "Generated by `python -I -m idsbench.pcap.screen table` from `results/screen/<dataset>/screen.json` and `s4.json`. "
         "Rules are fixed in `src/idsbench/pcap/screen.py` (docstring). S1: attack match rate at least 0.9 and behaviour "
         "check. S2: at least 500 connection flows after dedup per family (decided before results; the design says 300). "
         "S3: at least 0.9 of a family's flows in captures with at least 1,000 benign connection flows. S4: 3 seeds of xgb "
         "and xgb_robust, interpretable if the macro clean recall of xgb_robust is at most 0.8 times that of xgb. Resolution "
         "(deviation 17, post-hoc): FPR 1e-3 needs at least 10,000 benign test flows, else the decision is inconclusive "
         "(underpowered).", "",
         "## Decision per dataset", ""]
    L += dataset_rows() + [""]
    L += ["## Family-level screens (S1 to S3)", ""]
    L += family_rows() + [""]
    L += ["## Earlier datasets (outcomes from their own summaries)", "",
          "| dataset | outcome | evidence |", "|---|---|---|"]
    L += [f"| {a} | {b} | {c} |" for a, b, c in EARLIER]
    L += ["", "## Caveats and limitations", ""]
    L += [f"- {x}" for x in LIMITATIONS] + [""]
    L += ["## Deviations", "", "| no. | deviation | when |", "|---|---|---|"]
    L += [f"| {a} | {b} | {c} |" for a, b, c in DEVIATIONS]
    L += ["", "## Exclusions (survey of 2026-11-30)", "",
          "- UNSW-NB15, ISCX-IDS2012, Edge-IIoTset, 5G-NIDD and CIC-DDoS2019 pcaps: behind a registration form or login, or "
          "flood-only; not downloaded.",
          "- Datasets whose benign and attack traffic were captured separately: excluded by design (vantage).", ""]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L) + "\n")
    for key, label in ORDER:
        if _load(key, "screen.json") is not None:
            (SCREEN / key / "SUMMARY.md").write_text(dataset_summary(key, label))
    return "\n".join(L)
