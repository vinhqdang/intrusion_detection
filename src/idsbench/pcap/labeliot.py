"""CIC-IoT2023 packet subset: go/no-go gate and rule labels (design/design_pcap2.md section 1.2).

The attack files of the Hugging Face mirror (one file per attack) hold the attack flows and background traffic. Labels
are rule-based and use the attacker and target of each file:
  - the attacker is the host that opens the most TCP connections to the target on the attack port, and the target
    is the host it addresses on that port;
  - attack label: flows initiated by the attacker, addressed to the target on the attack port;
  - every other flow of an attack file is unlabelled and excluded (background is neither attack nor benign);
  - benign label: flows of the benign files (four captures of the same testbed).

Gate (report the evidence either way):
  G1  the attacker identifies the attack-port flows: the two busiest sources account for at least 95% of the TCP SYNs to
      the attack port in the file;
  G2  at least 300 connection flows per family after dedup (checked after the build, by ``gate_connections``);
  G3  behaviour check: the labelled flows are what the family's name says they are.
        brute force  the client sends payload (> 0 bytes, initiator direction) in at least 50% of the labelled
                     connection flows of the family (a dictionary attack exchanges credentials, half-open probes do not);
        recon        the attacker contacts at least 20 distinct destination ports in the file, and the labelled flows
                     cover at least 20 of them (the labels are the probes of the scan, not one port of it).
A family that fails G1, G2 or G3 is dropped and the reason is recorded. The dataset is a no-go when no family is kept.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np

from . import extract as E

SHARE_MIN = 0.95           # G1
CONN_MIN = 300             # G2
TOP_SOURCES = 2
BACKGROUND_SHARE = 0.1      # a triple with this share of its count in the other attack files is background
G3_CLIENT_PAYLOAD_MIN = 0.5  # G3 brute force: share of labelled connection flows with client payload > 0
G3_PORTS_MIN = 20            # G3 recon: distinct destination ports contacted by the attacker, and covered by the labels
G3_KIND = {"DictionaryBruteForce": "brute", "Recon-PortScan": "recon"}
ATTACK_FILES = {           # family -> file name in data/pcapiot/raw/attacks (the file of the mirror, flattened)
    "DictionaryBruteForce": "PCAP_DictionaryBruteForce_DictionaryBruteForce.pcap",
    "SqlInjection": "PCAP_SqlInjection_SqlInjection.pcap",
    "CommandInjection": "PCAP_CommandInjection_CommandInjection.pcap",
    "XSS": "PCAP_XSS_XSS.pcap",
    "BrowserHijacking": "PCAP_BrowserHijacking_BrowserHijacking.pcap",
    "Uploading_Attack": "PCAP_Uploading_Attack_Uploading_Attack.pcap",
    "Backdoor_Malware": "PCAP_Backdoor_Malware_Backdoor_Malware.pcap",
    "Recon-PortScan": "PCAP_Recon-PortScan_Recon-PortScan.pcap",          # probe check (design 1.2)
}
ATTACKS_DIR = Path("data/pcapiot/raw/attacks")
BENIGN_DIR = Path("data/pcapiot/raw/benign")
RESULTS = Path("results/pcapiot")


def _ip(u) -> str:
    u = int(u)
    return ".".join(str((u >> s) & 255) for s in (24, 16, 8, 0))


def syn_table(path: str, chunk: int = 1_000_000) -> dict:
    """Columns of the TCP connection openers (SYN without ACK) of a capture: src, dst, dport, ts (us)."""
    from .build import read_packets

    pk, _ = read_packets(path, log=lambda m: None)
    m = ((pk["flg"] & E.F_SYN) > 0) & ((pk["flg"] & E.F_ACK) == 0) & (pk["proto"] == E.TCP)
    return {"src": pk["src"][m].astype(np.uint64), "dst": pk["dst"][m].astype(np.uint64),
            "dport": pk["dport"][m].astype(np.int64), "ts": pk["ts"][m]}


def _counts(df, cols=("src", "dst", "dport")):
    return df.groupby(list(cols), sort=False).size()


def gate_family(family: str, attack_path: str, benign_paths: list[str]) -> dict:
    """G1 for one attack file, with the attacker and target identified from the file and the benign baseline."""
    import pandas as pd

    t = syn_table(attack_path)
    n_syn = len(t["src"])
    df = pd.DataFrame({"src": t["src"].astype(np.int64), "dst": t["dst"].astype(np.int64), "dport": t["dport"]})
    rec = {"family": family, "file": Path(attack_path).name, "syn_total": int(n_syn)}
    if n_syn == 0:
        return {**rec, "decision": "dropped", "reason": "no TCP connection openers in the file"}
    port_ct = df["dport"].value_counts()
    rec["top_ports"] = {int(k): int(v) for k, v in port_ct.head(8).items()}
    trip = _counts(df).sort_values(ascending=False)
    top = trip.head(20)
    benign_n = pd.Series(0, index=top.index, dtype=np.int64)
    for bp in benign_paths:
        b = pd.DataFrame(syn_table(bp))
        b = pd.DataFrame({"src": b["src"].astype(np.int64), "dst": b["dst"].astype(np.int64), "dport": b["dport"]})
        bc = _counts(b).reindex(top.index).fillna(0).astype(np.int64)
        benign_n = benign_n + bc
    cands = [{"attacker": _ip(k[0]), "target": _ip(k[1]), "port": int(k[2]), "syn_attack_file": int(v),
              "syn_benign_files": int(benign_n.iloc[i])} for i, (k, v) in enumerate(top.items())]
    rare = [c for c in cands if c["syn_benign_files"] <= 0.01 * c["syn_attack_file"] + 1]
    if not rare:
        return {**rec, "decision": "dropped",
                "reason": "no opener triple is frequent in the file and rare in the benign files", "candidates": cands[:5]}
    best = max(rare, key=lambda c: c["syn_attack_file"])
    port = best["port"]
    on_port = df[df["dport"] == port]
    src_ct = on_port["src"].value_counts()
    top2 = float(src_ct.head(TOP_SOURCES).sum() / max(src_ct.sum(), 1))
    top_hosts = [(_ip(k), int(v)) for k, v in src_ct.head(TOP_SOURCES).items()]
    ok = top2 >= SHARE_MIN
    return {**rec, "attacker": best["attacker"], "target": best["target"], "attack_port": port,
            "attack_port_syn": int(len(on_port)), "top_sources_on_port": top_hosts, "share_top2": top2,
            "candidates": cands[:5], "decision": "passes G1" if ok else "dropped",
            "reason": "" if ok else f"the two busiest sources hold {top2:.3f} of the SYNs to port {port} (< {SHARE_MIN})"}


def write_gate(results: dict, path: Path = RESULTS / "gate_iot.json") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, indent=2, default=float))


def gate_all(attack_files: dict[str, str], benign_paths: list[str], log=print) -> dict:
    """G1 for every attack file. The benign baseline is counted once for the union of the candidate triples."""
    import pandas as pd

    tables, tops, union = {}, {}, set()
    for fam, path in attack_files.items():
        t = syn_table(path)
        tables[fam] = t
        df = pd.DataFrame({"src": t["src"].astype(np.int64), "dst": t["dst"].astype(np.int64), "dport": t["dport"]})
        top = _counts(df).sort_values(ascending=False).head(20)
        tops[fam] = top
        union.update(top.index.tolist())
        log(f"  {fam}: {len(t['src']):,} TCP openers")
    idx = pd.MultiIndex.from_tuples(sorted(union), names=["src", "dst", "dport"])
    benign_n = pd.Series(0, index=idx, dtype=np.int64)
    for bp in benign_paths:
        b = syn_table(bp)
        bdf = pd.DataFrame({"src": b["src"].astype(np.int64), "dst": b["dst"].astype(np.int64), "dport": b["dport"]})
        benign_n = benign_n + _counts(bdf).reindex(idx).fillna(0).astype(np.int64)
        log(f"  benign counted: {Path(bp).name}")
        del b, bdf
    # counts of every candidate triple in every attack file: a triple that recurs in the other attack files is testbed
    # background (for example a host that browses in every capture), not the attacker of one family
    per_file = {}
    for fam in attack_files:
        t = tables[fam]
        df = pd.DataFrame({"src": t["src"].astype(np.int64), "dst": t["dst"].astype(np.int64), "dport": t["dport"]})
        per_file[fam] = _counts(df).reindex(idx).fillna(0).astype(np.int64)
    out = {}
    for fam, path in attack_files.items():
        tab = {"src": tables[fam]["src"].astype(np.int64), "dst": tables[fam]["dst"].astype(np.int64),
               "dport": tables[fam]["dport"]}
        others = sum(per_file[g] for g in attack_files if g != fam)
        background = others >= BACKGROUND_SHARE * per_file[fam]
        out[fam] = _decide(fam, path, tab, tops[fam], benign_n, background)
        log(f"  G1 {fam}: {out[fam]['decision']} {out[fam].get('reason', '')}")
    return out


def _decide(family, path, tab, top, benign_n, background) -> dict:
    import pandas as pd

    import pandas as _pd  # noqa: F401
    df = pd.DataFrame(tab)
    n_syn = len(df)
    rec = {"family": family, "file": Path(path).name, "syn_total": int(n_syn)}
    if n_syn == 0:
        return {**rec, "decision": "dropped", "reason": "no TCP connection openers in the file"}
    rec["top_ports"] = {int(k): int(v) for k, v in df["dport"].value_counts().head(8).items()}
    cands = []
    for i, (k, v) in enumerate(top.items()):
        bg = bool(background.get(k, False))
        cands.append({"attacker": _ip(k[0]), "target": _ip(k[1]), "port": int(k[2]), "syn_attack_file": int(v),
                      "syn_benign_files": int(benign_n.get(k, 0)), "recurs_in_other_attack_files": bg})
    rare = [c for c in cands if c["syn_benign_files"] <= 0.01 * c["syn_attack_file"] + 1
            and not c["recurs_in_other_attack_files"]]
    if not rare:
        return {**rec, "decision": "dropped", "candidates": cands[:5],
                "reason": "no opener triple is frequent in this file, rare in the benign files, and specific to it"}
    best = max(rare, key=lambda c: c["syn_attack_file"])
    port = best["port"]
    on = df[df["dport"] == port]
    src_ct = on["src"].value_counts()
    top2 = float(src_ct.head(TOP_SOURCES).sum() / max(src_ct.sum(), 1))
    ok = top2 >= SHARE_MIN
    return {**rec, "attacker": best["attacker"], "target": best["target"], "attack_port": port,
            "attack_port_syn": int(len(on)), "top_sources_on_port": [(_ip(k), int(v)) for k, v in
                                                                      src_ct.head(TOP_SOURCES).items()],
            "share_top2": top2, "candidates": cands[:5], "decision": "passes G1" if ok else "dropped",
            "reason": "" if ok else f"the two busiest sources hold {top2:.3f} of the SYNs to port {port} (< {SHARE_MIN})"}


# ----------------------------------------------------------------------------- G3 behaviour check
def _str_to_int(addr: str) -> int:
    from .label2018 import _ip as to_int

    return int(to_int(addr))


def g3_stats(src, dst, dport, proto, connection, client_payload, attacker: str, target: str, port: int) -> dict:
    """Counts behind G3 for one attacker, target and port. Flows are given per flow (initiator endpoints, protocol,
    connection flag, client-to-server payload bytes)."""
    src = np.asarray(src, np.int64)
    dst = np.asarray(dst, np.int64)
    dport = np.asarray(dport, np.int64)
    proto = np.asarray(proto, np.int64)
    conn = np.asarray(connection, bool)
    pay = np.asarray(client_payload, np.int64)
    by_att = (src == _str_to_int(attacker)) & (proto == E.TCP)
    lab = by_att & (dst == _str_to_int(target)) & (dport == port)
    lab_conn = lab & conn
    return {
        "attacker_flows": int(by_att.sum()),
        "attacker_distinct_ports": int(len(np.unique(dport[by_att]))),
        "labelled_flows": int(lab.sum()),
        "labelled_connection_flows": int(lab_conn.sum()),
        "labelled_distinct_ports": int(len(np.unique(dport[lab]))),
        "labelled_with_client_payload_share": float(np.mean(pay[lab] > 0)) if lab.sum() else float("nan"),
        "labelled_connection_client_payload_share": float(np.mean(pay[lab_conn] > 0)) if lab_conn.sum() else float("nan"),
    }


def g3_decision(kind: str, s: dict) -> tuple[bool, str]:
    """G3 verdict and reason from the counts of ``g3_stats``."""
    if kind == "brute":
        share = s["labelled_connection_client_payload_share"]
        if s["labelled_connection_flows"] == 0:
            return False, "no labelled connection flows"
        if not share >= G3_CLIENT_PAYLOAD_MIN:
            return False, (f"client payload > 0 in {share:.3f} of the labelled connection flows "
                           f"(< {G3_CLIENT_PAYLOAD_MIN})")
        return True, ""
    if kind == "recon":
        if s["attacker_distinct_ports"] < G3_PORTS_MIN:
            return False, f"the attacker contacts {s['attacker_distinct_ports']} distinct ports (< {G3_PORTS_MIN})"
        if s["labelled_distinct_ports"] < G3_PORTS_MIN:
            return False, (f"the labelled flows cover {s['labelled_distinct_ports']} distinct ports, not the "
                           f"{G3_PORTS_MIN}+ the attacker probes")
        return True, ""
    raise ValueError(kind)


def behaviour_check(family: str, attack_path: str, attacker: str, target: str, port: int, log=print) -> dict:
    """G3 for one attack file, with the attacker, target and port of the G1 rule."""
    from . import build2018 as B

    kind = G3_KIND[family]
    pk, _, meta, d_all, _ = B.capture_flows(attack_path, log=lambda m: None)
    cs = np.concatenate([[0], np.cumsum(np.where(d_all == 0, pk["pay"], 0).astype(np.int64))])
    starts, n_pkt = meta["starts"], meta["n_packets"]
    client_payload = cs[starts + n_pkt] - cs[starts]          # payload sent by the initiator, per flow
    s = g3_stats(meta["init_src"], meta["init_dst"], meta["init_dport"], meta["proto"], meta["connection"],
                 client_payload, attacker, target, port)
    ok, reason = g3_decision(kind, s)
    syn = syn_table(attack_path)                              # connection openers (SYN without ACK), for evidence
    syn_att = syn["src"].astype(np.int64) == _str_to_int(attacker)
    s["attacker_syn_openers"] = int(syn_att.sum())
    s["attacker_syn_distinct_ports"] = int(len(np.unique(syn["dport"][syn_att])))
    rec = {"family": family, "file": Path(attack_path).name, "kind": kind, "attacker": attacker, "target": target,
           "attack_port": int(port), **s, "decision": "passes G3" if ok else "dropped", "reason": reason}
    log(f"  G3 {family} ({kind}): {rec['decision']} {reason}")
    return rec


def combine(g1: dict, g2: dict, g3: dict) -> dict:
    """Family decisions: kept when the family passes G1, G2 and G3; otherwise dropped with the first failing gate."""
    out = {}
    for fam, v in g1.items():
        steps = [("G1", v.get("decision", "dropped") == "passes G1", v.get("reason", "")),
                 ("G2", g2.get(fam, {}).get("decision") == "passes G2", g2.get(fam, {}).get("reason", "not checked")),
                 ("G3", g3.get(fam, {}).get("decision") == "passes G3", g3.get(fam, {}).get("reason", "not checked"))]
        failed = [(g, r) for g, ok, r in steps if not ok]
        out[fam] = {"decision": "dropped" if failed else "kept",
                    "reason": "" if not failed else f"{failed[0][0]}: {failed[0][1]}",
                    "gates": {g: ("pass" if ok else "fail") for g, ok, _ in steps}}
    return out


def cache_check(path: Path | None = None) -> dict:
    """Flow-level facts of the attack families in the cache (data/pcapiot/cache/iot.npz), for the go/no-go report.

    Per family: labelled flows, connection flows, flows with no payload in either direction, flows with an RST, flows
    with client payload > 0 (all, and among the connection flows), and the payload bytes of each direction."""
    path = IOT_CACHE / "iot.npz" if path is None else path
    z = np.load(path)
    names = [str(x) for x in z["families_all"]]
    lab, off, conn = z["label"], z["pkt_off"], z["connection"].astype(bool)
    dirn, pay, flg = z["pkt_dir"], z["pkt_pay"].astype(np.int64), z["pkt_flg"]

    def per_flow(v):
        cs = np.concatenate([[0], np.cumsum(v)])
        return cs[off[1:]] - cs[off[:-1]]

    fwd = per_flow(np.where(dirn == 0, pay, 0))
    bwd = per_flow(np.where(dirn == 1, pay, 0))
    rst = per_flow(((flg & E.F_RST) > 0).astype(np.int64)) > 0
    out = {"path": str(path), "flows_total": int(len(lab)), "families": {}}
    for code, fam in enumerate(names):
        if code == 0:
            continue
        m = lab == code
        out["families"][fam] = {
            "labelled_flows": int(m.sum()),
            "connection_flows": int((m & conn).sum()),
            "zero_payload_both_directions": int((m & (fwd == 0) & (bwd == 0)).sum()),
            "rst_flows": int((m & rst).sum()),
            "client_payload_positive": int((m & (fwd > 0)).sum()),
            "client_payload_positive_connection_flows": int((m & conn & (fwd > 0)).sum()),
            "client_payload_bytes": int(fwd[m].sum()),
            "server_payload_bytes": int(bwd[m].sum()),
        }
    return out


def main() -> None:
    """G3 on the families that pass G1 and G2 of results/pcapiot/gate_iot_full.json; writes the G3 evidence and the
    family decisions (results/pcapiot/gate.json) and the dataset decision (go or no-go)."""
    full = json.loads((RESULTS / "gate_iot_full.json").read_text())
    files = {fam: str(ATTACKS_DIR / name) for fam, name in ATTACK_FILES.items()}
    g1, g2 = full["G1"], full["G2"]
    g1_rules = json.loads((RESULTS / "gate_iot.json").read_text())   # attacker, target and port of each G1 rule
    g3 = {}
    for fam, v in g1.items():
        if v["decision"] != "passes G1" or g2.get(fam, {}).get("decision") != "passes G2":
            continue
        if fam not in G3_KIND:
            g3[fam] = {"family": fam, "decision": "dropped", "reason": "no G3 rule for this family"}
            continue
        rule = g1_rules[fam]
        g3[fam] = behaviour_check(fam, files[fam], rule["attacker"], rule["target"], rule["attack_port"])
    full["G3"] = g3
    (RESULTS / "cache_check.json").write_text(json.dumps(cache_check(), indent=2))
    decisions = combine(g1, g2, g3)
    kept = [f for f, v in decisions.items() if v["decision"] == "kept"]
    full["dataset"] = {"decision": "go" if kept else "no-go",
                       "reason": "" if kept else "no family passes G1, G2 and G3",
                       "kept": kept}
    (RESULTS / "gate_iot_full.json").write_text(json.dumps(full, indent=2, default=float))
    (RESULTS / "gate.json").write_text(json.dumps(decisions, indent=2))
    print(json.dumps(full["dataset"], indent=2), flush=True)


# ----------------------------------------------------------------------------- build (families passing G1)
IOT_CACHE = Path("data/pcapiot/cache")
BENIGN_CAP = 300_000
SEED = 2023


def build_iot(gate: dict, log=print) -> dict:
    """Cache of the families that pass G1 and of the benign files. Attack flows are the attacker-to-target flows on the
    attack port; background flows of attack files are unlabelled and excluded; benign connection flows are sampled
    (at most BENIGN_CAP) over the four benign files. Packets are kept for every kept flow."""
    import time

    from . import build2018 as B
    from .build import consistency_check

    t0 = time.time()
    fams = [f for f, v in gate.items() if v["decision"].startswith("passes")]
    names = (B.L.BENIGN,) + tuple(fams)
    attack_paths = {f: str(ATTACKS_DIR / ATTACK_FILES[f]) for f in fams}
    benign_paths = sorted(str(p) for p in BENIGN_DIR.glob("*.pcap"))
    captures = [("attack", f, attack_paths[f]) for f in fams] + [("benign", "", p) for p in benign_paths]
    rules = {f: (gate[f]["attacker"], gate[f]["target"], gate[f]["attack_port"]) for f in fams}

    def codes_for(kind, fam, meta):
        if kind == "benign":
            return np.zeros(len(meta["first_ts"]), dtype=np.int64)
        a, v, p = rules[fam]
        src = meta["init_src"]
        dst = meta["init_dst"]
        m = (src == B.L._ip(a)) & (dst == B.L._ip(v)) & (meta["init_dport"] == p) & (meta["proto"] == E.TCP)
        out = np.full(len(src), -1, dtype=np.int64)
        out[m] = names.index(fam)
        return out

    # pass 1: codes and the benign connection population
    codes_l, metas_l, bcount = [], [], []
    for kind, fam, path in captures:
        pk, X, meta, d_all, _ = B.capture_flows(path, log=lambda m: None)
        codes = codes_for(kind, fam, meta)
        codes_l.append(codes)
        metas_l.append({k: meta[k] for k in ("first_ts", "init_src", "init_dst", "init_dport", "proto", "connection",
                                              "n_packets", "k1", "k2", "starts")})
        bcount.append(int(((codes == 0) & meta["connection"]).sum()) if kind == "benign" else 0)
        log(f"  pass1 {Path(path).name}: flows {len(codes):,}, attack {int((codes > 0).sum()):,}, "
            f"benign connection {bcount[-1]:,} ({time.time() - t0:.0f} s)")
        del pk, X, d_all
    total_bc = sum(bcount)
    rng = np.random.default_rng([SEED, 1])
    n_keep = min(BENIGN_CAP, total_bc)
    chosen = np.sort(rng.choice(total_bc, size=n_keep, replace=False)) if n_keep else np.zeros(0, np.int64)
    bounds = np.cumsum([0] + bcount)
    # pass 2
    cols = {k: [] for k in ("X", "label", "connection", "k1", "k2", "first_ts", "n_packets", "capture")}
    pkts = {c: [] for c in B.PKT_DTYPES}
    off_all, offset = [np.zeros(1, dtype=np.int64)], 0
    stats = []
    for ci, (kind, fam, path) in enumerate(captures):
        codes = codes_l[ci]
        meta_c = metas_l[ci]
        if kind == "benign":
            lo, hi = bounds[ci], bounds[ci + 1]
            here = chosen[(chosen >= lo) & (chosen < hi)] - lo
            ben_idx = np.flatnonzero((codes == 0) & meta_c["connection"])
            keep = np.union1d(np.flatnonzero(codes > 0), ben_idx[here]).astype(np.int64)
        else:
            keep = np.flatnonzero(codes > 0).astype(np.int64)
        if len(keep) == 0:
            stats.append({"capture": Path(path).name, "kept": 0})
            continue
        pk, X, meta, d_all, _ = B.capture_flows(path, log=lambda m: None)
        off, arrays = B.gather_packets(pk, d_all, meta["starts"], meta["n_packets"], keep)
        rel = consistency_check(X, pk, meta["starts"], meta["n_packets"], keep[: min(300, len(keep))], d_all)
        cols["X"].append(X[keep])
        cols["label"].append(codes[keep])
        cols["connection"].append(meta["connection"][keep])
        cols["k1"].append(meta["k1"][keep])
        cols["k2"].append(meta["k2"][keep])
        cols["first_ts"].append(meta["first_ts"][keep])
        cols["n_packets"].append(meta["n_packets"][keep])
        cols["capture"].append(np.full(len(keep), ci, dtype=np.int16))
        for c in B.PKT_DTYPES:
            pkts[c].append(arrays[f"pkt_{c}"])
        off_all.append(off[1:] + offset)
        offset += off[-1]
        stats.append({"capture": Path(path).name, "kind": kind, "family": fam, "kept": int(len(keep)),
                      "reextraction_max_rel_diff": rel})
        log(f"  pass2 {Path(path).name}: kept {len(keep):,} ({time.time() - t0:.0f} s)")
        del pk, X, d_all, meta
    out = {k: np.concatenate(v) for k, v in cols.items()}
    IOT_CACHE.mkdir(parents=True, exist_ok=True)
    np.savez(IOT_CACHE / "iot.npz", X=out["X"], label=out["label"], label_drop=out["label"],
             connection=out["connection"], k1=out["k1"], k2=out["k2"], first_ts=out["first_ts"],
             n_packets=out["n_packets"], capture=out["capture"],
             pool_row=np.arange(len(out["label"]), dtype=np.int64), pkt_off=np.concatenate(off_all),
             families_all=np.array(names), **{f"pkt_{c}": np.concatenate(pkts[c]) for c in B.PKT_DTYPES})
    return {"families_built": list(names), "captures": stats, "benign_connection_flows": total_bc,
            "benign_sampled": int(n_keep), "rows": int(len(out["label"])), "seconds": round(time.time() - t0, 1)}


def gate_connections(min_conn: int = CONN_MIN, log=print) -> dict:
    """G2: connection flows per family after dedup (the analysis population of the study)."""
    from .evaluate import dedup_indices

    z = np.load(IOT_CACHE / "iot.npz")
    names = np.asarray(z["families_all"])
    lab = z["label"]
    conn = z["connection"]
    X = z["X"]
    keep = np.flatnonzero((lab >= 0) & conn)
    fam = names[lab[keep]]
    kept, dedup = dedup_indices(X[keep], fam)
    dec = {}
    for f in names[1:]:
        n_after = int(np.sum(fam[kept] == f))
        n_before = int(np.sum(lab == list(names).index(f)))
        ok = n_after >= min_conn
        dec[str(f)] = {"attack_rows_all": n_before, "connection_rows_before_dedup": int(np.sum(fam == f)),
                       "connection_rows_after_dedup": n_after, "decision": "passes G2" if ok else "dropped",
                       "reason": "" if ok else f"{n_after} connection flows after dedup (< {min_conn})"}
        log(f"  G2 {f}: {dec[str(f)]['decision']} ({n_after} connection flows after dedup)")
    return dec


if __name__ == "__main__":
    main()
