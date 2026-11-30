"""Screening stage of design/design_pcap3.md: joins, labels, truncated captures, vantage and separability rules."""
import io
import zipfile

import numpy as np
import pandas as pd

from idsbench.pcap import extract as E
from idsbench.pcap import label_hikari as HK
from idsbench.pcap import label_join as J
from idsbench.pcap import screen as S
from idsbench.pcap.build_screen import flow_duration_s


def _ip(s):
    return int.from_bytes(bytes(int(x) for x in s.split(".")), "big")


# ----------------------------------------------------------------------------- endpoint join with duration tie-break
def _keys(a, b):
    return J.canonical_pair(np.array([_ip(a[0])]), np.array([a[1]]), np.array([_ip(b[0])]), np.array([b[1]]))


def _join_endpoints(flow, rows):
    """flow = (endpoint a, endpoint b, duration); rows = list of (endpoint a, endpoint b, duration, label)."""
    lo, hi = _keys(flow[0], flow[1])
    fl, fh = lo, hi
    rl, rh = [], []
    for a, b, _, _ in rows:
        l, h = _keys(a, b)
        rl.append(l[0])
        rh.append(h[0])
    return J.match_endpoints(fl, fh, np.array([flow[2]]), np.array(rl, dtype=np.uint64),
                             np.array(rh, dtype=np.uint64), np.array([r[2] for r in rows]),
                             np.array([r[3] for r in rows], dtype=object))


def test_endpoint_join_is_direction_free_and_single_candidate_labels():
    a, b = ("10.0.0.1", 4444), ("10.0.0.2", 80)
    row, status, n = _join_endpoints((b, a, 2.0), [(a, b, 2.1, "Bruteforce")])
    assert status[0] == J.OK and row[0] == 0 and n[0] == 1


def test_endpoint_join_no_candidate_is_unmatched():
    row, status, n = _join_endpoints((("10.0.0.1", 1), ("10.0.0.2", 2), 1.0), [(("10.0.0.3", 1), ("10.0.0.4", 2), 1.0, "Benign")])
    assert status[0] == J.NONE and row[0] == -1 and n[0] == 0


def test_endpoint_join_duration_breaks_ties_between_candidate_rows():
    a, b = ("10.0.0.1", 5000), ("10.0.0.2", 443)
    rows = [(a, b, 0.5, "Benign"), (a, b, 30.0, "Bruteforce")]
    row, status, n = _join_endpoints((a, b, 29.8), rows)
    assert status[0] == J.OK and rows[row[0]][3] == "Bruteforce" and n[0] == 2


def test_endpoint_join_conflicting_labels_at_equal_duration_are_dropped():
    a, b = ("10.0.0.1", 5000), ("10.0.0.2", 443)
    rows = [(a, b, 3.0, "Benign"), (a, b, 3.0, "Bruteforce")]
    row, status, n = _join_endpoints((a, b, 3.0), rows)
    assert status[0] == J.CONFLICT and row[0] == -1


# ----------------------------------------------------------------------------- time window join (ts tolerance)
def test_time_join_tolerance_one_second():
    lo, hi = _keys(("10.0.0.1", 1000), ("10.0.0.9", 80))
    rl, rh = lo, hi
    # one row 0.4 s from the flow start (inside the 1 s tolerance), and the same flow against a row 1.6 s away
    t_rows = np.array([100.4])
    row, status, n = J.match_time(lo, hi, np.array([100.0]), rl, rh, t_rows,
                                  np.array(["Bot"], dtype=object), 1.0)
    assert status[0] == J.OK and n[0] == 1
    row, status, n = J.match_time(lo, hi, np.array([100.0]), rl, rh, np.array([101.6]),
                                  np.array(["Bot"], dtype=object), 1.0)
    assert status[0] == J.NONE and n[0] == 0


# ----------------------------------------------------------------------------- HIKARI labeller on a synthetic CSV
def _hikari_zip(tmp_path, rows):
    buf = io.StringIO()
    cols = ["originh", "originp", "responh", "responp", "flow_duration", "traffic_category", "Label"]
    pd.DataFrame(rows, columns=cols).to_csv(buf, index=False)
    p = tmp_path / "hk.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(HK.CSV_MEMBER, buf.getvalue())
    return p


def _pk_meta(flows):
    """Packet table of single-flow captures: flows = list of (src, sport, dst, dport, duration_s)."""
    ts, starts, npk, first, src, sport, dst, dport = [], [], [], [], [], [], [], []
    t = 0
    for s, sp, d, dp, dur in flows:
        starts.append(len(ts))
        ts += [t, t + int(dur * 1e6)]
        npk.append(2)
        first.append(t)
        src.append(_ip(s))
        sport.append(sp)
        dst.append(_ip(d))
        dport.append(dp)
        t += int(dur * 1e6) + 10_000_000
    pk = {"ts": np.array(ts, dtype=np.int64)}
    meta = {"starts": np.array(starts), "n_packets": np.array(npk), "first_ts": np.array(first, dtype=np.int64),
            "init_src": np.array(src, dtype=np.uint32), "init_sport": np.array(sport), "init_dst": np.array(dst, dtype=np.uint32),
            "init_dport": np.array(dport)}
    return pk, meta


def test_hikari_labels_benign_families_and_excludes_background(tmp_path):
    rows = [
        ["10.0.0.1", 1111, "10.0.0.2", 443, 2.0, "Benign", 0],
        ["10.0.0.1", 1112, "10.0.0.3", 80, 5.0, "Bruteforce", 1],
        ["10.0.0.4", 1113, "10.0.0.5", 80, 1.0, "Bruteforce-XML", 1],
        ["10.0.0.6", 1114, "10.0.0.7", 80, 9.0, "Background", 0],
        ["10.0.0.8", 1115, "10.0.0.9", 22, 9.0, "Probing", 1],
    ]
    path = _hikari_zip(tmp_path, rows)
    pk, meta = _pk_meta([("10.0.0.2", 443, "10.0.0.1", 1111, 2.1),   # reversed direction of the benign row
                         ("10.0.0.1", 1112, "10.0.0.3", 80, 5.0),
                         ("10.0.0.4", 1113, "10.0.0.5", 80, 1.0),
                         ("10.0.0.6", 1114, "10.0.0.7", 80, 9.0),
                         ("10.0.0.8", 1115, "10.0.0.9", 22, 9.0),
                         ("10.0.0.20", 1, "10.0.0.21", 2, 1.0)])     # no row at all
    codes, info = HK.labeller("cap", pk, meta, path=path)
    assert codes.tolist() == [0, 1, 2, -1, -1, -1]
    assert info["join"]["Bruteforce"]["csv_rows"] == 1 and info["join"]["Bruteforce"]["matched_rows"] == 1
    assert np.allclose(flow_duration_s(pk, meta)[:2], [2.1, 5.0])


def test_flow_duration_is_last_minus_first_packet():
    pk, meta = _pk_meta([("10.0.0.1", 1, "10.0.0.2", 2, 3.5)])
    assert abs(flow_duration_s(pk, meta)[0] - 3.5) < 1e-9


# ----------------------------------------------------------------------------- truncated capture: length from IP
def _tcp_frame(ip_total, caplen_payload=0):
    eth = bytes(12) + b"\x08\x00"
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2], ip[3] = (ip_total >> 8) & 0xFF, ip_total & 0xFF
    ip[8] = 64
    ip[9] = 6
    ip[12:16] = bytes([10, 0, 0, 1])
    ip[16:20] = bytes([10, 0, 0, 2])
    tcp = bytearray(20)
    tcp[0:2] = (5000).to_bytes(2, "big")
    tcp[2:4] = (80).to_bytes(2, "big")
    tcp[12] = 0x50
    tcp[13] = 0x10
    tcp[14:16] = (1000).to_bytes(2, "big")
    return eth + bytes(ip) + bytes(tcp) + bytes(caplen_payload)


def test_payload_length_comes_from_ip_total_length_not_capture_length():
    # a frame cut at the transport header (capture length 54) of an IP packet of 1,000 bytes: payload 1000 - 40
    frame = _tcp_frame(1000)
    assert len(frame) == 54
    cols, skip = E.parse_frames([frame], np.array([1.0]))
    assert int(cols["pay"][0]) == 960
    assert int(cols["hdr"][0]) == 40
    assert skip["skipped_truncated"] == 0


# ----------------------------------------------------------------------------- vantage (S3) and behaviour (S1)
def test_vantage_share_counts_families_in_rich_captures_only():
    fams = np.array(["BENIGN", "Fam"])
    label = np.array([0, 0, 0, 1, 1, 1, 1])
    cap = np.array([0, 0, 1, 0, 0, 1, 1])      # capture 0 is rich (>= 1000 benign), capture 1 is not
    X = np.zeros((7, len(E.FEATURES)))
    X[:, S.FI["Init_Win_bytes_forward"]] = [1, 2, 3, 9, 8, 7, 6]
    build = {"captures": [{"benign_connection_flows": 5000}, {"benign_connection_flows": 10}]}
    z = {"families_all": fams, "label": label, "capture": cap, "X": X, "proto": np.full(7, 6),
         "connection": np.ones(7, bool)}
    out = S._s3({"name": "t"}, z, build)
    assert abs(out["Fam"]["share_in_rich_captures"] - 2 / 4) < 1e-12
    assert out["Fam"]["s3_ok"] is False


def test_s1_behaviour_brute_force_client_payload_share():
    fams = np.array(["BENIGN", "Bruteforce"])
    label = np.array([0, 0, 1, 1, 1, 1])
    X = np.zeros((6, len(E.FEATURES)))
    X[:, S.FI["Total Length of Fwd Packets"]] = [0, 0, 10, 10, 0, 0]
    X[:, S.FI["Flow Duration"]] = 1.0
    z = {"families_all": fams, "label": label, "X": X, "connection": np.ones(6, bool), "capture": np.zeros(6, int),
         "src": np.zeros(6, int), "first_ts": np.zeros(6, int)}
    sp = {"kinds": {"Bruteforce": "brute"}}
    out = S._s1(sp, z, {"join": {"Bruteforce": {"csv_rows": 10, "matched_rows": 10}}})
    rec = out["Bruteforce"]
    assert abs(rec["behaviour_share"] - 0.5) < 1e-12 and rec["behaviour_ok"] and rec["match_ok"] and rec["s1_ok"]
    out = S._s1(sp, z, {"join": {"Bruteforce": {"csv_rows": 10, "matched_rows": 8}}})
    assert not out["Bruteforce"]["match_ok"] and not out["Bruteforce"]["s1_ok"]


def test_s4_macro_ratio_and_threshold(tmp_path):
    rows = []
    for seed in range(3):
        for fam, rx, rr in (("A", 1.0, 0.5), ("B", 0.8, 0.2)):
            rows.append({"seed": seed, "model": "xgb", "fpr": 0.001, "family": fam, "recall": rx})
            rows.append({"seed": seed, "model": "xgb_robust", "fpr": 0.001, "family": fam, "recall": rr})
            rows.append({"seed": seed, "model": "xgb", "fpr": 0.01, "family": fam, "recall": 0.0})
    p = tmp_path / "clean.csv"
    pd.DataFrame(rows).to_csv(p, index=False)
    rec = S.macro_ratio(p)
    assert abs(rec["macro_clean_recall_xgb"] - 0.9) < 1e-12
    assert abs(rec["macro_clean_recall_xgb_robust"] - 0.35) < 1e-12
    assert rec["interpretable"] is True


# ----------------------------------------------------------------------------- Linux cooked capture (link type 113)
def _sll_frame(ip_total=60):
    sll = bytes(2) + bytes(2) + bytes(2) + bytes(8) + b"\x08\x00"          # 16-byte cooked header, EtherType IPv4
    return sll + _tcp_frame(ip_total)[14:]                                   # IPv4 + TCP as in an Ethernet frame


def _write_pcap(path, linktype, frames):
    import struct

    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1_556_000_000 + i, 0, len(f), len(f)) + f
    path.write_bytes(bytes(out))


def test_linux_cooked_capture_is_read_as_ethernet(tmp_path):
    p = tmp_path / "sll.pcap"
    _write_pcap(p, 113, [_sll_frame(60), _sll_frame(60)])
    assert E.file_linktype(str(p)) == 113
    chunks = list(E.iter_chunks(str(p)))
    bufs, tss = chunks[0]
    cols, skip = E.parse_frames(bufs, tss)
    assert len(cols["ts"]) == 2 and skip["skipped_non_ipv4"] == 0
    assert int(cols["sport"][0]) == 5000 and int(cols["dport"][0]) == 80
    assert int(cols["pay"][0]) == 60 - 40


def test_ethernet_capture_keeps_link_type_one(tmp_path):
    p = tmp_path / "eth.pcap"
    _write_pcap(p, 1, [_tcp_frame(40)])
    assert E.file_linktype(str(p)) == 1
    bufs, tss = list(E.iter_chunks(str(p)))[0]
    assert bufs[0] == _tcp_frame(40)


def test_pcapng_interface_linktype_is_read(tmp_path):
    import struct

    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb = struct.pack("<II", 0x0A0D0D0A, 12 + len(shb_body)) + shb_body + struct.pack("<I", 12 + len(shb_body))
    idb_body = struct.pack("<HHI", 113, 0, 65535)
    idb = struct.pack("<II", 1, 8 + len(idb_body)) + idb_body
    p = tmp_path / "sll.pcapng"
    p.write_bytes(shb + idb)
    assert E.file_linktype(str(p)) == 113


def test_raw_ip_capture_link_type_101_is_read_as_ethernet(tmp_path):
    # design_pcap3 deviation 12: the CIC-IDS2017 mirror of the Zenodo lab capture uses raw IP (link type 101)
    p = tmp_path / "raw.pcap"
    frame = _tcp_frame(40)
    _write_pcap(p, 101, [frame[14:], frame[14:]])
    assert E.file_linktype(str(p)) == 101
    bufs, tss = list(E.iter_chunks(str(p)))[0]
    cols, skip = E.parse_frames(bufs, tss)
    assert len(cols["ts"]) == 2 and skip["skipped_non_ipv4"] == 0
    assert int(cols["sport"][0]) == 5000 and int(cols["dport"][0]) == 80
    assert int(cols["pay"][0]) == 40 - 40


def test_unsupported_link_type_raises_instead_of_reading_as_ethernet(tmp_path):
    import pytest

    p = tmp_path / "loopback.pcap"
    _write_pcap(p, 0, [_tcp_frame(40)])        # BSD loopback: not 1, 101 or 113
    with pytest.raises(ValueError, match="link type 0"):
        E.file_linktype(str(p))
    with pytest.raises(ValueError, match="link type 0"):
        list(E.iter_chunks(str(p)))


def test_unsupported_pcapng_interface_link_type_raises(tmp_path):
    import struct

    import pytest

    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb = struct.pack("<II", 0x0A0D0D0A, 12 + len(shb_body)) + shb_body + struct.pack("<I", 12 + len(shb_body))
    idb_body = struct.pack("<HHI", 147, 0, 65535)     # user-defined link type
    idb = struct.pack("<II", 1, 8 + len(idb_body)) + idb_body
    p = tmp_path / "user.pcapng"
    p.write_bytes(shb + idb)
    with pytest.raises(ValueError, match="link type 147"):
        E.file_linktype(str(p))


def test_raw_ip_wrapper_sets_ethertype_by_ip_version():
    body = bytes([0x45]) + b"\x00" * 19
    assert E.raw_to_ethernet(body)[12:14] == b"\x08\x00"
    assert E.raw_to_ethernet(bytes([0x60]) + b"\x00" * 39)[12:14] == b"\x86\xdd"
    assert E.raw_to_ethernet(b"") == b""
    assert E.raw_to_ethernet(bytes([0x10]) + b"\x00" * 3) == b""


# ----------------------------------------------------------------------------- resolution rule (deviation 17)
def _thresholds_table(n_benign_test, seeds=(0, 1, 2)):
    rows = [{"seed": s, "model": "xgb", "fpr": f, "n_benign_test": n_benign_test} for s in seeds for f in (1e-3, 1e-2)]
    return pd.DataFrame(rows)


def test_resolvable_rule_marks_2537_benign_flows_inconclusive_and_56367_resolvable():
    thr_ctu = _thresholds_table(2537)
    thr_wed = _thresholds_table(56367)
    assert S.min_benign_test(thr_ctu) == 2537
    assert S.resolvable(thr_ctu) is False
    assert S.resolvable(thr_wed) is True
    assert S.decide(0.347, S.resolvable(thr_ctu)) == "inconclusive (underpowered)"
    assert S.decide(0.260, S.resolvable(thr_wed)) == "interpretable"
    assert S.decide(0.998, S.resolvable(thr_wed)) == "negative control"


def test_resolvable_rule_uses_the_smallest_split_over_seeds_and_the_1e3_threshold():
    thr = pd.concat([_thresholds_table(56367), _thresholds_table(2537, seeds=(3,))])
    assert S.min_benign_test(thr) == 2537
    assert S.resolvable(thr) is False
    assert S.resolvable(_thresholds_table(10_000)) is True      # 10 / 1e-3 exactly
    assert S.resolvable(_thresholds_table(9_999)) is False


def _status_headline(seeds=range(10)):
    rows = []
    for s in seeds:
        for m in ["xgb", "xgb_robust", "adv_naive_G1", "adv_sym_G1G2", "adv_sym_P"]:
            rows.append({"variant": "all", "model": m, "seed": s, "clean_recall": 0.95, "worst_G1": 0.9,
                         "worst_G2": 0.9, "worst_P": 0.2 if m == "xgb" else 0.8, "mutben_fpr_P": 0.001})
    return pd.DataFrame(rows)


def test_status_and_interpretable_columns_follow_the_resolution_rule(tmp_path, monkeypatch):
    from idsbench.pcap import replication as RP

    files = {"pcap2017": tmp_path / "t17.csv", "pcap2018": tmp_path / "t18.csv"}
    _thresholds_table(2537).to_csv(files["pcap2017"], index=False)       # underpowered base run
    _thresholds_table(102186).to_csv(files["pcap2018"], index=False)     # resolvable negative control
    monkeypatch.setattr(RP, "_thresholds_path", lambda ds: files[ds])
    h = _status_headline()
    chk = RP.checks({("pcap2017", "xgb"): h, ("pcap2018", "xgb"): h}).set_index("dataset")
    assert list(RP.checks({("pcap2018", "xgb"): h}).columns)[-3:-1] == ["status", "interpretable"]
    assert chk.loc["pcap2017", "status"] == "inconclusive" and bool(chk.loc["pcap2017", "interpretable"]) is False
    assert chk.loc["pcap2018", "status"] == "negative_control" and bool(chk.loc["pcap2018", "interpretable"]) is False


def test_resolved_base_dataset_keeps_its_interpretable_status(tmp_path, monkeypatch):
    from idsbench.pcap import replication as RP

    p = tmp_path / "t.csv"
    _thresholds_table(105820).to_csv(p, index=False)
    monkeypatch.setattr(RP, "_thresholds_path", lambda ds: p)
    assert RP.status("pcap2017")[0] == "interpretable"
    assert RP.interpretable("pcap2017")[0] is True
