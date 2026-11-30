"""CIC-IoT2023 labels: the cross-file background rule of G1, and the G3 behaviour gate (synthetic flows)."""
import numpy as np
import pytest

from idsbench.pcap import labeliot as LI
from idsbench.pcap.label2018 import _ip

TCP = 6


def _syn(triples):
    """SYN-opener table from (src, dst, dport, count) rows."""
    src, dst, dport = [], [], []
    for s, d, p, n in triples:
        src += [_ip(s)] * n
        dst += [_ip(d)] * n
        dport += [p] * n
    n = len(src)
    return {"src": np.asarray(src, dtype=np.uint64), "dst": np.asarray(dst, dtype=np.uint64),
            "dport": np.asarray(dport, dtype=np.int64), "ts": np.arange(n, dtype=np.int64)}


def _fake_tables(monkeypatch, files):
    monkeypatch.setattr(LI, "syn_table", lambda path, chunk=0: files[path])


def test_background_triple_recurring_in_other_attack_files_is_not_the_attacker(monkeypatch):
    """The busiest triple of file A (a host that browses in every capture) recurs in file B, so it is background; the
    attacker of A is the triple that is specific to A."""
    files = {
        "A": _syn([("10.0.0.5", "10.0.1.1", 80, 1000), ("10.0.0.9", "10.0.2.2", 9999, 300)]),
        "B": _syn([("10.0.0.5", "10.0.1.1", 80, 800), ("10.0.0.7", "10.0.3.3", 443, 50)]),
        "benign": _syn([("10.0.0.3", "10.0.9.9", 22, 500)]),
    }
    _fake_tables(monkeypatch, files)
    out = LI.gate_all({"A": "A", "B": "B"}, ["benign"], log=lambda m: None)
    assert out["A"]["attacker"] == "10.0.0.9" and out["A"]["attack_port"] == 9999
    assert out["A"]["decision"] == "passes G1"
    cand = {c["attacker"]: c for c in out["A"]["candidates"]}
    assert cand["10.0.0.5"]["recurs_in_other_attack_files"] is True
    assert cand["10.0.0.9"]["recurs_in_other_attack_files"] is False


def test_g1_drops_a_family_whose_two_busiest_sources_are_not_dominant(monkeypatch):
    files = {"C": _syn([("10.0.0.1", "10.0.5.5", 8080, 200), ("10.0.0.2", "10.0.5.5", 8080, 200),
                        ("10.0.0.3", "10.0.5.5", 8080, 200)]),
             "benign": _syn([("10.0.0.3", "10.0.9.9", 22, 500)])}
    _fake_tables(monkeypatch, files)
    out = LI.gate_all({"C": "C"}, ["benign"], log=lambda m: None)
    assert out["C"]["decision"] == "dropped"
    assert out["C"]["share_top2"] == pytest.approx(400 / 600)


def _flows(src, dst, dport, conn, pay):
    n = len(conn)
    return dict(src=np.full(n, _ip(src)), dst=np.full(n, _ip(dst)), dport=np.asarray(dport, np.int64),
                proto=np.full(n, TCP), connection=np.asarray(conn, bool), client_payload=np.asarray(pay, np.int64))


def test_g3_brute_force_needs_client_payload_in_half_of_the_labelled_connections():
    base = _flows("10.1.0.1", "10.1.0.2", [9999] * 5, [True] * 5, [10, 0, 5, 0, 0])
    s = LI.g3_stats(**base, attacker="10.1.0.1", target="10.1.0.2", port=9999)
    assert s["labelled_connection_client_payload_share"] == pytest.approx(0.4)
    assert LI.g3_decision("brute", s)[0] is False
    ok = _flows("10.1.0.1", "10.1.0.2", [9999] * 5, [True] * 5, [10, 0, 5, 3, 0])
    s = LI.g3_stats(**ok, attacker="10.1.0.1", target="10.1.0.2", port=9999)
    assert LI.g3_decision("brute", s) == (True, "")


def test_g3_brute_force_ignores_flows_that_are_not_connections():
    f = _flows("10.1.0.1", "10.1.0.2", [9999] * 4, [True, True, False, False], [0, 0, 500, 500])
    s = LI.g3_stats(**f, attacker="10.1.0.1", target="10.1.0.2", port=9999)
    assert s["labelled_connection_flows"] == 2
    assert s["labelled_connection_client_payload_share"] == 0.0
    assert LI.g3_decision("brute", s)[0] is False


def test_g3_recon_needs_the_attacker_to_probe_20_ports_and_the_labels_to_cover_them():
    stats = {"attacker_distinct_ports": 25, "labelled_distinct_ports": 1}
    ok, why = LI.g3_decision("recon", stats)
    assert ok is False and "cover 1 distinct ports" in why
    assert LI.g3_decision("recon", {"attacker_distinct_ports": 5, "labelled_distinct_ports": 5})[0] is False
    assert LI.g3_decision("recon", {"attacker_distinct_ports": 20, "labelled_distinct_ports": 20}) == (True, "")


def test_combine_keeps_a_family_only_when_g1_g2_and_g3_pass():
    g1 = {"A": {"decision": "passes G1", "reason": ""}, "B": {"decision": "dropped", "reason": "two sources hold 0.6"}}
    g2 = {"A": {"decision": "passes G2"}}
    g3 = {"A": {"decision": "dropped", "reason": "client payload low"}}
    out = LI.combine(g1, g2, g3)
    assert out["A"]["decision"] == "dropped" and out["A"]["reason"] == "G3: client payload low"
    assert out["B"]["decision"] == "dropped" and out["B"]["reason"] == "G1: two sources hold 0.6"
    g3_ok = {"A": {"decision": "passes G3"}}
    assert LI.combine(g1, g2, g3_ok)["A"]["decision"] == "kept"
