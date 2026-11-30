"""Rule labels for Zenodo 24560977 (design/design_pcap3.md section 2, D6): the brute-force family only.

The archive has one capture per attack and one benign capture, from a lab cluster (10.244.x.x). Its logs are Frigate
NVR logs, a web access log and Suricata fast logs. The Suricata alerts are invalid-checksum noise and do not name an
attacker, and the slow-DoS captures (slowloris, slowread, rudy) have no attacker in any log, so those families cannot
be labelled from the logs and are not built (recorded in the SUMMARY).

Brute force (the access log of the login service): every request whose user agent is "Mozilla/5.0 (Hydra)" comes from
one of the two attacker addresses. The attack window is the first to the last such request (the access log is local
time, +0100; the capture clock is UTC). A flow is an attack when its initiator is one of those addresses, its destination
port is the port of the requests (8080, measured from the capture), and its first packet falls in the window.

Codes: 0 benign for every other flow, 1 for brute force. The join statistics count the logged requests and the requests
covered by a labelled flow of the same attacker (a flow covers a request when the request time lies between its first
and last packet).
"""

from __future__ import annotations

import datetime as _dt
import re
from pathlib import Path

import numpy as np

LOG = Path("data/z24560977/extracted/Dataset/brute-force/bruteforce-logs.txt")
FAMILY = "Hydra-BruteForce"
ATTACKERS = ("10.244.71.100", "10.244.78.155")   # the sources of the Hydra requests in the log (both counted)
ATTACK_PORT = 8080
_LINE = re.compile(r'(\d+\.\d+\.\d+\.\d+) - - \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d+) .*"Mozilla/5.0 \(Hydra\)"')
_TS = "%d/%b/%Y:%H:%M:%S %z"


def _ip(s: str) -> int:
    return int.from_bytes(bytes(int(x) for x in s.split(".")), "big")


def hydra_requests(path: Path = LOG) -> tuple[np.ndarray, np.ndarray]:
    """(attacker address as integer, request time in UTC epoch seconds) of the Hydra requests in the log."""
    src, t = [], []
    with open(path, errors="replace") as fh:
        for line in fh:
            if "Hydra" not in line:
                continue
            m = _LINE.search(line)
            if not m or m.group(1) not in ATTACKERS:
                continue
            src.append(_ip(m.group(1)))
            t.append(_dt.datetime.strptime(m.group(2), _TS).timestamp())
    return np.asarray(src, dtype=np.int64), np.asarray(t, dtype=np.float64)


def labeller(cname: str, pk: dict, meta: dict, path: Path = LOG):
    """Codes of the flows of one capture (0 benign, 1 brute force) and the join statistics."""
    from .build_screen import flow_duration_s

    req_src, req_t = hydra_requests(path)
    lo, hi = float(req_t.min()), float(req_t.max()) + 1.0
    f_src = meta["init_src"].astype(np.int64)
    f_start = meta["first_ts"].astype(np.float64) / 1e6
    f_end = f_start + flow_duration_s(pk, meta)
    att = np.isin(f_src, np.asarray([_ip(a) for a in ATTACKERS], dtype=np.int64))
    in_win = (f_start >= lo) & (f_start < hi)
    is_attack = att & in_win & (meta["init_dport"] == ATTACK_PORT)
    codes = np.where(is_attack, 1, 0).astype(np.int64)
    # requests covered by a labelled flow of the same attacker
    covered = 0
    if is_attack.any():
        a_src, a_start, a_end = f_src[is_attack], f_start[is_attack], f_end[is_attack]
        for s in np.unique(req_src):
            tt = req_t[req_src == s]
            cover = ((tt[:, None] >= a_start[a_src == s][None, :]) & (tt[:, None] <= a_end[a_src == s][None, :])).any(1)
            covered += int(cover.sum())
    info = {"join": {FAMILY: {"csv_rows": int(len(req_t)), "matched_rows": int(covered)}},
            "per_capture": {"flows": int(len(codes)), "attack_flows": int(is_attack.sum()),
                            "attack_flows_without_handshake": int((is_attack & ~meta["connection"]).sum()),
                            "log_window_utc": [_dt.datetime.fromtimestamp(lo, _dt.timezone.utc).isoformat(),
                                               _dt.datetime.fromtimestamp(hi, _dt.timezone.utc).isoformat()]}}
    return codes, info
