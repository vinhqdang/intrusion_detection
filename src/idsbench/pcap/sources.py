"""Sources of the packet-level replication data, with provenance (design/design_pcap2.md section 1).

CSE-CIC-IDS2018: members of the public ``pcap.zip`` of each day, read by HTTP range requests (``remotezip``), so only
the members that are needed are downloaded and the 40 to 60 GB archives are never fetched whole.
CIC-IoT2023: files of the Hugging Face mirror, downloaded whole.

Every fetched file is written into its own directory and recorded with its source URL, member name, size and SHA-256
digest. Fetched files are data, never code: they are only read by the packet parser.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

S3_RAW = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/"
S3_CSV = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
HF_RESOLVE = "https://huggingface.co/datasets/bencorn/CIC-IoT-2023/resolve/main/"
HF_TREE = "https://huggingface.co/api/datasets/bencorn/CIC-IoT-2023/tree/main?recursive=true"
CHUNK = 1 << 22


def safe_name(member: str) -> str:
    """File name for a zip member or repository path (no directories, no characters outside [A-Za-z0-9._-])."""
    return re.sub(r"[^A-Za-z0-9._-]+", "_", member.replace("/", "_")).strip("_")


def sha256_file(path: str | Path, chunk: int = 1 << 24) -> tuple[str, int]:
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
            n += len(b)
    return h.hexdigest(), n


def _remote_zip(url: str):
    from remotezip import RemoteZip

    return RemoteZip(url)


def fetch_zip_member(day: str, member: str, dest_dir: str | Path, base: str = S3_RAW,
                     zip_factory=_remote_zip) -> dict:
    """Download one member of ``<base><day>/pcap.zip`` into ``dest_dir`` and return its provenance record.

    ``zip_factory`` opens a zip-like object for a URL (remotezip in production; a local zip file in tests).
    """
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    url = f"{base}{urllib.parse.quote(day)}/pcap.zip"
    dest = dest_dir / safe_name(member)
    t0 = time.time()
    with zip_factory(url) as z:
        info = z.getinfo(member)
        with z.open(member) as src, open(dest, "wb") as out:
            while True:
                b = src.read(CHUNK)
                if not b:
                    break
                out.write(b)
    digest, size = sha256_file(dest)
    if size != info.file_size:
        raise IOError(f"{member}: wrote {size} bytes, archive says {info.file_size}")
    return {"source": url, "member": member, "file": str(dest), "bytes": size, "sha256": digest,
            "seconds": round(time.time() - t0, 1), "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def zip_members(day: str, base: str = S3_RAW, zip_factory=_remote_zip) -> list[tuple[str, int]]:
    """(member name, uncompressed size) of every member of a day's archive. Reads only the archive directory."""
    url = f"{base}{urllib.parse.quote(day)}/pcap.zip"
    with zip_factory(url) as z:
        return [(i.filename, i.file_size) for i in z.infolist() if not i.filename.endswith("/")]


def hf_tree(url: str = HF_TREE) -> list[dict]:
    with urllib.request.urlopen(url, timeout=120) as r:
        return json.loads(r.read().decode())


def fetch_hf_file(path: str, dest_dir: str | Path, base: str = HF_RESOLVE) -> dict:
    """Download one file of the Hugging Face mirror into ``dest_dir`` and return its provenance record."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    url = base + urllib.parse.quote(path)
    dest = dest_dir / safe_name(path)
    t0 = time.time()
    with urllib.request.urlopen(url, timeout=600) as r, open(dest, "wb") as out:
        while True:
            b = r.read(CHUNK)
            if not b:
                break
            out.write(b)
    digest, size = sha256_file(dest)
    return {"source": url, "member": path, "file": str(dest), "bytes": size, "sha256": digest,
            "seconds": round(time.time() - t0, 1), "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def fetch_csv(name: str, dest_dir: str | Path) -> dict:
    """Download one processed CSE-CIC-IDS2018 CSV (validation reference) unless it is already present."""
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    url = S3_CSV + urllib.parse.quote(name)
    dest = dest_dir / name
    if not dest.exists():
        with urllib.request.urlopen(url, timeout=600) as r, open(dest, "wb") as out:
            while True:
                b = r.read(CHUNK)
                if not b:
                    break
                out.write(b)
    digest, size = sha256_file(dest)
    return {"source": url, "member": name, "file": str(dest), "bytes": size, "sha256": digest}


def _append_log(path: str | Path, record: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a") as fh:
        fh.write(json.dumps(record) + "\n")


def main(argv=None):
    import argparse

    ap = argparse.ArgumentParser(prog="python -m idsbench.pcap.sources")
    sub = ap.add_subparsers(dest="cmd", required=True)
    z = sub.add_parser("zip", help="fetch members of one day's CSE-CIC-IDS2018 pcap.zip")
    z.add_argument("--day", required=True)
    z.add_argument("--members", nargs="+", required=True)
    z.add_argument("--dest", required=True)
    z.add_argument("--log", required=True, help="provenance file (JSON lines), appended")
    c = sub.add_parser("csv", help="fetch processed CSE-CIC-IDS2018 CSVs (validation reference)")
    c.add_argument("--names", nargs="+", required=True)
    c.add_argument("--dest", required=True)
    c.add_argument("--log", required=True)
    h = sub.add_parser("hf", help="fetch files of the CIC-IoT2023 Hugging Face mirror")
    h.add_argument("--paths", nargs="+", required=True)
    h.add_argument("--dest", required=True)
    h.add_argument("--log", required=True)
    u = sub.add_parser("url", help="fetch one URL (screening datasets), with optional published md5")
    u.add_argument("--url", required=True)
    u.add_argument("--dest", required=True)
    u.add_argument("--name", default=None)
    u.add_argument("--md5", default=None)
    u.add_argument("--log", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "url":
        rec = fetch_url(args.url, args.dest, args.name, args.md5)
        _append_log(args.log, rec)
        print(json.dumps(rec), flush=True)
    elif args.cmd == "zip":
        for m in args.members:
            rec = fetch_zip_member(args.day, m, args.dest)
            _append_log(args.log, rec)
            print(json.dumps(rec), flush=True)
    elif args.cmd == "csv":
        for n in args.names:
            rec = fetch_csv(n, args.dest)
            _append_log(args.log, rec)
            print(json.dumps(rec), flush=True)
    else:
        for p in args.paths:
            rec = fetch_hf_file(p, args.dest)
            _append_log(args.log, rec)
            print(json.dumps(rec), flush=True)



def fetch_url(url: str, dest_dir: str | Path, name: str | None = None, expected_md5: str | None = None) -> dict:
    """Download one URL (Zenodo, CTU, Hugging Face resolve) into ``dest_dir``; return its provenance record.

    The file is written under a temporary name and renamed only after the transfer completes. If ``expected_md5`` is
    given (Zenodo publishes one per file), the digest of the download must match it.
    """
    import hashlib

    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    name = name or safe_name(urllib.parse.urlsplit(url).path.rstrip("/").split("/")[-1] or "download")
    dest = dest_dir / name
    tmp = dest_dir / (name + ".part")
    t0 = time.time()
    md5 = hashlib.md5()
    req = urllib.request.Request(url, headers={"User-Agent": "idsbench-replication/1.0"})
    with urllib.request.urlopen(req, timeout=900) as r, open(tmp, "wb") as out:
        while True:
            b = r.read(CHUNK)
            if not b:
                break
            out.write(b)
            md5.update(b)
    tmp.replace(dest)
    digest, size = sha256_file(dest)
    if expected_md5 and md5.hexdigest() != expected_md5:
        raise IOError(f"{name}: md5 {md5.hexdigest()} does not match the published {expected_md5}")
    return {"source": url, "member": name, "file": str(dest), "bytes": size, "sha256": digest,
            "md5_verified": bool(expected_md5), "seconds": round(time.time() - t0, 1),
            "fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


if __name__ == "__main__":
    main()
