"""Member fetch from a zip archive (remote range requests are mocked by a local zip file)."""
import hashlib
import zipfile

import pytest

from idsbench.pcap import sources as S


def test_safe_name():
    assert S.safe_name("pcap/UCAP172.31.69.25-part1.pcap") == "pcap_UCAP172.31.69.25-part1.pcap"
    assert S.safe_name("pcap/capDESKTOP-AN3U28N-172.31.64.111") == "pcap_capDESKTOP-AN3U28N-172.31.64.111"


def test_fetch_member_records_size_and_digest(tmp_path):
    payload = bytes(range(256)) * 1000
    arc = tmp_path / "pcap.zip"
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("pcap/UCAP172.31.69.25", payload)
        z.writestr("pcap/other", b"x")
    urls = []

    def factory(url):
        urls.append(url)
        return zipfile.ZipFile(arc)

    rec = S.fetch_zip_member("Wednesday-14-02-2018", "pcap/UCAP172.31.69.25", tmp_path / "raw",
                             base="https://example.invalid/", zip_factory=factory)
    assert urls == ["https://example.invalid/Wednesday-14-02-2018/pcap.zip"]
    assert rec["bytes"] == len(payload)
    assert rec["sha256"] == hashlib.sha256(payload).hexdigest()
    with open(rec["file"], "rb") as fh:
        assert fh.read() == payload


def test_fetch_member_rejects_missing_member(tmp_path):
    arc = tmp_path / "pcap.zip"
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("pcap/a", b"1")
    with pytest.raises(KeyError):
        S.fetch_zip_member("d", "pcap/missing", tmp_path / "raw", base="https://e.invalid/",
                           zip_factory=lambda url: zipfile.ZipFile(arc))


def test_zip_members_lists_files_only(tmp_path):
    arc = tmp_path / "pcap.zip"
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr("pcap/", b"")
        z.writestr("pcap/a", b"12")
    mem = S.zip_members("d", base="https://e.invalid/", zip_factory=lambda url: zipfile.ZipFile(arc))
    assert mem == [("pcap/a", 2)]
