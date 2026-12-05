"""Tests for the PCAP UDP fragment reassembly service.

Run from the repository root:
    python3 -m pytest -q
"""

from __future__ import annotations

import json
import os
import random
import struct
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from app.main import app  # noqa: E402
from app.reassembly import ReassemblyEngine  # noqa: E402
from app.pcap import process_pcap_file  # noqa: E402

SAMPLES = REPO_ROOT / "samples"
EXPECTED = json.loads((SAMPLES / "expected.json").read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# Independent reference accounting model (mirrors the documented contract)
# --------------------------------------------------------------------------- #
class ReferenceModel:
    """Minimal state container for the independent reference replay."""

    def __init__(self, cap):
        self.cap = cap
        self.groups: dict = {}
        self.mem = 0
        self.peak = 0
        self.spill = 0
        self.completed: dict = {}
        self.missing: set = set()

    def finish(self):
        for key, g in self.groups.items():
            chunks = dict(g["ram"])
            chunks.update(g["spilled"])
            total = g["total"]
            complete = total is not None and total >= 8
            if complete:
                cursor = 0
                for start in sorted(chunks):
                    if start != cursor:
                        complete = False
                        break
                    cursor = start + len(chunks[start])
                complete = complete and cursor == total
            if not complete:
                self.missing.add(key)
        return self.missing


# The reference above archives spilled chunks separately; patch eviction to
# retain copies in a "spilled" archive so final assembly can be checked.
def _reference_feed_with_archive(ref, key, start, data, mf):
    """Feed one event while keeping spilled chunk bytes for the reference."""
    if key in ref.completed:
        return
    g = ref.groups.setdefault(key, {"ram": {}, "seen": set(), "total": None, "spilled": {}})
    if not mf:
        g["total"] = start + len(data)
    if start in g["seen"]:
        return
    g["seen"].add(start)
    g["ram"][start] = data
    ref.mem += len(data)
    ref.peak = max(ref.peak, ref.mem)
    if ref.cap is not None:
        while ref.mem > ref.cap:
            candidates = [k for k, gg in ref.groups.items() if gg["ram"]]
            if not candidates:
                break
            target = max(
                candidates,
                key=lambda k: (sum(map(len, ref.groups[k]["ram"].values())), k),
            )
            tg = ref.groups[target]
            for s in sorted(tg["ram"]):
                chunk = tg["ram"].pop(s)
                tg["spilled"][s] = chunk
                ref.spill += len(chunk)
                ref.mem -= len(chunk)
    # finalize
    if g["total"] is not None and g["total"] >= 8:
        chunks = dict(g["ram"])
        chunks.update(g["spilled"])
        total = g["total"]
        buf = bytearray(total)
        cursor = 0
        complete = True
        for s in sorted(chunks):
            chunk = chunks[s]
            if s != cursor or s + len(chunk) > total:
                complete = False
                break
            buf[s : s + len(chunk)] = chunk
            cursor = s + len(chunk)
        if complete and cursor == total:
            ref.completed[key] = bytes(buf[8:])
            ref.mem -= sum(map(len, g["ram"].values()))
            g["ram"].clear()
            ref.groups.pop(key, None)


# --------------------------------------------------------------------------- #
# Sample-capture tests through the real dpkt reading path
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("limit", [None, 10 ** 9, 512, 0])
def test_complete_pcap_matches_ground_truth(tmp_path, limit):
    report = process_pcap_file(SAMPLES / "complete.pcap", limit, tmp_path / "spill")
    expected = EXPECTED["complete.pcap"]

    assert report["metrics"]["pcap_packets_read"] == expected["packets_written"] == 14
    assert report["missing"] == []
    assert report["reassembled_count"] == 2
    by_id = {m["ip_id"]: m for m in report["completed"]}
    for exp in expected["completed"]:
        got = by_id[exp["ip_id"]]
        assert got["src"] == exp["src"]
        assert got["dst"] == exp["dst"]
        assert got["udp_src_port"] == exp["udp_src_port"]
        assert got["udp_dst_port"] == exp["udp_dst_port"]
        assert got["udp_payload_bytes"] == exp["payload_bytes"]
        assert got["udp_payload_hex"] == exp["payload_hex"]

    m = report["metrics"]
    if limit is None or limit >= 10 ** 9:
        assert m["fragment_extra_disk_written_bytes"] == 0
        assert m["pending_memory_peak_bytes"] == 4208  # largest message fully resident
    elif limit == 512:
        assert m["pending_memory_peak_bytes"] == 1136
        assert m["fragment_extra_disk_written_bytes"] == 7216  # 4208 + 3008
    elif limit == 0:
        assert m["pending_memory_peak_bytes"] == 1024
        assert m["fragment_extra_disk_written_bytes"] == 7216


def test_missing_pcap_reports_only_key(tmp_path):
    report = process_pcap_file(SAMPLES / "missing.pcap", None, tmp_path / "spill")
    expected = EXPECTED["missing.pcap"]

    assert report["metrics"]["pcap_packets_read"] == 10
    assert report["reassembled_count"] == 1
    assert report["missing"] == expected["missing"]
    for entry in report["missing"]:
        assert set(entry.keys()) == {"src", "dst", "ip_id"}

    c = report["completed"][0]
    exp_c = expected["completed"][0]
    assert c["udp_payload_hex"] == exp_c["payload_hex"]
    assert report["metrics"]["pending_memory_peak_bytes"] == 2508
    assert report["metrics"]["fragment_extra_disk_written_bytes"] == 0


@pytest.mark.parametrize("limit", [512, 0, 37])
def test_missing_pcap_low_memory_still_restores_complete(tmp_path, limit):
    report = process_pcap_file(SAMPLES / "missing.pcap", limit, tmp_path / "spill")
    exp_c = EXPECTED["missing.pcap"]["completed"][0]
    assert report["reassembled_count"] == 1
    assert report["completed"][0]["udp_payload_hex"] == exp_c["payload_hex"]
    assert report["missing"] == EXPECTED["missing.pcap"]["missing"]
    if limit <= 512:
        assert report["metrics"]["fragment_extra_disk_written_bytes"] > 0


# --------------------------------------------------------------------------- #
# Randomised differential test against the reference model
# --------------------------------------------------------------------------- #
def _random_ip_payload(rng: random.Random, payload_len: int, sport: int, dport: int) -> bytes:
    payload = bytes(rng.randrange(256) for _ in range(payload_len))
    return struct.pack("!HHHH", sport, dport, 8 + payload_len, 0) + payload


def test_random_orders_duplicates_drops_and_caps_match_reference(tmp_path):
    rng = random.Random(20261205)
    for trial in range(60):
        cap = rng.choice([None, 0, 1, 64, 256, 1024, rng.randint(1, 4000)])
        spill_dir = tmp_path / f"spill-{trial}"
        engine = ReassemblyEngine(spill_dir=spill_dir, max_pending_bytes=cap)
        ref = ReferenceModel(cap)

        messages = []
        for mi in range(rng.randint(1, 4)):
            payload_len = rng.randint(0, 5000)
            chunk_size = rng.choice([8, 64, 128, 512, 1024, 1480])
            key = (f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{mi+1}",
                   f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{mi+10}",
                   1000 + mi)
            ip_payload = _random_ip_payload(rng, payload_len, 4000 + mi, 5000 + mi)
            chunks = [ip_payload[i : i + chunk_size] for i in range(0, len(ip_payload), chunk_size)]
            drop = rng.choice([False, False, True])  # 1/3 of trials drop a fragment
            dropped_index = rng.randrange(len(chunks)) if drop and len(chunks) > 1 else None
            indices = [i for i in range(len(chunks)) if i != dropped_index]
            rng.shuffle(indices)
            messages.append((key, chunks, indices, dropped_index, ip_payload))

            for idx in indices:
                start = idx * chunk_size
                data = chunks[idx]
                mf = idx != len(chunks) - 1
                engine.process_fragment(key, start, data, mf)
                _reference_feed_with_archive(ref, key, start, data, mf)
                if rng.random() < 0.25:  # duplicate the just-sent fragment
                    engine.process_fragment(key, start, data, mf)
                    _reference_feed_with_archive(ref, key, start, data, mf)

        report = engine.build_report()
        ref_missing = ref.finish()

        # Metrics agree with the independent accounting model.
        assert report["metrics"]["pending_memory_peak_bytes"] == ref.peak, (trial, cap)
        assert report["metrics"]["fragment_extra_disk_written_bytes"] == ref.spill, (trial, cap)

        # Complete payloads match the generated ground truth exactly.
        completed_by_key = {(c["src"], c["dst"], c["ip_id"]): c for c in report["completed"]}
        for key, chunks, indices, dropped_index, ip_payload in messages:
            expected_payload = ip_payload[8:]
            if dropped_index is None:
                assert key in completed_by_key, (trial, key, cap)
                got_hex = completed_by_key[key]["udp_payload_hex"]
                assert bytes.fromhex(got_hex) == expected_payload
                assert key in ref.completed
                assert ref.completed[key] == expected_payload
            else:
                assert key not in completed_by_key
                assert any(
                    m["src"] == key[0] and m["dst"] == key[1] and m["ip_id"] == key[2]
                    for m in report["missing"]
                )
                assert key in ref_missing


# --------------------------------------------------------------------------- #
# HTTP API tests (FastAPI TestClient)
# --------------------------------------------------------------------------- #
@pytest.fixture()
def client(tmp_path, monkeypatch):
    import app.main as main_module

    monkeypatch.setattr(main_module, "PCAP_DIR", tmp_path / "pcaps")
    monkeypatch.setattr(main_module, "SPILL_ROOT", tmp_path / "spill")
    with TestClient(app) as test_client:
        yield test_client


def test_healthz(client):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_http_complete_upload_and_original_persisted(client, tmp_path):
    pcap_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "ok"
    assert body["metrics"]["pcap_packets_read"] == 14
    assert body["reassembled_count"] == 2
    assert body["missing"] == []
    expected = EXPECTED["complete.pcap"]["completed"]
    for got, exp in zip(sorted(body["completed"], key=lambda c: c["ip_id"]),
                        sorted(expected, key=lambda c: c["ip_id"])):
        assert got["udp_payload_hex"] == exp["payload_hex"]
    # Original capture was stored to disk and is byte-identical.
    stored = list((tmp_path / "pcaps").glob("*_complete.pcap"))
    assert len(stored) == 1
    assert stored[0].read_bytes() == pcap_bytes


def test_http_missing_and_low_memory_form(client):
    missing_bytes = (SAMPLES / "missing.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("missing.pcap", missing_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["missing"] == EXPECTED["missing.pcap"]["missing"]
    assert set(body["missing"][0].keys()) == {"src", "dst", "ip_id"}

    complete_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", complete_bytes, "application/vnd.tcpdump.pcap")},
        data={"max_pending_bytes": "512"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["max_pending_bytes"] == 512
    assert body["metrics"]["fragment_extra_disk_written_bytes"] == 7216
    assert body["metrics"]["pending_memory_peak_bytes"] == 1136
    assert body["reassembled_count"] == 2
    assert all(c["udp_payload_hex"] for c in body["completed"])


def test_http_query_limit_and_header(client):
    complete_bytes = (SAMPLES / "complete.pcap").read_bytes()
    resp = client.post(
        "/api/v1/pcap/reassemble?max_pending_bytes=0",
        files={"file": ("complete.pcap", complete_bytes, "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["max_pending_bytes"] == 0
    assert body["metrics"]["fragment_extra_disk_written_bytes"] == 7216
    assert body["metrics"]["pending_memory_peak_bytes"] == 1024

    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", complete_bytes, "application/vnd.tcpdump.pcap")},
        headers={"X-Max-Pending-Bytes": "256"},
    )
    assert resp.status_code == 200
    assert resp.json()["max_pending_bytes"] == 256
    assert resp.json()["metrics"]["fragment_extra_disk_written_bytes"] > 0


def test_http_invalid_limit_and_bad_pcap(client):
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("complete.pcap", b"x", "application/octet-stream")},
        data={"max_pending_bytes": "-1"},
    )
    assert resp.status_code == 422

    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("not_a_pcap.txt", b"this is definitely not a pcap file" * 4, "text/plain")},
    )
    assert resp.status_code == 400
    assert "pcap" in resp.json()["detail"].lower()


def test_http_empty_file(client):
    resp = client.post(
        "/api/v1/pcap/reassemble",
        files={"file": ("empty.pcap", b"", "application/vnd.tcpdump.pcap")},
    )
    assert resp.status_code == 400
