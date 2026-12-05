#!/usr/bin/env python3
"""Generate deterministic Ethernet PCAP samples for the reassembly service.

Produces in ``samples/``:

* ``complete.pcap`` -- two fully-reassemblable fragmented UDP messages;
  fragments are written out of order and some are duplicated; plus ARP/TCP/
  unfragmented-UDP/ICMP decoys that must be counted as read packets but are
  not reassembled.
* ``missing.pcap``  -- one complete message and one message with a missing
  middle fragment (only its (src, dst, ip_id) must be reported).
* ``expected.json`` -- ground-truth payloads, keys, packet counts and the
  ordered fragment event stream used by the self-test reference accounting.

Run:  python3 scripts/generate_samples.py
"""

from __future__ import annotations

import json
import socket
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional

import dpkt
import dpkt.arp
import dpkt.icmp
import dpkt.tcp
import dpkt.udp
from dpkt.ethernet import ETH_TYPE_ARP, ETH_TYPE_IP, Ethernet
from dpkt.ip import IP, IP_MF

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES_DIR = REPO_ROOT / "samples"

MAC_CLIENT = b"\x02\x00\x00\x00\x00\x01"
MAC_SERVER = b"\x02\x00\x00\x00\x00\x02"
MAC_BROADCAST = b"\xff\xff\xff\xff\xff\xff"
FRAG_CHUNK = 1024  # multiple of 8, as required by the IP fragment offset units


# --------------------------------------------------------------------------- #
# Packet builders
# --------------------------------------------------------------------------- #
def inet(s: str) -> bytes:
    return socket.inet_aton(s)


def make_payload(tag: str, length: int) -> bytes:
    pattern = tag.encode("ascii") + b"|"
    return (pattern * (length // len(pattern) + 1))[:length]


def udp_datagram(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    """Serialise a UDP datagram with a correct IPv4 pseudo-header checksum."""
    udp = dpkt.udp.UDP(sport=sport, dport=dport, ulen=8 + len(payload), data=payload)
    raw = bytes(udp)  # checksum field is zero at this point
    pseudo = struct.pack("!4s4sxBH", inet(src), inet(dst), dpkt.ip.IP_PROTO_UDP, len(raw))
    checksum = dpkt.in_cksum(pseudo + raw)
    udp.sum = checksum if checksum != 0 else 0xFFFF
    return bytes(udp)


def ethernet_frame(ip_packet: bytes, src_mac: bytes = MAC_CLIENT, dst_mac: bytes = MAC_SERVER) -> bytes:
    eth = Ethernet(dst=dst_mac, src=src_mac, type=ETH_TYPE_IP, data=ip_packet)
    return bytes(eth)


def fragment_frames(
    src: str,
    dst: str,
    ip_id: int,
    sport: int,
    dport: int,
    payload: bytes,
    chunk_size: int = FRAG_CHUNK,
) -> List[Dict]:
    """Return one descriptor per IP fragment in natural offset order."""
    udp_bytes = udp_datagram(src, dst, sport, dport, payload)
    chunks = [udp_bytes[i : i + chunk_size] for i in range(0, len(udp_bytes), chunk_size)]
    descriptors: List[Dict] = []
    for index, chunk in enumerate(chunks):
        start = index * chunk_size
        is_last = index == len(chunks) - 1
        flags_offset = (0 if is_last else IP_MF) | (start // 8)
        ip = IP()
        ip.len = 20 + len(chunk)
        ip.id = ip_id
        ip._flags_offset = flags_offset
        ip.ttl = 64
        ip.p = dpkt.ip.IP_PROTO_UDP
        ip.src = inet(src)
        ip.dst = inet(dst)
        ip.data = chunk  # raw IP-payload chunk (UDP header lives in chunk 0)
        frame = ethernet_frame(bytes(ip))
        descriptors.append(
            {
                "index": index,
                "start": start,
                "length": len(chunk),
                "mf": 0 if is_last else 1,
                "frame": frame,
            }
        )
    return descriptors


def arp_decoy() -> bytes:
    arp = dpkt.arp.ARP(
        op=dpkt.arp.ARP_OP_REQUEST,
        sha=MAC_CLIENT,
        spa=inet("10.0.0.1"),
        tha=b"\x00" * 6,
        tpa=inet("10.0.0.2"),
    )
    return bytes(Ethernet(dst=MAC_BROADCAST, src=MAC_CLIENT, type=ETH_TYPE_ARP, data=arp))


def tcp_decoy() -> bytes:
    tcp = dpkt.tcp.TCP(
        sport=12345,
        dport=80,
        seq=1000,
        ack=0,
        off=5,
        flags=dpkt.tcp.TH_SYN,
        win=64240,
    )
    ip = IP()
    ip.len = 40
    ip.id = 0x9999
    ip._flags_offset = 0
    ip.ttl = 64
    ip.p = dpkt.ip.IP_PROTO_TCP
    ip.src = inet("10.0.0.9")
    ip.dst = inet("8.8.8.8")
    ip.data = tcp
    return ethernet_frame(bytes(ip), src_mac=MAC_CLIENT, dst_mac=MAC_SERVER)


def unfragmented_udp_decoy() -> bytes:
    payload = b"decoy: unfragmented UDP must be skipped"
    udp = dpkt.udp.UDP(sport=9999, dport=9999, ulen=8 + len(payload), data=payload)
    ip = IP()
    ip.len = 20 + 8 + len(payload)
    ip.id = 0x7777
    ip._flags_offset = 0
    ip.ttl = 64
    ip.p = dpkt.ip.IP_PROTO_UDP
    ip.src = inet("10.99.0.1")
    ip.dst = inet("10.99.0.2")
    ip.data = udp  # dpkt computes the UDP checksum while serialising IP
    return ethernet_frame(bytes(ip))


def icmp_decoy() -> bytes:
    echo = dpkt.icmp.ICMP.Echo(id=0x1234, seq=1, data=b"ping-decoy")
    icmp = dpkt.icmp.ICMP(type=8, code=0, data=echo)
    ip = IP()
    ip.len = 20 + len(bytes(icmp))
    ip.id = 0x8888
    ip._flags_offset = 0
    ip.ttl = 64
    ip.p = dpkt.ip.IP_PROTO_ICMP
    ip.src = inet("10.0.0.7")
    ip.dst = inet("10.0.0.8")
    ip.data = icmp
    return ethernet_frame(bytes(ip))


# --------------------------------------------------------------------------- #
# Capture assembly
# --------------------------------------------------------------------------- #
class CaptureWriter:
    def __init__(self) -> None:
        self.frames: List[bytes] = []
        # One manifest event per written packet:
        # {"kind": "decoy"} or {"kind": "fragment", "key": [...], "start", "length", "mf", "duplicate"}
        self.events: List[Dict] = []

    def add_decoy(self, frame: bytes) -> None:
        self.frames.append(frame)
        self.events.append({"kind": "decoy"})

    def add_fragment(self, desc: Dict, key: tuple, duplicate: bool = False) -> None:
        self.frames.append(desc["frame"])
        self.events.append(
            {
                "kind": "fragment",
                "key": list(key),
                "start": desc["start"],
                "length": desc["length"],
                "mf": desc["mf"],
                "duplicate": duplicate,
            }
        )

    def write(self, path: Path) -> int:
        with path.open("wb") as handle:
            writer = dpkt.pcap.Writer(handle, snaplen=65535, linktype=dpkt.pcap.DLT_EN10MB)
            for index, frame in enumerate(self.frames):
                writer.writepkt(frame, ts=1700000000.0 + index * 0.001)
        return len(self.frames)


def build_complete_capture() -> tuple[CaptureWriter, List[Dict]]:
    cap = CaptureWriter()
    cap.add_decoy(arp_decoy())
    cap.add_decoy(tcp_decoy())
    cap.add_decoy(unfragmented_udp_decoy())
    cap.add_decoy(icmp_decoy())

    expectations: List[Dict] = []

    # Message A: 4200-byte payload -> 4208-byte UDP datagram -> 5 fragments.
    a_payload = make_payload("UDP-REPLAY-COMPLETE-A", 4200)
    a_key = ("10.10.0.1", "10.10.0.2", 1001)
    a_frags = fragment_frames(*a_key[:2], a_key[2], 5001, 6001, a_payload)
    for index in [4, 0, 3, 1, 2]:  # deliberately out of order
        cap.add_fragment(a_frags[index], a_key)
    cap.add_fragment(a_frags[1], a_key, duplicate=True)  # repeated fragment
    expectations.append(
        {
            "src": a_key[0],
            "dst": a_key[1],
            "ip_id": a_key[2],
            "udp_src_port": 5001,
            "udp_dst_port": 6001,
            "payload_bytes": len(a_payload),
            "payload_hex": a_payload.hex(),
        }
    )

    # Message B: 3000-byte payload -> 3008 bytes -> 3 fragments.
    b_payload = make_payload("UDP-REPLAY-COMPLETE-B", 3000)
    b_key = ("10.10.0.3", "10.10.0.4", 2002)
    b_frags = fragment_frames(*b_key[:2], b_key[2], 5002, 6002, b_payload)
    for index in [2, 0, 1]:  # out of order: last, first, middle
        cap.add_fragment(b_frags[index], b_key)
    cap.add_fragment(b_frags[0], b_key, duplicate=True)
    expectations.append(
        {
            "src": b_key[0],
            "dst": b_key[1],
            "ip_id": b_key[2],
            "udp_src_port": 5002,
            "udp_dst_port": 6002,
            "payload_bytes": len(b_payload),
            "payload_hex": b_payload.hex(),
        }
    )
    return cap, expectations


def build_missing_capture() -> tuple[CaptureWriter, List[Dict], List[Dict]]:
    cap = CaptureWriter()
    cap.add_decoy(arp_decoy())
    cap.add_decoy(tcp_decoy())
    cap.add_decoy(unfragmented_udp_decoy())

    completed: List[Dict] = []
    missing: List[Dict] = []

    # Message C: fully present (2500-byte payload -> 2508 -> 3 fragments).
    c_payload = make_payload("UDP-REPLAY-COMPLETE-C", 2500)
    c_key = ("10.20.0.1", "10.20.0.2", 3003)
    c_frags = fragment_frames(*c_key[:2], c_key[2], 7001, 7002, c_payload)
    for index in [1, 2, 0]:
        cap.add_fragment(c_frags[index], c_key)
    cap.add_fragment(c_frags[1], c_key, duplicate=True)
    completed.append(
        {
            "src": c_key[0],
            "dst": c_key[1],
            "ip_id": c_key[2],
            "udp_src_port": 7001,
            "udp_dst_port": 7002,
            "payload_bytes": len(c_payload),
            "payload_hex": c_payload.hex(),
        }
    )

    # Message D: middle fragment (index 1, offset 1024) is absent.
    d_payload = make_payload("UDP-REPLAY-MISSING-D", 3000)
    d_key = ("10.20.0.5", "10.20.0.6", 4004)
    d_frags = fragment_frames(*d_key[:2], d_key[2], 8001, 8002, d_payload)
    cap.add_fragment(d_frags[2], d_key)  # last fragment first (MF=0)
    cap.add_fragment(d_frags[0], d_key)  # first fragment
    cap.add_fragment(d_frags[2], d_key, duplicate=True)  # duplicate last
    missing.append({"src": d_key[0], "dst": d_key[1], "ip_id": d_key[2]})

    return cap, completed, missing


def main() -> int:
    SAMPLES_DIR.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, Dict] = {}

    complete_cap, complete_expected = build_complete_capture()
    complete_path = SAMPLES_DIR / "complete.pcap"
    complete_count = complete_cap.write(complete_path)
    manifest["complete.pcap"] = {
        "packets_written": complete_count,
        "completed": complete_expected,
        "missing": [],
        "events": complete_cap.events,
    }
    print(f"wrote {complete_path} ({complete_count} packets, {complete_path.stat().st_size} bytes)")

    missing_cap, missing_completed, missing_keys = build_missing_capture()
    missing_path = SAMPLES_DIR / "missing.pcap"
    missing_count = missing_cap.write(missing_path)
    manifest["missing.pcap"] = {
        "packets_written": missing_count,
        "completed": missing_completed,
        "missing": missing_keys,
        "events": missing_cap.events,
    }
    print(f"wrote {missing_path} ({missing_count} packets, {missing_path.stat().st_size} bytes)")

    expected_path = SAMPLES_DIR / "expected.json"
    expected_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {expected_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
