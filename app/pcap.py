"""Read a saved Ethernet PCAP with dpkt and feed IPv4/UDP fragments."""

from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Optional, Tuple

import dpkt

from .reassembly import ReassemblyEngine

#: DLT_RAW is 12 in dpkt; 101 is the historic Linux raw capture link type.
DLT_RAW_VALUES = {int(getattr(dpkt.pcap, "DLT_RAW", 12)), 101}

FragmentInfo = Tuple[str, str, int, int, bytes, bool]


class PcapFormatError(ValueError):
    """The uploaded file is not a readable classic libpcap capture."""


class UnsupportedLinkType(PcapFormatError):
    pass


def _unwrap_vlan(frame_data: object) -> object:
    """Return the IPv4 packet behind any 802.1Q tag chain.

    dpkt 1.9.x's ``Ethernet`` already decapsulates VLAN tags and exposes the
    inner IP as ``eth.data``; this loop also tolerates builds that expose a
    tag wrapper object with a ``.data`` chain.
    """
    for _ in range(4):
        if isinstance(frame_data, dpkt.ip.IP):
            return frame_data
        class_name = type(frame_data).__name__.lower()
        if not ("vlan" in class_name or "8021q" in class_name or "ieee" in class_name):
            return frame_data
        inner = getattr(frame_data, "data", None)
        if inner is None or inner is frame_data:
            return frame_data
        frame_data = inner
    return frame_data


def _fragment_chunk(ip: "dpkt.ip.IP") -> bytes:
    """Return the raw IP-payload bytes carried by this fragment.

    dpkt parses the first fragment's UDP header into a ``UDP`` object (its
    ``data`` is the UDP payload portion); serialising that object reproduces
    the exact IP-payload chunk.  Non-first fragments are already exposed as
    raw ``bytes`` by dpkt 1.9.x.
    """
    data = ip.data
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return bytes(data)


def extract_ipv4_udp_fragment(buf: bytes, datalink: int) -> Optional[FragmentInfo]:
    """Extract one IPv4/UDP fragment from a link-layer frame.

    Returns ``(src, dst, ip_id, byte_start_offset, payload_chunk, mf)`` or
    ``None`` when the frame is not an in-scope IPv4 UDP fragment (including
    unfragmented UDP datagrams, which this service does not reassemble).
    """
    try:
        if datalink == dpkt.pcap.DLT_EN10MB:
            ethernet = dpkt.ethernet.Ethernet(buf)
            ip = _unwrap_vlan(ethernet.data)
        elif datalink in DLT_RAW_VALUES:
            ip = dpkt.ip.IP(buf)
        else:
            raise UnsupportedLinkType(
                f"unsupported PCAP link type {datalink}; expected Ethernet (DLT_EN10MB=1)"
            )
    except UnsupportedLinkType:
        raise
    except (dpkt.UnpackError, struct.error, IndexError, ValueError):
        return None

    if not isinstance(ip, dpkt.ip.IP):
        return None
    if int(ip.p) != dpkt.ip.IP_PROTO_UDP:
        return None

    more_fragments = bool(int(ip.mf))
    offset_field = int(ip.offset)  # 13-bit fragment offset, in 8-byte units
    if not more_fragments and offset_field == 0:
        # Whole, unfragmented UDP datagram -- outside the fragment scope.
        return None

    try:
        chunk = _fragment_chunk(ip)
        src = socket.inet_ntoa(bytes(ip.src))
        dst = socket.inet_ntoa(bytes(ip.dst))
    except (OSError, struct.error, dpkt.UnpackError):
        return None

    return src, dst, int(ip.id), offset_field * 8, chunk, more_fragments


def _open_reader(path: Path):
    try:
        handle = path.open("rb")
    except OSError as exc:
        raise PcapFormatError(f"cannot open saved PCAP: {exc}") from exc
    try:
        return handle, dpkt.pcap.Reader(handle)
    except (dpkt.Error, ValueError, struct.error, EOFError, OSError) as exc:
        handle.close()
        raise PcapFormatError(f"not a valid libpcap file: {exc}") from exc


def process_pcap_file(
    pcap_path: Path | str,
    max_pending_bytes: Optional[int],
    spill_dir: Path | str,
    max_spill_bytes: Optional[int] = None,
) -> dict:
    """Read the saved PCAP packet-by-packet with dpkt and run reassembly."""
    pcap_path = Path(pcap_path)
    engine = ReassemblyEngine(
        spill_dir=spill_dir,
        max_pending_bytes=max_pending_bytes,
        max_spill_bytes=max_spill_bytes,
    )

    handle, reader = _open_reader(pcap_path)
    try:
        datalink = int(reader.datalink())
        try:
            packet_iterator = iter(reader)
            while True:
                try:
                    _timestamp, buf = next(packet_iterator)
                except StopIteration:
                    break
                # Every record dpkt hands back is one "read-back packet".
                engine.packets_read += 1
                engine.checkpoint()

                try:
                    fragment = extract_ipv4_udp_fragment(buf, datalink)
                except UnsupportedLinkType:
                    raise
                except Exception:  # one malformed frame must not kill the capture
                    fragment = None

                if fragment is None:
                    continue
                src, dst, ip_id, start, chunk, more_fragments = fragment
                engine.process_fragment(
                    key=(src, dst, ip_id),
                    start=start,
                    data=chunk,
                    more_fragments=more_fragments,
                )
        except UnsupportedLinkType:
            raise
        except (dpkt.Error, ValueError, struct.error, EOFError, OSError) as exc:
            raise PcapFormatError(
                f"failed while reading PCAP after {engine.packets_read} packets: {exc}"
            ) from exc
    finally:
        handle.close()
        # Staging/spill files are transient per-request storage; the API layer
        # also removes the whole spill directory as a defensive fallback.
        engine.cleanup_spill()

    return engine.build_report()
