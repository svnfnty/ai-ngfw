"""Generate an authorized synthetic PCAP for Milestone v0.1.0 offline sensor testing.

Creates Ethernet + IPv4 packets (ICMP echo, UDP DNS query, TCP HTTP request/response)
using only the Python standard library so Suricata and Zeek can be verified reproducibly
without downloading external captures.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
from pathlib import Path

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
LINKTYPE_ETHERNET = 1


def _checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_header(src_mac: bytes, dst_mac: bytes, ethertype: int = 0x0800) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ethertype)


def _ipv4_header(src_ip: str, dst_ip: str, proto: int, payload_len: int, ident: int = 1) -> bytes:
    ver_ihl = 0x45
    tos = 0
    total_len = 20 + payload_len
    flags_frag = 0x4000
    ttl = 64
    hdr_no_sum = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        tos,
        total_len,
        ident,
        flags_frag,
        ttl,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = _checksum(hdr_no_sum)
    return hdr_no_sum[:10] + struct.pack("!H", csum) + hdr_no_sum[12:]


def _icmp_echo(icmp_type: int, ident: int, seq: int, payload: bytes) -> bytes:
    hdr_no_sum = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq) + payload
    csum = _checksum(hdr_no_sum)
    return struct.pack("!BBHHH", icmp_type, 0, csum, ident, seq) + payload


def _udp_packet(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        17,
        length,
    )
    udp_no_sum = struct.pack("!HHHH", src_port, dst_port, length, 0) + payload
    csum = _checksum(pseudo + udp_no_sum) or 0xFFFF
    return struct.pack("!HHHH", src_port, dst_port, length, csum) + payload


def _tcp_segment(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
) -> bytes:
    data_offset = 5 << 4
    window = 65535
    tcp_no_sum = (
        struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, data_offset, flags, window, 0, 0)
        + payload
    )
    pseudo = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0,
        6,
        len(tcp_no_sum),
    )
    csum = _checksum(pseudo + tcp_no_sum)
    return (
        struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, data_offset, flags, window, csum, 0)
        + payload
    )


def _dns_query(domain: str, txid: int = 0x1337) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def build_sample_packets() -> list[tuple[int, int, bytes]]:
    client_mac = b"\x02\x00\x00\x00\x00\x01"
    server_mac = b"\x02\x00\x00\x00\x00\x02"
    client_ip = "10.20.0.10"
    server_ip = "10.30.0.20"
    dns_ip = "10.30.0.53"

    frames: list[tuple[int, int, bytes]] = []
    ts = 1765843200  # 2025-12-16T00:00:00Z

    # 1. ICMP Echo Request + Reply
    icmp_req = _icmp_echo(8, 101, 1, b"ai-ngfw-ping")
    frames.append((ts, 1000, _eth_header(client_mac, server_mac) + _ipv4_header(client_ip, server_ip, 1, len(icmp_req), 1) + icmp_req))
    icmp_rep = _icmp_echo(0, 101, 1, b"ai-ngfw-ping")
    frames.append((ts, 2000, _eth_header(server_mac, client_mac) + _ipv4_header(server_ip, client_ip, 1, len(icmp_rep), 2) + icmp_rep))

    # 2. UDP DNS Query to test.ai-ngfw.lab
    dns_payload = _dns_query("test.ai-ngfw.lab")
    udp_seg = _udp_packet(client_ip, dns_ip, 53531, 53, dns_payload)
    frames.append((ts + 1, 1000, _eth_header(client_mac, server_mac) + _ipv4_header(client_ip, dns_ip, 17, len(udp_seg), 3) + udp_seg))

    # 3. TCP 3-way handshake + HTTP GET /health (with lab scanner User-Agent) + 200 OK + FIN
    sport, dport = 44100, 80
    c_seq, s_seq = 1000, 5000
    http_req = (
        b"GET /health HTTP/1.1\r\n"
        b"Host: test.ai-ngfw.lab\r\n"
        b"User-Agent: ai-ngfw-scanner/0.1\r\n"
        b"Connection: close\r\n\r\n"
    )
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 2\r\n"
        b"Connection: close\r\n\r\nOK"
    )

    tcp_steps = [
        (ts + 2, 1000, client_mac, server_mac, client_ip, server_ip, sport, dport, c_seq, 0, 0x02, b""),
        (ts + 2, 2000, server_mac, client_mac, server_ip, client_ip, dport, sport, s_seq, c_seq + 1, 0x12, b""),
        (ts + 2, 3000, client_mac, server_mac, client_ip, server_ip, sport, dport, c_seq + 1, s_seq + 1, 0x10, b""),
        (ts + 2, 4000, client_mac, server_mac, client_ip, server_ip, sport, dport, c_seq + 1, s_seq + 1, 0x18, http_req),
        (ts + 2, 5000, server_mac, client_mac, server_ip, client_ip, dport, sport, s_seq + 1, c_seq + 1 + len(http_req), 0x18, http_resp),
        (ts + 2, 6000, client_mac, server_mac, client_ip, server_ip, sport, dport, c_seq + 1 + len(http_req), s_seq + 1 + len(http_resp), 0x11, b""),
        (ts + 2, 7000, server_mac, client_mac, server_ip, client_ip, dport, sport, s_seq + 1 + len(http_resp), c_seq + 2 + len(http_req), 0x11, b""),
        (ts + 2, 8000, client_mac, server_mac, client_ip, server_ip, sport, dport, c_seq + 2 + len(http_req), s_seq + 2 + len(http_resp), 0x10, b""),
    ]
    for idx, (sec, usec, smac, dmac, sip, dip, sp, dp, seq, ack, flg, pay) in enumerate(tcp_steps, start=10):
        seg = _tcp_segment(sip, dip, sp, dp, seq, ack, flg, pay)
        pkt = _eth_header(smac, dmac) + _ipv4_header(sip, dip, 6, len(seg), idx) + seg
        frames.append((sec, usec, pkt))

    return frames


def write_pcap(output_path: Path) -> str:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    global_hdr = struct.pack("<IHHiIII", PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR, 0, 0, 65535, LINKTYPE_ETHERNET)
    chunks = [global_hdr]
    for sec, usec, frame in build_sample_packets():
        rec_hdr = struct.pack("<IIII", sec, usec, len(frame), len(frame))
        chunks.append(rec_hdr + frame)
    raw = b"".join(chunks)
    output_path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


if __name__ == "__main__":
    out = Path(os.environ.get("SAMPLE_PCAP_OUT", "sensors/capture/pcaps/sample.pcap"))
    digest = write_pcap(out)
    print(f"Wrote {out} ({out.stat().st_size} bytes, sha256={digest})")

