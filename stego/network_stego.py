import time
import struct

from . import payload_utils as pl

try:
    from scapy.all import IP, ICMP, sr1, send, sniff, conf, get_if_list  # noqa: F401
    _SCAPY_AVAILABLE = True
except Exception:
    _SCAPY_AVAILABLE = False

CHANNEL_ICMP_ID = 0xBEEF 

def _require_scapy():
    if not _SCAPY_AVAILABLE:
        raise RuntimeError(
            "scapy is not available / usable in this environment. "
            "Install it with 'pip install scapy' and run with sufficient "
            "privileges (root / CAP_NET_RAW) to craft raw packets."
        )

def list_interfaces():
    """Return all network interfaces detected by Scapy."""
    _require_scapy()
    return get_if_list()

def _chunks_16bit(data: bytes):
    """Yield successive 2-byte big-endian integers, padding the last chunk with 0x00."""
    if len(data) % 2 != 0:
        data = data + b"\x00"
    for i in range(0, len(data), 2):
        yield struct.unpack(">H", data[i : i + 2])[0]


def send_covert(dst_ip: str, secret_bytes: bytes, encrypted: bool, inter_packet_delay: float = 0.05):
    """
    Send secret_bytes to dst_ip hidden in the IP ID field of ICMP packets.
    Returns the number of packets sent.
    """
    _require_scapy()

    payload = pl.build_payload(secret_bytes, encrypted)
    chunks = list(_chunks_16bit(payload))

    for seq, chunk_val in enumerate(chunks):
        pkt = IP(dst=dst_ip, id=chunk_val) / ICMP(type=8, id=CHANNEL_ICMP_ID, seq=seq)
        send(pkt, verbose=False)
        time.sleep(inter_packet_delay)

    return len(chunks)


def receive_covert(timeout: float = 15.0, iface: str = None):
    """
    Sniff ICMP echo-request packets tagged with CHANNEL_ICMP_ID, reassemble
    the IP-ID chunks in sequence order, and return (data_bytes, encrypted_flag).
    """
    _require_scapy()

    captured = {}  # seq -> 16-bit chunk value

    def _handler(pkt):
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8 and pkt[ICMP].id == CHANNEL_ICMP_ID:
            captured[pkt[ICMP].seq] = pkt[IP].id

    sniff(
        filter="icmp",
        prn=_handler,
        timeout=timeout,
        iface=iface,
        store=False,
    )

    if not captured:
        raise ValueError("No covert-channel packets were captured in the timeout window.")

    ordered_seqs = sorted(captured.keys())
    raw = bytearray()
    for seq in ordered_seqs:
        raw += struct.pack(">H", captured[seq])

    header_bytes = bytes(raw[: pl.HEADER_LEN])
    if len(header_bytes) < pl.HEADER_LEN:
        raise ValueError("Not enough packets captured to recover the stego header.")

    encrypted, length = pl.parse_header(header_bytes)
    total_needed = pl.bytes_needed(length)
    if len(raw) < total_needed:
        raise ValueError(
            f"Captured {len(raw)} bytes but payload declares {total_needed} bytes; "
            "some packets may have been lost. Try increasing the timeout or re-sending."
        )

    data = bytes(raw[pl.HEADER_LEN : pl.HEADER_LEN + length])
    return data, encrypted
