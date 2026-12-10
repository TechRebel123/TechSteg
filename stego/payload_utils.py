"""
Shared payload framing used by every stego channel (image/audio/video/network).

Layout written into the carrier:
    4 bytes  magic      b"STG1"
    1 byte   flags      bit0 = encrypted
    4 bytes  length     big-endian uint32, length of the (possibly encrypted) data
    N bytes  data

This lets extraction know, without any external info, how many bytes to
pull out of the carrier and whether a password is required.
"""

import struct

MAGIC = b"STG1"
HEADER_LEN = len(MAGIC) + 1 + 4  # = 9


def build_payload(data: bytes, encrypted: bool) -> bytes:
    flags = 0x01 if encrypted else 0x00
    header = MAGIC + bytes([flags]) + struct.pack(">I", len(data))
    return header + data


def parse_header(header_bytes: bytes):
    """header_bytes must be exactly HEADER_LEN bytes."""
    if len(header_bytes) < HEADER_LEN:
        raise ValueError("Not enough data to contain a stego header.")
    magic = header_bytes[:4]
    if magic != MAGIC:
        raise ValueError(
            "No valid stego payload found here (magic bytes mismatch). "
            "Wrong file, or there is nothing embedded."
        )
    flags = header_bytes[4]
    length = struct.unpack(">I", header_bytes[5:9])[0]
    encrypted = bool(flags & 0x01)
    return encrypted, length


def bytes_needed(data_len: int) -> int:
    return HEADER_LEN + data_len
