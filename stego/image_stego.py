"""Image steganography.

JPEG files use a private APP15 marker so the JPEG bitstream is not re-encoded
and the hidden payload survives normal file copies. PNG/BMP retain the original
LSB pixel implementation for backwards compatibility.
"""

import io
import struct
from pathlib import Path

import numpy as np
from PIL import Image

from . import payload_utils as pl

_JPEG_SOI = b"\xff\xd8"
_JPEG_APP15 = b"\xff\xef"
_JPEG_SIGNATURE = b"STGJ"
_JPEG_CHUNK_HEADER = 12  # signature + chunk index + total chunk count
_JPEG_MAX_CHUNK = 65533 - _JPEG_CHUNK_HEADER


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def _jpeg_bytes(image_path: str) -> bytes:
    """Return the original JPEG bytes, or encode a non-JPEG cover as JPEG."""
    source = Path(image_path).read_bytes()
    if source.startswith(_JPEG_SOI):
        return source

    with Image.open(image_path) as img:
        converted = img.convert("RGB")
        buffer = io.BytesIO()
        converted.save(buffer, format="JPEG", quality=95, subsampling=0)
        return buffer.getvalue()


def _jpeg_segments(data: bytes):
    """Yield (marker, payload, start, end) for JPEG header segments."""
    if not data.startswith(_JPEG_SOI):
        raise ValueError("Input is not a valid JPEG file (missing SOI marker).")

    pos = 2
    while pos < len(data):
        if data[pos] != 0xFF:
            raise ValueError("Malformed JPEG marker sequence.")
        marker_start = pos
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            raise ValueError("Truncated JPEG marker.")
        marker = data[pos]
        pos += 1

        # Standalone markers do not carry a segment length.
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            yield marker, b"", marker_start, pos
            if marker == 0xD9:
                return
            continue

        if marker == 0xDA:  # Start of scan: compressed image data follows.
            return
        if pos + 2 > len(data):
            raise ValueError("Truncated JPEG segment length.")
        segment_length = struct.unpack(">H", data[pos:pos + 2])[0]
        if segment_length < 2:
            raise ValueError("Invalid JPEG segment length.")
        end = pos + segment_length
        if end > len(data):
            raise ValueError("Truncated JPEG segment.")
        payload = data[pos + 2:end]
        yield marker, payload, marker_start, end
        pos = end


def _remove_existing_jpeg_payload(data: bytes) -> bytes:
    parts = [data[:2]]
    cursor = 2
    for marker, payload, start, end in _jpeg_segments(data):
        if start < cursor:
            continue
        if marker == 0xEF and payload.startswith(_JPEG_SIGNATURE):
            parts.append(data[cursor:start])
        else:
            parts.append(data[cursor:end])
        cursor = end
    parts.append(data[cursor:])
    return b"".join(parts)


def _embed_jpeg(image_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    jpeg = _remove_existing_jpeg_payload(_jpeg_bytes(image_path))
    payload = pl.build_payload(secret_bytes, encrypted)
    chunks = [payload[i:i + _JPEG_MAX_CHUNK] for i in range(0, len(payload), _JPEG_MAX_CHUNK)]
    if not chunks:
        chunks = [b""]
    if len(chunks) > 0xFFFFFFFF:
        raise ValueError("Payload is too large for JPEG metadata storage.")

    segments = []
    total = len(chunks)
    for index, chunk in enumerate(chunks):
        marker_payload = _JPEG_SIGNATURE + struct.pack(">II", index, total) + chunk
        segment_length = len(marker_payload) + 2
        segments.append(_JPEG_APP15 + struct.pack(">H", segment_length) + marker_payload)

    # Insert our private segments immediately after the JPEG SOI marker.
    Path(output_path).write_bytes(jpeg[:2] + b"".join(segments) + jpeg[2:])
    return len(payload)


def _extract_jpeg(image_path: str):
    data = Path(image_path).read_bytes()
    found = {}
    expected_total = None
    for marker, marker_payload, _start, _end in _jpeg_segments(data):
        if marker != 0xEF or not marker_payload.startswith(_JPEG_SIGNATURE):
            continue
        if len(marker_payload) < _JPEG_CHUNK_HEADER:
            raise ValueError("Corrupted steganography metadata in JPEG.")
        index, total = struct.unpack(">II", marker_payload[4:12])
        if total == 0 or index >= total:
            raise ValueError("Invalid JPEG steganography chunk index.")
        if expected_total is None:
            expected_total = total
        elif expected_total != total:
            raise ValueError("Inconsistent JPEG steganography chunk count.")
        if index in found:
            raise ValueError("Duplicate JPEG steganography chunk detected.")
        found[index] = marker_payload[12:]

    if expected_total is None:
        return None
    if len(found) != expected_total:
        raise ValueError("JPEG steganography payload is incomplete or corrupted.")
    return b"".join(found[i] for i in range(expected_total))


def capacity_bytes(image_path: str) -> int:
    """Return the pixel-LSB capacity (used only for PNG/BMP output)."""
    img = Image.open(image_path).convert("RGB")
    w, h = img.size
    return (w * h * 3) // 8


def embed(image_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    """Hide bytes in a JPEG APP15 marker or in PNG/BMP pixel LSBs."""
    suffix = Path(output_path).suffix.lower()
    if suffix in (".jpg", ".jpeg"):
        return _embed_jpeg(image_path, output_path, secret_bytes, encrypted)

    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.flatten().copy()

    payload = pl.build_payload(secret_bytes, encrypted)
    bits = _bytes_to_bits(payload)

    if len(bits) > len(flat):
        raise ValueError(
            f"Image is too small to hold this data. "
            f"Capacity: {len(flat) // 8} bytes, needed: {len(payload)} bytes."
        )

    flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits
    new_arr = flat.reshape(arr.shape).astype(np.uint8)
    Image.fromarray(new_arr, "RGB").save(output_path)
    return len(payload)


def extract(image_path: str):
    """Returns (data_bytes, encrypted_flag)."""
    suffix = Path(image_path).suffix.lower()
    if suffix in (".jpg", ".jpeg"):
        payload = _extract_jpeg(image_path)
        if payload is None:
            raise ValueError("No steganography payload found in this JPEG.")
        if len(payload) < pl.HEADER_LEN:
            raise ValueError("JPEG steganography payload is too short.")
        encrypted, length = pl.parse_header(payload[:pl.HEADER_LEN])
        if len(payload) != pl.bytes_needed(length):
            raise ValueError("JPEG payload length does not match its header; data may be corrupted.")
        return payload[pl.HEADER_LEN:], encrypted

    img = Image.open(image_path).convert("RGB")
    arr = np.array(img)
    flat = arr.flatten()
    bits = flat & 1

    header_bits = bits[: pl.HEADER_LEN * 8]
    if len(header_bits) < pl.HEADER_LEN * 8:
        raise ValueError("Image too small to contain a valid stego header.")
    header_bytes = _bits_to_bytes(header_bits)
    encrypted, length = pl.parse_header(header_bytes)

    total_bytes = pl.bytes_needed(length)
    total_bits = total_bytes * 8
    if total_bits > len(bits):
        raise ValueError("Declared payload length exceeds image capacity; data is corrupted or truncated.")

    all_bytes = _bits_to_bytes(bits[:total_bits])
    data = all_bytes[pl.HEADER_LEN : pl.HEADER_LEN + length]
    return data, encrypted
