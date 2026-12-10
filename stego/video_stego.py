"""Video steganography for MP4 and legacy lossless AVI carriers.

MP4 uses a private ISO-BMFF UUID box appended to the container. The encoded
video/audio streams are not transcoded, so normal H.264/H.265 compression
cannot destroy the payload. AVI retains the original frame-LSB path.
"""

import shutil
import struct
from pathlib import Path

import cv2
import numpy as np

from . import payload_utils as pl

_CANDIDATE_CODECS = ["FFV1", "HFYU", "LAGS"]
_MP4_UUID = bytes.fromhex("7b9c3f6d5a1e4c2f9d8b6a4e2f1c0a77")


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def is_mp4(video_path: str) -> bool:
    return Path(video_path).suffix.lower() == ".mp4"


def capacity_bytes(video_path: str, frames_to_use: int = 1):
    if is_mp4(video_path):
        return (1 << 32) - 1 - 24 - pl.HEADER_LEN
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise ValueError(f"Could not open video: {video_path}")
    w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    n_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    cap.release()
    usable_frames = min(frames_to_use, max(n_frames, 1))
    return (w * h * 3 * usable_frames) // 8


def _iter_mp4_boxes(data: bytes):
    """Yield (box_type, user_type, payload, start, end, size_zero) for top-level boxes."""
    offset = 0
    while offset + 8 <= len(data):
        size32 = struct.unpack(">I", data[offset:offset + 4])[0]
        box_type = data[offset + 4:offset + 8]
        header_size = 8
        size_zero = size32 == 0
        if size32 == 1:
            if offset + 16 > len(data):
                raise ValueError("Truncated extended-size MP4 box.")
            box_size = struct.unpack(">Q", data[offset + 8:offset + 16])[0]
            header_size = 16
        elif size32 == 0:
            box_size = len(data) - offset
        else:
            box_size = size32

        if box_size < header_size:
            raise ValueError("Invalid MP4 box size.")
        end = offset + box_size
        if end > len(data):
            raise ValueError("Truncated MP4 box; file may be corrupted.")

        user_type = None
        payload_start = offset + header_size
        if box_type == b"uuid":
            if payload_start + 16 > end:
                raise ValueError("Truncated MP4 UUID box.")
            user_type = data[payload_start:payload_start + 16]
            payload_start += 16

        yield box_type, user_type, data[payload_start:end], offset, end, size_zero
        offset = end
        if size_zero:
            break

    if offset != len(data):
        raise ValueError("MP4 contains trailing bytes or an invalid top-level box.")


def _embed_mp4(video_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    source = Path(video_path).read_bytes()
    payload = pl.build_payload(secret_bytes, encrypted)
    if len(source) < 8 or source[4:8] != b"ftyp":
        raise ValueError("The input file does not appear to be a valid MP4 container.")

    boxes = list(_iter_mp4_boxes(source))
    if any(size_zero for *_rest, size_zero in boxes):
        raise ValueError("This MP4 uses a size-to-end box; append-based metadata storage is not supported for this file.")

    # Remove an earlier payload written by this tool, if present.
    kept = []
    cursor = 0
    for box_type, user_type, _box_payload, start, end, _size_zero in boxes:
        if box_type == b"uuid" and user_type == _MP4_UUID:
            kept.append(source[cursor:start])
        else:
            kept.append(source[cursor:end])
        cursor = end
    kept.append(source[cursor:])
    clean_source = b"".join(kept)

    box_size = 8 + 16 + len(payload)
    if box_size <= 0xFFFFFFFF:
        uuid_box = struct.pack(">I", box_size) + b"uuid" + _MP4_UUID + payload
    else:
        uuid_box = struct.pack(">I", 1) + b"uuid" + struct.pack(">Q", 16 + 16 + len(payload)) + _MP4_UUID + payload

    Path(output_path).write_bytes(clean_source + uuid_box)
    return len(payload)


def _extract_mp4(video_path: str):
    data = Path(video_path).read_bytes()
    if len(data) < 8 or data[4:8] != b"ftyp":
        raise ValueError("The input file does not appear to be a valid MP4 container.")

    matches = [box_payload for box_type, user_type, box_payload, *_ in _iter_mp4_boxes(data)
               if box_type == b"uuid" and user_type == _MP4_UUID]
    if not matches:
        raise ValueError("No steganography payload found in this MP4.")
    if len(matches) != 1:
        raise ValueError("Multiple steganography payloads found in this MP4.")
    payload = matches[0]
    if len(payload) < pl.HEADER_LEN:
        raise ValueError("MP4 steganography payload is too short.")
    encrypted, length = pl.parse_header(payload[:pl.HEADER_LEN])
    if len(payload) != pl.bytes_needed(length):
        raise ValueError("MP4 payload length does not match its header; data may be corrupted.")
    return payload[pl.HEADER_LEN:], encrypted


def _open_writer(output_path: str, fps: float, size):
    for codec in _CANDIDATE_CODECS:
        fourcc = cv2.VideoWriter_fourcc(*codec)
        writer = cv2.VideoWriter(output_path, fourcc, fps, size)
        if writer.isOpened():
            return writer, codec
        writer.release()
    raise RuntimeError(
        "Could not open a lossless video writer with any of: "
        f"{_CANDIDATE_CODECS}. Your OpenCV/ffmpeg build may be missing these codecs."
    )


def _embed_avi(video_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise ValueError(f"Could not open video: {video_path}")

    fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
    w = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    h = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    payload = pl.build_payload(secret_bytes, encrypted)
    bits = _bytes_to_bits(payload)
    per_frame_capacity_bits = w * h * 3
    frames_needed = max(1, -(-len(bits) // per_frame_capacity_bits))

    if not output_path.lower().endswith(".avi"):
        output_path = str(Path(output_path).with_suffix(".avi"))
    writer, _codec_used = _open_writer(output_path, fps, (w, h))

    bit_cursor = 0
    frame_idx = 0
    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                break
            if frame_idx < frames_needed:
                flat = frame.flatten()
                take = min(len(bits) - bit_cursor, len(flat))
                if take > 0:
                    flat[:take] = (flat[:take] & 0xFE) | bits[bit_cursor:bit_cursor + take]
                    frame = flat.reshape(frame.shape)
                    bit_cursor += take
            writer.write(frame)
            frame_idx += 1
    finally:
        cap.release()
        writer.release()

    if bit_cursor < len(bits):
        raise ValueError(
            f"Video does not have enough frames/pixels to hold this data. "
            f"Needed {frames_needed} frame(s) but video only had {frame_idx}."
        )
    return len(payload)


def _extract_avi(video_path: str):
    cap = cv2.VideoCapture(video_path)
    if not cap.isOpened():
        raise ValueError(f"Could not open video: {video_path}")

    all_bits_chunks = []
    header_bits_count = pl.HEADER_LEN * 8
    collected_total = 0
    total_needed_bits = None
    encrypted = False
    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                break
            flat_bits = frame.flatten() & 1
            all_bits_chunks.append(flat_bits)
            collected_total += len(flat_bits)

            if total_needed_bits is None and collected_total >= header_bits_count:
                header_bits = np.concatenate(all_bits_chunks)[:header_bits_count]
                encrypted, length = pl.parse_header(_bits_to_bytes(header_bits))
                total_needed_bits = pl.bytes_needed(length) * 8
            if total_needed_bits is not None and collected_total >= total_needed_bits:
                break
    finally:
        cap.release()

    if total_needed_bits is None:
        raise ValueError("Video too small to contain a valid stego header.")
    bits = np.concatenate(all_bits_chunks)
    if len(bits) < total_needed_bits:
        raise ValueError("Declared payload length exceeds video capacity; data is corrupted or truncated.")
    all_bytes = _bits_to_bytes(bits[:total_needed_bits])
    data_len = total_needed_bits // 8 - pl.HEADER_LEN
    return all_bytes[pl.HEADER_LEN:pl.HEADER_LEN + data_len], encrypted


def embed(video_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    if is_mp4(video_path):
        if not is_mp4(output_path):
            output_path = str(Path(output_path).with_suffix(".mp4"))
        return _embed_mp4(video_path, output_path, secret_bytes, encrypted)
    return _embed_avi(video_path, output_path, secret_bytes, encrypted)


def extract(video_path: str):
    if is_mp4(video_path):
        return _extract_mp4(video_path)
    return _extract_avi(video_path)
