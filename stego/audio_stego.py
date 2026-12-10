"""Audio steganography for MP3 and legacy PCM WAV carriers.

MP3 uses a private ID3 PRIV frame. This avoids re-encoding the lossy audio
stream, which would destroy LSB data. WAV retains the original sample-LSB
implementation for backwards compatibility.
"""

import shutil
import struct
import wave
from pathlib import Path

import numpy as np
from mutagen.id3 import ID3, ID3NoHeaderError, PRIV
from mutagen.mp3 import MP3

from . import payload_utils as pl

_MP3_OWNER = "org.stego-tool.payload.v1"


def _bytes_to_bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bits_to_bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits).tobytes()


def is_mp3(audio_path: str) -> bool:
    return Path(audio_path).suffix.lower() == ".mp3"


def capacity_bytes(audio_path: str):
    if is_mp3(audio_path):
        # ID3v2 frame sizes use a 28-bit sync-safe integer.
        return (1 << 28) - 1 - pl.HEADER_LEN
    with wave.open(audio_path, "rb") as wf:
        n_frames = wf.getnframes()
        sample_width = wf.getsampwidth()
        n_channels = wf.getnchannels()
    return (n_frames * sample_width * n_channels) // 8


def _embed_mp3(audio_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    payload = pl.build_payload(secret_bytes, encrypted)
    if len(payload) >= (1 << 28):
        raise ValueError("Payload is too large for an MP3 ID3 metadata frame.")

    shutil.copy2(audio_path, output_path)
    audio = MP3(output_path, ID3=ID3)
    if audio.tags is None:
        audio.add_tags()

    # Replace only this tool's frame; preserve unrelated ID3 metadata.
    for key, frame in list(audio.tags.items()):
        if isinstance(frame, PRIV) and frame.owner == _MP3_OWNER:
            del audio.tags[key]
    audio.tags.add(PRIV(owner=_MP3_OWNER, data=payload))
    audio.save(v2_version=4)
    return len(payload)


def _extract_mp3(audio_path: str):
    audio = MP3(audio_path, ID3=ID3)
    if audio.tags is None:
        raise ValueError("No ID3 steganography metadata found in this MP3.")
    matches = [frame.data for frame in audio.tags.getall("PRIV") if frame.owner == _MP3_OWNER]
    if not matches:
        raise ValueError("No steganography payload found in this MP3.")
    if len(matches) != 1:
        raise ValueError("Multiple steganography payloads found in this MP3.")
    payload = matches[0]
    if len(payload) < pl.HEADER_LEN:
        raise ValueError("MP3 steganography payload is too short.")
    encrypted, length = pl.parse_header(payload[:pl.HEADER_LEN])
    if len(payload) != pl.bytes_needed(length):
        raise ValueError("MP3 payload length does not match its header; data may be corrupted.")
    return payload[pl.HEADER_LEN:], encrypted


def embed(audio_path: str, output_path: str, secret_bytes: bytes, encrypted: bool) -> int:
    if is_mp3(audio_path):
        if not is_mp3(output_path):
            output_path = str(Path(output_path).with_suffix(".mp3"))
        return _embed_mp3(audio_path, output_path, secret_bytes, encrypted)

    with wave.open(audio_path, "rb") as wf:
        params = wf.getparams()
        raw = bytearray(wf.readframes(wf.getnframes()))

    payload = pl.build_payload(secret_bytes, encrypted)
    bits = _bytes_to_bits(payload)

    if len(bits) > len(raw):
        raise ValueError(
            f"Audio file is too small to hold this data. "
            f"Capacity: {len(raw) // 8} bytes, needed: {len(payload)} bytes."
        )

    sample_arr = np.frombuffer(bytes(raw), dtype=np.uint8).copy()
    sample_arr[: len(bits)] = (sample_arr[: len(bits)] & 0xFE) | bits

    if not output_path.lower().endswith(".wav"):
        output_path = str(Path(output_path).with_suffix(".wav"))
    with wave.open(output_path, "wb") as out:
        out.setparams(params)
        out.writeframes(sample_arr.tobytes())
    return len(payload)


def extract(audio_path: str):
    if is_mp3(audio_path):
        return _extract_mp3(audio_path)

    with wave.open(audio_path, "rb") as wf:
        raw = wf.readframes(wf.getnframes())

    sample_arr = np.frombuffer(raw, dtype=np.uint8)
    bits = sample_arr & 1

    header_bits = bits[: pl.HEADER_LEN * 8]
    if len(header_bits) < pl.HEADER_LEN * 8:
        raise ValueError("Audio file too small to contain a valid stego header.")
    header_bytes = _bits_to_bytes(header_bits)
    encrypted, length = pl.parse_header(header_bytes)

    total_bytes = pl.bytes_needed(length)
    total_bits = total_bytes * 8
    if total_bits > len(bits):
        raise ValueError("Declared payload length exceeds audio capacity; data is corrupted or truncated.")

    all_bytes = _bits_to_bytes(bits[:total_bits])
    data = all_bytes[pl.HEADER_LEN : pl.HEADER_LEN + length]
    return data, encrypted
