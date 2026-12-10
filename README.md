# Multi-Channel Steganography Toolkit

An interactive Python toolkit for hiding and recovering data in **JPG images, MP3 audio, MP4 video**, and an optional ICMP network demonstration. The existing password-encryption layer is retained.

- **JPG/JPEG images:** payloads are stored in private JPEG APP15 metadata segments. The JPEG image is not re-encoded when the cover is already a JPEG.
- **MP3 audio:** payloads are stored in a private ID3 `PRIV` frame. The compressed audio stream is copied without re-encoding.
- **MP4 video:** payloads are stored in a private ISO-BMFF UUID box. The video/audio streams are not transcoded.
- **Separate folders:** newly embedded carrier files are saved under `output/`; recovered payload files are saved under `extracted/`. Both are created automatically beside `main.py`.
- **Legacy compatibility:** PNG/BMP image LSB, PCM WAV audio LSB, and lossless AVI frame-LSB are still supported when those formats are selected.
- **No overwriting:** if an output filename already exists, the tool adds `_1`, `_2`, and so on.
- **Encryption unchanged:** password-protected payloads continue to use the existing PBKDF2-HMAC-SHA256 + Fernet implementation in `stego/crypto_utils.py`.

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
python main.py
```

Menu:

```text
1) Image steganography   (JPG/JPEG metadata; PNG/BMP legacy)
2) Audio steganography    (MP3 metadata; WAV legacy)
3) Video steganography    (MP4 metadata; AVI legacy)
4) Network steganography  (ICMP IP-ID covert channel)
5) Quit
```

For image, audio, or video, choose embed or extract, select the carrier file, and provide the secret message or file. Encryption remains optional and is enabled by default.

## Output folders

```text
Present/
├── main.py
├── output/       # newly generated stego JPG, MP3, MP4, or legacy carriers
└── extracted/    # recovered message/file bytes
```

The folders are created automatically when the program starts. Files supplied as secret payloads are not moved or modified.

## Format details and compatibility

### JPG/JPEG

A JPEG APP15 marker stores the framed payload, split across multiple markers when needed. The source JPEG bitstream is preserved. If the cover is PNG/BMP or another Pillow-readable image and the requested output is JPG, the image is encoded as JPEG once before the metadata is added.

### MP3

A dedicated ID3 private (`PRIV`) frame stores the payload. Existing unrelated ID3 metadata is retained. The MP3 audio frames are not re-encoded.

### MP4

A private UUID box stores the payload as a top-level ISO Base Media File Format box. The existing MP4 boxes and encoded streams are copied as-is; no transcoding is performed. Files using a top-level size-to-end box are rejected rather than risking a malformed output.

### Legacy PNG/BMP, WAV, and AVI

These retain the original LSB methods. LSB payloads are fragile: resizing, re-saving, lossy compression, or format conversion can destroy them. Use JPG/MP3/MP4 for the new metadata-based paths.