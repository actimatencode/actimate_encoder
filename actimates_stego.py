#!/usr/bin/env python3
"""
ActiMates Horizontal-Overscan Video Steganography & Covert Messaging System
===========================================================================

Historical Background (Microsoft ActiMates, 1997–2000)
------------------------------------------------------
In 1997, Microsoft engineers (led by Leonardo Del Castillo and Craig S. Ranta;
see U.S. Patents US6742188B1, US6281939B1, and US7477320B2) created a novel way
to transmit synchronized motor commands and LPC speech data from VHS tapes and
PBS broadcasts to interactive plush dolls (Barney, Arthur, D.W., Teletubbies).

Because consumer VCRs degraded high-data-rate signals stored in the Vertical
Blanking Interval (VBI / Line 21 Closed Captioning), ActiMates concatenated data
directly onto the *left horizontal overscan edge* of active video scanlines. On
1990s CRT televisions, the bezel hid this leftmost ~16-pixel black-and-white
flickering vertical "barcode," while the ActiMates TV Pack tapped the composite
video-out jack, locked onto horizontal sync, sliced the luminance pulses via an
analog comparator, verified packet integrity, and broadcast commands wirelessly
to the doll.

Steganographic & Modern Video Adaptation
----------------------------------------
Modern digital displays no longer crop the overscan region, meaning a raw 1997
white-and-black strip is immediately visible (as seen on uncropped DVD/streaming
transfers of *Arthur*). This program implements the authentic ActiMates vertical
scanline packet architecture with two selectable physical-layer modes:

1. `classic` Mode (Authentic 1997 VHS Barcode):
   Renders high-contrast broadcast-safe luminance bars (IRE Low=20, High=235)
   with a 2-pixel guard band on the left edge of each video frame—recreating the
   exact nostalgic ActiMates VHS visual while embedding arbitrary digital text
   or files resilient to lossy MP4 compression.

2. `stealth` Mode (Sub-Threshold Differential Overscan):
   Preserves the exact local color (B, G, R average) of the video's left edge on
   every scanline cell, dividing the 16-pixel overscan strip into two 8-pixel
   DCT-aligned sub-columns modulated by `±delta` luminance. Because all three
   RGB channels shift equally within safe headroom, chroma (Cr/Cb) remains flat
   across 2x2 YUV420p subsampling blocks—making the barcode nearly invisible to
   the naked eye while surviving lossy H.264 / MPEG-4 compression.

Packet Architecture (120 Bits / 15 Bytes per Video Frame)
---------------------------------------------------------
Across the vertical height `H` of a frame, each bit occupies `H // 120` active
scanlines (e.g., 4 scanlines/bit on 480p NTSC, 6 on 720p, 9 on 1080p):

    +--------+---------------+-------+---------+-----------------+-----------+
    | Byte 0 |    Byte 1     | Byte2 | Byte3-4 |   Bytes 5-12    | Byte13-14 |
    +--------+---------------+-------+---------+-----------------+-----------+
    |  0xAA  | Magic | Genus | Flags | SeqNum  |  8-Byte Payload |  CRC-16   |
    | (Sync) | (0xA) | (4b)  | & Len | (uint16)|      Slice      |  (CCITT)  |
    +--------+---------------+-------+---------+-----------------+-----------+

- Sync Preamble (`0xAA` = `10101010`): Calibrates dynamic comparator thresholds
  per frame (compensating for brightness shifts or codec quantization).
- Genus ID (`4 bits`): Honors the original ActiMates character addressing codes
  (`1`=Barney, `2`=Arthur, `3`=D.W., `4`=Teletubbies, `15`=Stego Covert).
- Sequence Number (`uint16`) + Frame Repetition + Soft-Decision Combining:
  Repeats each packet across `N` consecutive frames. During decoding, if lossy
  compression corrupts individual frames, analog soft-bit confidence vectors are
  summed across matching sequence numbers before slicing and re-testing CRC-16.

Usage Examples
--------------
1. Run the self-contained synthetic NTSC 720x480 demo (both Classic & Stealth):
   $ python actimates_stego.py demo

2. Hide an encrypted message in a video using Stealth overscan mode:
   $ python actimates_stego.py encode -i input.mp4 -o output.mp4 \\
         -m "Meet at the library at 19:00" --mode stealth --password "pbskids"

3. Decode a hidden message from an encoded video:
   $ python actimates_stego.py decode -i output.mp4 --mode auto --password "pbskids"

Dependencies:
   pip install opencv-python numpy
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import hashlib
import hmac
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

try:
    import cv2
    import numpy as np
except ImportError as exc:
    sys.stderr.write(
        "Error: Missing required dependencies (`opencv-python` and `numpy`).\n"
        "Install them with: pip install opencv-python numpy\n"
    )
    raise SystemExit(1) from exc


# =============================================================================
# Protocol Constants & Enumerations
# =============================================================================

PACKET_BYTES: int = 15
PACKET_BITS: int = PACKET_BYTES * 8  # 120 vertical bit cells per video frame
PAYLOAD_SLICE_BYTES: int = 8

SYNC_PREAMBLE_BYTE: int = 0xAA  # Binary 10101010: alternating clock calibration
PROTOCOL_MAGIC_NIBBLE: int = 0xA  # Upper nibble of Byte 1 identifying ActiMates

# Packet Control Flags (Upper 4 bits of Byte 2; lower 4 bits hold payload len 0..8)
FLAG_START_OF_STREAM: int = 0x80
FLAG_END_OF_STREAM: int = 0x40
FLAG_COMPRESSED: int = 0x20
FLAG_ENCRYPTED: int = 0x10

# Broadcast-safe NTSC studio swing levels (avoids YUV clamping at 0 and 255)
CLASSIC_IRE_LOW: int = 20
CLASSIC_IRE_HIGH: int = 235
CLASSIC_GUARD_BAND_PX: int = 2

# Cryptographic envelope constants
PBKDF2_ITERATIONS: int = 100_000
SALT_BYTES: int = 8
HMAC_TAG_BYTES: int = 16
STREAM_MAGIC: bytes = b"ACTM"


class GenusID(enum.IntEnum):
    """
    ActiMates Character Genus Codes (4-bit target device identifier).
    In the original 1997 protocol, Genus codes routed commands to specific dolls
    in the same room so Arthur and D.W. could hold back-and-forth conversations.
    """

    BARNEY = 0x1
    ARTHUR = 0x2
    DW = 0x3
    TELETUBBIES = 0x4
    STEGO_COVERT = 0xF

    @classmethod
    def from_name(cls, name: str) -> "GenusID":
        lookup = {
            "barney": cls.BARNEY,
            "arthur": cls.ARTHUR,
            "dw": cls.DW,
            "teletubbies": cls.TELETUBBIES,
            "stego": cls.STEGO_COVERT,
        }
        key = name.strip().lower()
        if key not in lookup:
            raise ValueError(
                f"Unknown genus '{name}'. Choose from: {', '.join(lookup.keys())}"
            )
        return lookup[key]


class ModulationMode(enum.Enum):
    """Physical scanline modulation scheme in the left horizontal overscan."""

    CLASSIC = "classic"  # High-contrast 1997 VHS black/white horizontal bars
    STEALTH = "stealth"  # Color-adaptive differential sub-column luminance
    AUTO = "auto"        # Automatic per-frame detection (used by the decoder)


# =============================================================================
# Integrity & Cryptography Helpers (CRC-16-CCITT & Stream Cipher Envelope)
# =============================================================================


def crc16_ccitt(data: bytes, poly: int = 0x1021, init: int = 0xFFFF) -> int:
    """
    Computes 16-bit CRC-CCITT (0x1021) over packet header + payload bytes.
    Used by the decoder to grade and validate candidate overscan packets.
    """
    crc = init
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ poly) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _derive_keys(password: str, salt: bytes) -> Tuple[bytes, bytes]:
    """Derives independent 256-bit encryption and MAC keys from a passphrase."""
    key_material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=64,
    )
    return key_material[:32], key_material[32:]


def _xor_keystream(data: bytes, enc_key: bytes, salt: bytes) -> bytes:
    """Applies a deterministic SHA-256 counter-mode stream cipher."""
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hashlib.sha256(
            enc_key + salt + struct.pack(">Q", counter)
        ).digest()
        chunk_len = min(len(block), len(data) - offset)
        for i in range(chunk_len):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += chunk_len
        counter += 1
    return bytes(out)


def pack_stream_envelope(
    raw_payload: bytes, password: Optional[str] = None
) -> Tuple[bytes, bool, bool]:
    """
    Wraps the user's message in a length-prefixed, integrity-checked envelope
    with automatic zlib compression (applied when beneficial) and optional
    authenticated encryption (SHA-256-CTR + HMAC-SHA256-128).

    Returns:
        (envelope_bytes, is_compressed, is_encrypted)
    """
    compressed_candidate = zlib.compress(raw_payload, level=9)
    if len(compressed_candidate) < len(raw_payload):
        body = compressed_candidate
        is_compressed = True
    else:
        body = raw_payload
        is_compressed = False

    if password:
        is_encrypted = True
        salt = os.urandom(SALT_BYTES)
        enc_key, mac_key = _derive_keys(password, salt)
        # Encrypt magic + payload body so wrong passwords fail cleanly
        plaintext_inner = STREAM_MAGIC + body
        ciphertext = _xor_keystream(plaintext_inner, enc_key, salt)
        tag = hmac.new(mac_key, salt + ciphertext, hashlib.sha256).digest()[
            :HMAC_TAG_BYTES
        ]
        framed_body = salt + tag + ciphertext
    else:
        is_encrypted = False
        crc32_val = zlib.crc32(body) & 0xFFFFFFFF
        framed_body = STREAM_MAGIC + struct.pack(">I", crc32_val) + body

    # Prefix total stream length (uint32) and total packet count (uint16)
    total_len = len(framed_body)
    header = struct.pack(">I", total_len)
    return header + framed_body, is_compressed, is_encrypted


def unpack_stream_envelope(
    stream_bytes: bytes,
    is_compressed: bool,
    is_encrypted: bool,
    password: Optional[str] = None,
) -> bytes:
    """
    Validates and extracts the original payload bytes from a reassembled stream.
    """
    if len(stream_bytes) < 4:
        raise ValueError("Reassembled stream is too short to contain length header.")

    (expected_len,) = struct.unpack(">I", stream_bytes[:4])
    framed_body = stream_bytes[4 : 4 + expected_len]
    if len(framed_body) < expected_len:
        raise ValueError(
            f"Incomplete message stream: received {len(framed_body)} of "
            f"{expected_len} expected bytes."
        )

    if is_encrypted:
        if not password:
            raise ValueError(
                "This ActiMates stream is encrypted. Provide --password to decode."
            )
        min_enc_len = SALT_BYTES + HMAC_TAG_BYTES + len(STREAM_MAGIC)
        if len(framed_body) < min_enc_len:
            raise ValueError("Encrypted stream header is truncated.")

        salt = framed_body[:SALT_BYTES]
        received_tag = framed_body[SALT_BYTES : SALT_BYTES + HMAC_TAG_BYTES]
        ciphertext = framed_body[SALT_BYTES + HMAC_TAG_BYTES :]

        enc_key, mac_key = _derive_keys(password, salt)
        expected_tag = hmac.new(
            mac_key, salt + ciphertext, hashlib.sha256
        ).digest()[:HMAC_TAG_BYTES]

        if not hmac.compare_digest(received_tag, expected_tag):
            raise ValueError(
                "HMAC authentication failed: incorrect password or corrupted stream."
            )

        plaintext_inner = _xor_keystream(ciphertext, enc_key, salt)
        if not plaintext_inner.startswith(STREAM_MAGIC):
            raise ValueError("Decrypted stream magic mismatch.")
        body = plaintext_inner[len(STREAM_MAGIC) :]
    else:
        if len(framed_body) < len(STREAM_MAGIC) + 4:
            raise ValueError("Unencrypted stream envelope is truncated.")
        magic = framed_body[: len(STREAM_MAGIC)]
        if magic != STREAM_MAGIC:
            raise ValueError("Invalid ActiMates stream magic header.")
        (expected_crc32,) = struct.unpack(
            ">I", framed_body[len(STREAM_MAGIC) : len(STREAM_MAGIC) + 4]
        )
        body = framed_body[len(STREAM_MAGIC) + 4 :]
        actual_crc32 = zlib.crc32(body) & 0xFFFFFFFF
        if actual_crc32 != expected_crc32:
            raise ValueError(
                f"Stream CRC-32 mismatch (expected 0x{expected_crc32:08X}, "
                f"got 0x{actual_crc32:08X})."
            )

    if is_compressed:
        try:
            return zlib.decompress(body)
        except zlib.error as exc:
            raise ValueError(f"Decompression failed: {exc}") from exc

    return body


# =============================================================================
# ActiMates Frame Packet Serialization & Bit-Level Utilities
# =============================================================================


@dataclasses.dataclass(frozen=True)
class ActiMatesPacket:
    """Represents a single 120-bit (15-byte) horizontal-overscan frame packet."""

    genus: GenusID
    seq_num: int
    payload: bytes
    is_start: bool = False
    is_end: bool = False
    is_compressed: bool = False
    is_encrypted: bool = False

    def to_bytes(self) -> bytes:
        """Serializes the packet into exactly 15 bytes including Sync & CRC-16."""
        if len(self.payload) > PAYLOAD_SLICE_BYTES:
            raise ValueError(f"Packet payload exceeds {PAYLOAD_SLICE_BYTES} bytes.")
        if not (0 <= self.seq_num <= 0xFFFF):
            raise ValueError("Sequence number must fit in uint16 (0..65535).")

        byte1 = ((PROTOCOL_MAGIC_NIBBLE & 0x0F) << 4) | (int(self.genus) & 0x0F)

        flags_and_len = len(self.payload) & 0x0F
        if self.is_start:
            flags_and_len |= FLAG_START_OF_STREAM
        if self.is_end:
            flags_and_len |= FLAG_END_OF_STREAM
        if self.is_compressed:
            flags_and_len |= FLAG_COMPRESSED
        if self.is_encrypted:
            flags_and_len |= FLAG_ENCRYPTED

        padded_payload = self.payload.ljust(PAYLOAD_SLICE_BYTES, b"\x00")
        core = (
            struct.pack(">BBH", byte1, flags_and_len, self.seq_num) + padded_payload
        )
        crc = crc16_ccitt(core)
        return bytes([SYNC_PREAMBLE_BYTE]) + core + struct.pack(">H", crc)

    def to_bits(self) -> np.ndarray:
        """Converts the 15-byte packet into a 120-element uint8 bit array (MSB first)."""
        raw = np.frombuffer(self.to_bytes(), dtype=np.uint8)
        return np.unpackbits(raw)

    @classmethod
    def from_bytes(cls, raw: bytes) -> Optional["ActiMatesPacket"]:
        """
        Parses and validates a 15-byte packet. Returns None if Sync, Magic,
        payload length, or CRC-16-CCITT fails validation.
        """
        if len(raw) != PACKET_BYTES:
            return None
        if raw[0] != SYNC_PREAMBLE_BYTE:
            return None

        byte1 = raw[1]
        magic = (byte1 >> 4) & 0x0F
        if magic != PROTOCOL_MAGIC_NIBBLE:
            return None

        genus_val = byte1 & 0x0F
        try:
            genus = GenusID(genus_val)
        except ValueError:
            genus = GenusID.STEGO_COVERT

        core = raw[1:13]
        (expected_crc,) = struct.unpack(">H", raw[13:15])
        if crc16_ccitt(core) != expected_crc:
            return None

        flags_and_len = raw[2]
        valid_len = flags_and_len & 0x0F
        if valid_len > PAYLOAD_SLICE_BYTES:
            return None

        (seq_num,) = struct.unpack(">H", raw[3:5])
        payload = raw[5 : 5 + valid_len]

        return cls(
            genus=genus,
            seq_num=seq_num,
            payload=payload,
            is_start=bool(flags_and_len & FLAG_START_OF_STREAM),
            is_end=bool(flags_and_len & FLAG_END_OF_STREAM),
            is_compressed=bool(flags_and_len & FLAG_COMPRESSED),
            is_encrypted=bool(flags_and_len & FLAG_ENCRYPTED),
        )

    @classmethod
    def from_bits(cls, bits: np.ndarray) -> Optional["ActiMatesPacket"]:
        """Reconstructs and validates a packet from 120 binary bits."""
        if bits.shape[0] != PACKET_BITS:
            return None
        packed = np.packbits(bits.astype(np.uint8)).tobytes()
        return cls.from_bytes(packed)


# =============================================================================
# Scanline Geometry & Physical-Layer Modulation (Encoder & Decoder)
# =============================================================================


def compute_scanline_layout(frame_height: int) -> Tuple[int, int]:
    """
    Computes `(lines_per_bit, y_offset)` to center the 120-bit vertical barcode
    across the active scanlines of any video resolution (e.g., 480p, 720p, 1080p).
    """
    if frame_height < PACKET_BITS * 2:
        raise ValueError(
            f"Video height ({frame_height}px) is too small; minimum required is "
            f"{PACKET_BITS * 2}px (2 scanlines per bit)."
        )
    lines_per_bit = frame_height // PACKET_BITS
    used_height = lines_per_bit * PACKET_BITS
    y_offset = (frame_height - used_height) // 2
    return lines_per_bit, y_offset


def modulate_frame_overscan(
    frame: np.ndarray,
    bits: np.ndarray,
    mode: ModulationMode = ModulationMode.CLASSIC,
    strip_width: int = 16,
    stealth_delta: int = 14,
) -> np.ndarray:
    """
    Writes a 120-bit ActiMates packet into the left horizontal overscan edge
    of a BGR video frame.

    Args:
        frame: Input BGR uint8 image of shape (H, W, 3).
        bits: 1D uint8 array of length 120 containing 0s and 1s.
        mode: `ModulationMode.CLASSIC` or `ModulationMode.STEALTH`.
        strip_width: Horizontal pixel width of the left-edge barcode (even >= 8).
        stealth_delta: Per-channel differential luminance shift in Stealth mode.

    Returns:
        Modified copy of `frame` with the encoded horizontal-overscan strip.
    """
    if strip_width < 8 or strip_width % 2 != 0:
        raise ValueError("strip_width must be an even integer >= 8 (e.g., 16).")

    height, width, _ = frame.shape
    if width < strip_width + CLASSIC_GUARD_BAND_PX + 8:
        raise ValueError("Video width is too narrow for the overscan strip.")

    lines_per_bit, y_offset = compute_scanline_layout(height)
    out = frame.copy()

    if mode == ModulationMode.CLASSIC:
        # Authentic 1997 VHS visual: high-contrast NTSC bars + dark guard band
        y_end = y_offset + PACKET_BITS * lines_per_bit
        out[y_offset:y_end, strip_width : strip_width + CLASSIC_GUARD_BAND_PX] = (
            CLASSIC_IRE_LOW
        )
        for bit_idx, bit_val in enumerate(bits):
            y0 = y_offset + bit_idx * lines_per_bit
            y1 = y0 + lines_per_bit
            level = CLASSIC_IRE_HIGH if bit_val else CLASSIC_IRE_LOW
            out[y0:y1, 0:strip_width] = level

    elif mode == ModulationMode.STEALTH:
        # Color-adaptive differential sub-column modulation:
        # Averages local B, G, R in each cell so color matches the video's natural
        # left margin, clamps headroom to [16+delta, 239-delta], and shifts Left
        # vs. Right half-columns equally across B, G, R (zero YUV420 chroma bleed).
        half_w = strip_width // 2
        low_bound = float(16 + stealth_delta)
        high_bound = float(239 - stealth_delta)

        for bit_idx, bit_val in enumerate(bits):
            y0 = y_offset + bit_idx * lines_per_bit
            y1 = y0 + lines_per_bit
            cell = out[y0:y1, 0:strip_width].astype(np.float32)

            # Preserve local color of the left edge at this vertical scanline group
            mean_bgr = np.mean(cell, axis=(0, 1))
            base_bgr = np.clip(mean_bgr, low_bound, high_bound)

            sign = 1.0 if bit_val else -1.0
            left_bgr = np.rint(base_bgr + sign * stealth_delta).astype(np.uint8)
            right_bgr = np.rint(base_bgr - sign * stealth_delta).astype(np.uint8)

            out[y0:y1, 0:half_w] = left_bgr
            out[y0:y1, half_w:strip_width] = right_bgr
    else:
        raise ValueError(f"Unsupported encoding mode: {mode}")

    return out


def demodulate_frame_overscan(
    frame: np.ndarray,
    mode: ModulationMode = ModulationMode.AUTO,
    strip_width: int = 16,
) -> Optional[Tuple[np.ndarray, float, ModulationMode]]:
    """
    Attempts to extract a 120-element soft-decision bit vector from a video frame's
    left horizontal overscan strip.

    Soft scores are normalized such that `+1.0` represents an ideal binary `1` and
    `-1.0` represents an ideal binary `0`, calibrated dynamically from the 8-bit
    `0xAA` (`10101010`) sync preamble at the top of the frame.

    Returns:
        `(soft_scores, sync_snr, detected_mode)` if a valid sync preamble is found,
        otherwise `None`.
    """
    height, width, _ = frame.shape
    if width < strip_width or height < PACKET_BITS * 2:
        return None

    lines_per_bit, y_offset = compute_scanline_layout(height)
    # Trim 1 top/bottom scanline when cells are >= 4px tall to reject vertical ringing
    v_pad = 1 if lines_per_bit >= 4 else 0

    strip_bgr = frame[:, 0:strip_width].astype(np.float32)
    # ITU-R BT.601 luma from BGR channels
    luma = (
        0.114 * strip_bgr[:, :, 0]
        + 0.587 * strip_bgr[:, :, 1]
        + 0.299 * strip_bgr[:, :, 2]
    )

    candidates_to_try: List[ModulationMode] = (
        [ModulationMode.CLASSIC, ModulationMode.STEALTH]
        if mode == ModulationMode.AUTO
        else [mode]
    )

    best_result: Optional[Tuple[np.ndarray, float, ModulationMode]] = None

    for candidate in candidates_to_try:
        raw_signal = np.zeros(PACKET_BITS, dtype=np.float32)

        if candidate == ModulationMode.CLASSIC:
            x_pad = 2 if strip_width >= 8 else 0
            for i in range(PACKET_BITS):
                y0 = y_offset + i * lines_per_bit + v_pad
                y1 = y_offset + (i + 1) * lines_per_bit - v_pad
                raw_signal[i] = float(
                    np.mean(luma[y0:y1, x_pad : strip_width - x_pad])
                )
            min_span = 35.0

        elif candidate == ModulationMode.STEALTH:
            half_w = strip_width // 2
            # Sample inner core of each 8px half-column to avoid DCT boundary bleed
            h_pad = 1 if half_w >= 4 else 0
            for i in range(PACKET_BITS):
                y0 = y_offset + i * lines_per_bit + v_pad
                y1 = y_offset + (i + 1) * lines_per_bit - v_pad
                left_mean = float(np.mean(luma[y0:y1, h_pad : half_w - h_pad]))
                right_mean = float(
                    np.mean(luma[y0:y1, half_w + h_pad : strip_width - h_pad])
                )
                raw_signal[i] = left_mean - right_mean
            min_span = 6.0
        else:
            continue

        # Validate Byte 0 Sync Preamble: 0xAA = 1, 0, 1, 0, 1, 0, 1, 0
        sync_ones = raw_signal[[0, 2, 4, 6]]
        sync_zeros = raw_signal[[1, 3, 5, 7]]

        high_ref = float(np.mean(sync_ones))
        low_ref = float(np.mean(sync_zeros))
        span = high_ref - low_ref
        if span < min_span:
            continue

        midpoint = 0.5 * (high_ref + low_ref)
        # Every single sync clock bar must fall on the expected side of midpoint
        if not (np.all(sync_ones > midpoint) and np.all(sync_zeros < midpoint)):
            continue

        # Also check Protocol Magic nibble (bits 8..11 == 0xA == 1, 0, 1, 0)
        magic_bits = (raw_signal[8:12] > midpoint).astype(np.uint8)
        if not np.array_equal(magic_bits, np.array([1, 0, 1, 0], dtype=np.uint8)):
            continue

        # Compute sync Signal-to-Noise quality ratio for soft-combining weight
        noise_std = float(
            np.sqrt(0.5 * (np.var(sync_ones) + np.var(sync_zeros))) + 1e-3
        )
        snr = span / noise_std

        soft_scores = (raw_signal - midpoint) / (0.5 * span)
        if best_result is None or snr > best_result[1]:
            best_result = (soft_scores, snr, candidate)

    return best_result


# =============================================================================
# High-Level Video Encoder & Soft-Decision Multi-Frame Video Decoder
# =============================================================================


@dataclasses.dataclass
class EncodeReport:
    """Summary statistics produced after encoding a secret message into a video."""

    input_video: str
    output_video: str
    resolution: Tuple[int, int]
    fps: float
    total_video_frames: int
    encoded_packets: int
    frames_used: int
    raw_message_bytes: int
    envelope_bytes: int
    is_compressed: bool
    is_encrypted: bool
    mode: ModulationMode
    genus: GenusID


@dataclasses.dataclass
class DecodeReport:
    """Telemetry and recovered message produced by the ActiMates video decoder."""

    recovered_bytes: bytes
    detected_mode: Optional[ModulationMode]
    genus: Optional[GenusID]
    total_frames_scanned: int
    sync_frames_detected: int
    direct_crc_hits: int
    soft_combined_recoveries: int
    unique_packets_recovered: int
    is_compressed: bool
    is_encrypted: bool


def build_packets_for_message(
    payload_bytes: bytes,
    genus: GenusID = GenusID.BARNEY,
    password: Optional[str] = None,
) -> Tuple[List[ActiMatesPacket], bytes, bool, bool]:
    """Slices a wrapped message envelope into numbered 120-bit ActiMates packets."""
    envelope, is_compressed, is_encrypted = pack_stream_envelope(
        payload_bytes, password=password
    )

    slices: List[bytes] = [
        envelope[i : i + PAYLOAD_SLICE_BYTES]
        for i in range(0, len(envelope), PAYLOAD_SLICE_BYTES)
    ]
    if len(slices) > 65535:
        raise ValueError(
            "Message exceeds maximum ActiMates sequence space (~524 KB)."
        )

    packets: List[ActiMatesPacket] = []
    total_packets = len(slices)
    for seq_idx, chunk in enumerate(slices):
        packets.append(
            ActiMatesPacket(
                genus=genus,
                seq_num=seq_idx,
                payload=chunk,
                is_start=(seq_idx == 0),
                is_end=(seq_idx == total_packets - 1),
                is_compressed=is_compressed,
                is_encrypted=is_encrypted,
            )
        )
    return packets, envelope, is_compressed, is_encrypted


def _remux_audio_with_ffmpeg(
    video_only_path: str, original_with_audio: str, final_output_path: str
) -> bool:
    """
    Optionally copies the original audio stream into the encoded video if `ffmpeg`
    is installed on the host system. Returns True if audio remuxing succeeded.
    """
    ffmpeg_bin = shutil.which("ffmpeg")
    if not ffmpeg_bin:
        return False

    cmd = [
        ffmpeg_bin,
        "-y",
        "-loglevel",
        "error",
        "-i",
        video_only_path,
        "-i",
        original_with_audio,
        "-c",
        "copy",
        "-map",
        "0:v:0",
        "-map",
        "1:a:0?",
        final_output_path,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return result.returncode == 0


def encode_message_into_video(
    input_video_path: str,
    output_video_path: str,
    message_bytes: bytes,
    mode: ModulationMode = ModulationMode.CLASSIC,
    genus: GenusID = GenusID.BARNEY,
    password: Optional[str] = None,
    repeat_frames: int = 3,
    start_frame: int = 0,
    strip_width: int = 16,
    stealth_delta: int = 14,
    keep_audio: bool = False,
) -> EncodeReport:
    """
    Encodes a secret message into the left horizontal overscan barcode of a video.
    """
    if repeat_frames < 1:
        raise ValueError("repeat_frames must be >= 1.")
    if mode not in (ModulationMode.CLASSIC, ModulationMode.STEALTH):
        raise ValueError("Encoding mode must be 'classic' or 'stealth'.")

    cap = cv2.VideoCapture(input_video_path)
    if not cap.isOpened():
        raise FileNotFoundError(f"Could not open input video: {input_video_path}")

    width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    fps = float(cap.get(cv2.CAP_PROP_FPS)) or 29.97
    total_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))

    packets, envelope, is_compressed, is_encrypted = build_packets_for_message(
        message_bytes, genus=genus, password=password
    )
    frames_needed = len(packets) * repeat_frames

    if total_frames > 0 and (start_frame + frames_needed) > total_frames:
        cap.release()
        max_capacity_bytes = (
            max(0, (total_frames - start_frame) // repeat_frames)
            * PAYLOAD_SLICE_BYTES
        )
        raise ValueError(
            f"Video is too short for this message at repeat_frames={repeat_frames}: "
            f"requires {start_frame + frames_needed} frames, but video has "
            f"{total_frames} frames (~{max_capacity_bytes} envelope bytes capacity)."
        )

    # Choose container-appropriate OpenCV FourCC codec
    ext = os.path.splitext(output_video_path)[1].lower()
    fourcc_str = "MJPG" if ext == ".avi" else "mp4v"
    fourcc = cv2.VideoWriter_fourcc(*fourcc_str)

    # Write to a temporary path first if we plan to remux original audio via ffmpeg
    temp_video_path: Optional[str] = None
    target_write_path = output_video_path
    if keep_audio and shutil.which("ffmpeg"):
        fd, temp_video_path = tempfile.mkstemp(suffix=ext or ".mp4")
        os.close(fd)
        target_write_path = temp_video_path

    writer = cv2.VideoWriter(target_write_path, fourcc, fps, (width, height))
    if not writer.isOpened():
        cap.release()
        if temp_video_path and os.path.exists(temp_video_path):
            os.remove(temp_video_path)
        raise RuntimeError(
            f"Failed to initialize VideoWriter for '{output_video_path}' "
            f"(codec={fourcc_str})."
        )

    # Precompute bit arrays for each packet
    packet_bits_list = [pkt.to_bits() for pkt in packets]

    frame_idx = 0
    frames_encoded = 0
    try:
        while True:
            ok, frame = cap.read()
            if not ok:
                break

            rel_idx = frame_idx - start_frame
            if 0 <= rel_idx < frames_needed:
                pkt_idx = rel_idx // repeat_frames
                frame = modulate_frame_overscan(
                    frame,
                    packet_bits_list[pkt_idx],
                    mode=mode,
                    strip_width=strip_width,
                    stealth_delta=stealth_delta,
                )
                frames_encoded += 1

            writer.write(frame)
            frame_idx += 1
    finally:
        cap.release()
        writer.release()

    if temp_video_path:
        remuxed = _remux_audio_with_ffmpeg(
            temp_video_path, input_video_path, output_video_path
        )
        if not remuxed:
            shutil.move(temp_video_path, output_video_path)
        elif os.path.exists(temp_video_path):
            os.remove(temp_video_path)

    if frames_encoded < frames_needed:
        raise RuntimeError(
            f"Video stream ended early after {frame_idx} frames; only wrote "
            f"{frames_encoded} of {frames_needed} required barcode frames."
        )

    return EncodeReport(
        input_video=input_video_path,
        output_video=output_video_path,
        resolution=(width, height),
        fps=fps,
        total_video_frames=frame_idx,
        encoded_packets=len(packets),
        frames_used=frames_encoded,
        raw_message_bytes=len(message_bytes),
        envelope_bytes=len(envelope),
        is_compressed=is_compressed,
        is_encrypted=is_encrypted,
        mode=mode,
        genus=genus,
    )


def decode_message_from_video(
    input_video_path: str,
    mode: ModulationMode = ModulationMode.AUTO,
    password: Optional[str] = None,
    strip_width: int = 16,
) -> DecodeReport:
    """
    Scans a video file's left horizontal overscan area, extracts ActiMates packets
    using both direct CRC-16 verification and multi-frame soft-decision combining
    (inspired by Microsoft Patent US7477320 error grading), and unpacks the hidden
    message.
    """
    cap = cv2.VideoCapture(input_video_path)
    if not cap.isOpened():
        raise FileNotFoundError(f"Could not open video for decoding: {input_video_path}")

    verified_packets: Dict[int, ActiMatesPacket] = {}
    # Soft-decision accumulator grouped by tentative sequence number:
    # seq_num -> weighted sum of 120-bit soft confidence vectors
    soft_accumulators: Dict[int, np.ndarray] = defaultdict(
        lambda: np.zeros(PACKET_BITS, dtype=np.float64)
    )

    total_frames = 0
    sync_frames = 0
    direct_crc_hits = 0
    mode_votes: Dict[ModulationMode, int] = defaultdict(int)

    try:
        while True:
            ok, frame = cap.read()
            if not ok:
                break
            total_frames += 1

            demod = demodulate_frame_overscan(
                frame, mode=mode, strip_width=strip_width
            )
            if demod is None:
                continue

            soft_scores, snr, frame_mode = demod
            sync_frames += 1
            mode_votes[frame_mode] += 1

            hard_bits = (soft_scores >= 0.0).astype(np.uint8)
            pkt = ActiMatesPacket.from_bits(hard_bits)
            if pkt is not None:
                direct_crc_hits += 1
                if pkt.seq_num not in verified_packets:
                    verified_packets[pkt.seq_num] = pkt
            else:
                # Extract tentative uint16 sequence number (Bytes 3..4 -> bits 24..40)
                # and accumulate SNR-weighted soft bit scores for Tier-2 recovery
                seq_bytes = np.packbits(hard_bits[24:40]).tobytes()
                (tentative_seq,) = struct.unpack(">H", seq_bytes)
                weight = max(1.0, min(snr, 25.0))
                soft_accumulators[tentative_seq] += soft_scores.astype(
                    np.float64
                ) * weight
    finally:
        cap.release()

    # Tier 2: Soft-Decision Frame Combining for any sequence number missing direct CRC
    soft_recoveries = 0
    for seq_num, combined_scores in soft_accumulators.items():
        if seq_num in verified_packets:
            continue
        combined_bits = (combined_scores >= 0.0).astype(np.uint8)
        recovered_pkt = ActiMatesPacket.from_bits(combined_bits)
        if recovered_pkt is not None:
            verified_packets[recovered_pkt.seq_num] = recovered_pkt
            soft_recoveries += 1

    if not verified_packets:
        raise ValueError(
            "No valid ActiMates horizontal-overscan packets were found in this video."
        )

    # Locate the final sequence number via FLAG_END_OF_STREAM
    end_sequences = [
        seq for seq, pkt in verified_packets.items() if pkt.is_end
    ]
    if not end_sequences:
        highest_seq = max(verified_packets.keys())
        raise ValueError(
            f"Stream incomplete: End-of-Stream packet was not found "
            f"(recovered {len(verified_packets)} packets up to seq #{highest_seq})."
        )

    last_seq = min(end_sequences)
    missing = [seq for seq in range(last_seq + 1) if seq not in verified_packets]
    if missing:
        preview = ", ".join(str(s) for s in missing[:8])
        suffix = "..." if len(missing) > 8 else ""
        raise ValueError(
            f"Missing {len(missing)} sequence packet(s) out of {last_seq + 1} "
            f"(missing seq: {preview}{suffix}). Increase --repeat-frames when encoding."
        )

    ordered_packets = [verified_packets[seq] for seq in range(last_seq + 1)]
    first_pkt = ordered_packets[0]
    reassembled_stream = b"".join(pkt.payload for pkt in ordered_packets)

    recovered_bytes = unpack_stream_envelope(
        reassembled_stream,
        is_compressed=first_pkt.is_compressed,
        is_encrypted=first_pkt.is_encrypted,
        password=password,
    )

    dominant_mode: Optional[ModulationMode] = (
        max(mode_votes.items(), key=lambda kv: kv[1])[0] if mode_votes else None
    )

    return DecodeReport(
        recovered_bytes=recovered_bytes,
        detected_mode=dominant_mode,
        genus=first_pkt.genus,
        total_frames_scanned=total_frames,
        sync_frames_detected=sync_frames,
        direct_crc_hits=direct_crc_hits,
        soft_combined_recoveries=soft_recoveries,
        unique_packets_recovered=last_seq + 1,
        is_compressed=first_pkt.is_compressed,
        is_encrypted=first_pkt.is_encrypted,
    )


# =============================================================================
# Synthetic Retro NTSC Test-Video Generator & Self-Test Demo Suite
# =============================================================================


def generate_synthetic_ntsc_video(
    output_path: str,
    width: int = 720,
    height: int = 480,
    fps: float = 29.97,
    num_frames: int = 120,
) -> None:
    """
    Creates an animated 720x480 NTSC-resolution sample video featuring textured
    gradients, moving geometric shapes, and dynamic edge colors so users can test
    both Classic VHS and Stealth Overscan encoding immediately without an external
    video file.
    """
    fourcc = cv2.VideoWriter_fourcc(*"mp4v")
    writer = cv2.VideoWriter(output_path, fourcc, fps, (width, height))
    if not writer.isOpened():
        raise RuntimeError(f"Could not create synthetic test video: {output_path}")

    y_grid = np.linspace(0, 1, height, dtype=np.float32)[:, None]
    x_grid = np.linspace(0, 1, width, dtype=np.float32)[None, :]

    try:
        for idx in range(num_frames):
            phase = idx * 0.08
            # Smooth animated studio backdrop with rich color variation on left edge
            b_chan = np.clip(
                65 + 75 * np.sin(2.5 * y_grid + phase) + 40 * x_grid, 25, 225
            )
            g_chan = np.clip(
                70 + 65 * np.cos(2.0 * x_grid - phase * 0.7) + 50 * y_grid,
                25,
                225,
            )
            r_chan = np.clip(
                80 + 70 * np.sin(3.0 * (x_grid + y_grid) + phase * 0.5),
                25,
                225,
            )
            frame = np.stack([b_chan, g_chan, r_chan], axis=-1).astype(np.uint8)

            # Animated retro broadcast graphic elements
            cx = int((0.25 + 0.55 * (0.5 + 0.5 * np.sin(idx * 0.09))) * width)
            cy = int((0.3 + 0.4 * (0.5 + 0.5 * np.cos(idx * 0.07))) * height)
            cv2.circle(frame, (cx, cy), 48, (230, 190, 60), thickness=-1)
            cv2.circle(frame, (cx, cy), 48, (35, 35, 35), thickness=3)

            cv2.putText(
                frame,
                f"ACTIMATES NTSC 720x480 TEST  |  FRAME {idx:03d}",
                (36, height - 28),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.65,
                (235, 235, 235),
                2,
                cv2.LINE_AA,
            )
            writer.write(frame)
    finally:
        writer.release()


def run_self_test_demo(output_dir: str = ".") -> int:
    """
    Runs a full end-to-end demonstration of both Classic 1997 VHS Barcode mode
    and Stealth Sub-Threshold Differential Overscan mode through real MP4 video
    compression (`mp4v`), verifying bit-exact message recovery.
    """
    os.makedirs(output_dir, exist_ok=True)
    source_video = os.path.join(output_dir, "demo_source_ntsc.mp4")
    classic_video = os.path.join(output_dir, "demo_actimates_classic.mp4")
    stealth_video = os.path.join(output_dir, "demo_actimates_stealth.mp4")

    secret_message = (
        "ACTIMATES COVERT CHANNEL [1997 -> MODERN STEGO]\n"
        "\"Super-dee-duper!\" Hidden inside the left horizontal overscan strip, "
        "synchronized line-by-line with CRC-16 and multi-frame soft combining."
    )
    demo_password = "barney-tv-pack-1997"

    print("=" * 74)
    print(" Microsoft ActiMates Horizontal-Overscan Video Steganography — Demo Suite")
    print("=" * 74)
    print(f"[1/3] Generating synthetic 720x480 @ 29.97fps NTSC video -> {source_video}")
    generate_synthetic_ntsc_video(source_video, num_frames=135)

    for label, mode, genus, out_path, pwd in [
        (
            "CLASSIC 1997 VHS BARCODE (Visible Left-Edge IRE Bars)",
            ModulationMode.CLASSIC,
            GenusID.BARNEY,
            classic_video,
            None,
        ),
        (
            "STEALTH DIFFERENTIAL OVERSCAN (Encrypted + Color-Adaptive)",
            ModulationMode.STEALTH,
            GenusID.ARTHUR,
            stealth_video,
            demo_password,
        ),
    ]:
        print("-" * 74)
        print(f"Testing Mode : {label}")
        enc_rep = encode_message_into_video(
            input_video_path=source_video,
            output_video_path=out_path,
            message_bytes=secret_message.encode("utf-8"),
            mode=mode,
            genus=genus,
            password=pwd,
            repeat_frames=3,
        )
        print(
            f"  Encoded    : {enc_rep.raw_message_bytes}B message -> "
            f"{enc_rep.envelope_bytes}B envelope ({enc_rep.encoded_packets} packets "
            f"x 3x repeat = {enc_rep.frames_used}/{enc_rep.total_video_frames} frames)"
        )
        print(
            f"  Flags      : Genus={enc_rep.genus.name}, "
            f"Compressed={enc_rep.is_compressed}, Encrypted={enc_rep.is_encrypted}"
        )
        print(f"  Output MP4 : {out_path}")

        dec_rep = decode_message_from_video(
            input_video_path=out_path,
            mode=ModulationMode.AUTO,
            password=pwd,
        )
        recovered_text = dec_rep.recovered_bytes.decode("utf-8")
        verified = recovered_text == secret_message

        print(
            f"  Decoded    : Auto-Detected Mode={dec_rep.detected_mode.value if dec_rep.detected_mode else 'N/A'}, "
            f"Genus={dec_rep.genus.name if dec_rep.genus else 'N/A'}"
        )
        print(
            f"  Telemetry  : {dec_rep.sync_frames_detected} sync frames, "
            f"{dec_rep.direct_crc_hits} direct CRC-16 hits, "
            f"{dec_rep.soft_combined_recoveries} soft-combined recoveries"
        )
        print(f"  Bit-Exact  : {'PASS (100% Match)' if verified else 'FAIL'}")
        if not verified:
            return 1

    print("=" * 74)
    print("Self-test succeeded! Open the generated MP4 files to compare:")
    print(f"  - {classic_video}  (authentic flickering 1997 VHS left-edge barcode)")
    print(f"  - {stealth_video}  (camouflaged color-adaptive overscan modulation)")
    print("=" * 74)
    return 0


# =============================================================================
# Command-Line Interface (CLI)
# =============================================================================


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="actimates_stego.py",
        description=(
            "Hide and extract messages in video using Microsoft's 1997 ActiMates "
            "horizontal-overscan barcode architecture (Classic VHS or Stealth mode)."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # ---- DEMO subcommand ----
    demo_p = subparsers.add_parser(
        "demo",
        help="Generate a synthetic NTSC 720x480 video and test Classic & Stealth modes.",
    )
    demo_p.add_argument(
        "--out-dir",
        default=".",
        help="Directory where demo MP4 files will be saved (default: current dir).",
    )

    # ---- ENCODE subcommand ----
    enc_p = subparsers.add_parser(
        "encode",
        help="Embed a secret message or file into a video's left overscan strip.",
    )
    enc_p.add_argument("-i", "--input", required=True, help="Path to source video.")
    enc_p.add_argument("-o", "--output", required=True, help="Path to encoded video.")
    msg_group = enc_p.add_mutually_exclusive_group(required=True)
    msg_group.add_argument(
        "-m", "--message", help="UTF-8 text string to hide in the video."
    )
    msg_group.add_argument(
        "-f", "--file", help="Path to a binary/text file to hide in the video."
    )
    enc_p.add_argument(
        "--mode",
        choices=["classic", "stealth"],
        default="classic",
        help="'classic' (1997 visible VHS barcode) or 'stealth' (camouflaged overscan).",
    )
    enc_p.add_argument(
        "--genus",
        choices=["barney", "arthur", "dw", "teletubbies", "stego"],
        default="barney",
        help="ActiMates 4-bit character Genus ID header tag (default: barney).",
    )
    enc_p.add_argument(
        "-p",
        "--password",
        default=None,
        help="Optional passphrase for PBKDF2-HMAC-SHA256 authenticated encryption.",
    )
    enc_p.add_argument(
        "-r",
        "--repeat-frames",
        type=int,
        default=3,
        help="Consecutive frames per packet for compression resilience (default: 3).",
    )
    enc_p.add_argument(
        "--start-frame",
        type=int,
        default=0,
        help="Frame offset at which barcode transmission begins (default: 0).",
    )
    enc_p.add_argument(
        "--strip-width",
        type=int,
        default=16,
        help="Pixel width of left-edge overscan barcode (even >= 8, default: 16).",
    )
    enc_p.add_argument(
        "--delta",
        type=int,
        default=14,
        help="Per-channel luminance delta for 'stealth' mode (default: 14).",
    )
    enc_p.add_argument(
        "--keep-audio",
        action="store_true",
        help="Remux original audio stream if ffmpeg is available on PATH.",
    )

    # ---- DECODE subcommand ----
    dec_p = subparsers.add_parser(
        "decode",
        help="Extract and verify an ActiMates hidden message from an encoded video.",
    )
    dec_p.add_argument("-i", "--input", required=True, help="Path to encoded video.")
    dec_p.add_argument(
        "-o",
        "--output-file",
        default=None,
        help="Write recovered payload bytes to a file instead of printing UTF-8 text.",
    )
    dec_p.add_argument(
        "--mode",
        choices=["auto", "classic", "stealth"],
        default="auto",
        help="Barcode demodulation mode (default: auto).",
    )
    dec_p.add_argument(
        "-p",
        "--password",
        default=None,
        help="Passphrase if the hidden stream was encrypted.",
    )
    dec_p.add_argument(
        "--strip-width",
        type=int,
        default=16,
        help="Pixel width of left-edge overscan barcode (must match encoder, default: 16).",
    )

    # ---- CAPACITY subcommand ----
    cap_p = subparsers.add_parser(
        "capacity",
        help="Inspect a video file and calculate its ActiMates message byte capacity.",
    )
    cap_p.add_argument("-i", "--input", required=True, help="Path to video file.")
    cap_p.add_argument(
        "-r",
        "--repeat-frames",
        type=int,
        default=3,
        help="Packet frame repetition factor (default: 3).",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "demo":
            return run_self_test_demo(output_dir=args.out_dir)

        if args.command == "capacity":
            cap = cv2.VideoCapture(args.input)
            if not cap.isOpened():
                raise FileNotFoundError(f"Cannot open video: {args.input}")
            width = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
            height = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
            fps = float(cap.get(cv2.CAP_PROP_FPS)) or 29.97
            frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
            cap.release()

            lines_per_bit, _ = compute_scanline_layout(height)
            usable_packets = min(65535, frames // max(1, args.repeat_frames))
            raw_capacity = max(0, usable_packets * PAYLOAD_SLICE_BYTES - 32)
            bps = (PAYLOAD_SLICE_BYTES * fps) / max(1, args.repeat_frames)

            print(f"Video File      : {args.input}")
            print(f"Resolution      : {width}x{height} @ {fps:.2f} fps ({frames} frames)")
            print(f"Scanline Cell   : {lines_per_bit} vertical scanlines per bit (120 bits/frame)")
            print(f"Repeat Factor   : {args.repeat_frames}x frames/packet")
            print(f"Data Rate       : {bps:.1f} payload bytes/sec")
            print(f"Max Capacity    : ~{raw_capacity:,} uncompressed bytes (2-3x more for text via zlib)")
            return 0

        if args.command == "encode":
            if args.file:
                with open(args.file, "rb") as fh:
                    payload = fh.read()
            else:
                payload = args.message.encode("utf-8")

            report = encode_message_into_video(
                input_video_path=args.input,
                output_video_path=args.output,
                message_bytes=payload,
                mode=ModulationMode(args.mode),
                genus=GenusID.from_name(args.genus),
                password=args.password,
                repeat_frames=args.repeat_frames,
                start_frame=args.start_frame,
                strip_width=args.strip_width,
                stealth_delta=args.delta,
                keep_audio=args.keep_audio,
            )
            print("ActiMates Horizontal-Overscan Encoding Complete")
            print(f"  Output Video   : {report.output_video} ({report.resolution[0]}x{report.resolution[1]} @ {report.fps:.2f} fps)")
            print(f"  Mode & Genus   : {report.mode.value} | Genus={report.genus.name} (0x{int(report.genus):X})")
            print(f"  Payload Size   : {report.raw_message_bytes} bytes -> {report.envelope_bytes} envelope bytes")
            print(f"  Frames Written : {report.frames_used} of {report.total_video_frames} frames ({report.encoded_packets} unique packets)")
            print(f"  Envelope Flags : Compressed={report.is_compressed}, Encrypted={report.is_encrypted}")
            return 0

        if args.command == "decode":
            dec_report = decode_message_from_video(
                input_video_path=args.input,
                mode=ModulationMode(args.mode),
                password=args.password,
                strip_width=args.strip_width,
            )
            print("ActiMates Horizontal-Overscan Decoding Complete")
            print(
                f"  Detected Mode  : {dec_report.detected_mode.value if dec_report.detected_mode else 'unknown'} | "
                f"Genus={dec_report.genus.name if dec_report.genus else 'unknown'}"
            )
            print(
                f"  Packets        : {dec_report.unique_packets_recovered} unique packets "
                f"({dec_report.direct_crc_hits} direct CRC-16, "
                f"{dec_report.soft_combined_recoveries} soft-combined across "
                f"{dec_report.sync_frames_detected}/{dec_report.total_frames_scanned} frames)"
            )

            if args.output_file:
                with open(args.output_file, "wb") as fh:
                    fh.write(dec_report.recovered_bytes)
                print(
                    f"  Saved Payload  : {len(dec_report.recovered_bytes)} bytes -> {args.output_file}"
                )
            else:
                print("-" * 60)
                print(dec_report.recovered_bytes.decode("utf-8", errors="replace"))
                print("-" * 60)
            return 0

    except Exception as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())