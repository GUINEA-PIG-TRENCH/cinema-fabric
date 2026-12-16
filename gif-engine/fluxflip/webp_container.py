"""
RFC 9649 Animated Lossless WebP RIFF parser, FXFP chunk injector, and extractor.

Places a single custom `FXFP` RIFF chunk immediately after the final `ANMF`
chunk (per RFC 9649 §2.7 / §3 unknown-chunk guidance), preserving the exact
same FLUXFLIP1.0 binary receipt schema used in GIF89a.
"""
from __future__ import annotations

from dataclasses import dataclass
import io
import struct
from typing import List, Optional, Tuple

from PIL import Image, ImageSequence

from fluxflip_format import FluxFlipReceipt

FXFP_FOURCC = b"FXFP"


class WebPParseError(ValueError):
    """Raised on any malformed, truncated, or ambiguous WebP RIFF stream."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedWebP:
    width: int
    height: int
    anmf_spans: List[Tuple[int, int]]
    fxfp_span: Optional[Tuple[int, int]]
    fxfp_payload: Optional[bytes]
    loop_count: Optional[int]
    frame_durations_ms: List[int]


def _u24_le(buf: bytes, offset: int) -> int:
    return buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16)


def parse_webp_stream(data: bytes) -> ParsedWebP:
    """Strictly parse an RFC 9649 WebP RIFF byte stream, failing closed on corruption."""
    n = len(data)
    if n < 12:
        raise WebPParseError("TRUNCATED_WEBP", "WebP stream shorter than 12-byte RIFF header.")
    if data[0:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise WebPParseError("INVALID_WEBP_HEADER", f"Not a RIFF/WEBP header: {data[0:12]!r}")

    riff_size = struct.unpack_from("<I", data, 4)[0]
    if riff_size + 8 != n:
        raise WebPParseError(
            "RIFF_SIZE_MISMATCH",
            f"RIFF header declares {riff_size + 8} bytes, actual stream is {n} bytes.",
        )

    offset = 12
    width: Optional[int] = None
    height: Optional[int] = None
    loop_count: Optional[int] = None
    anmf_spans: List[Tuple[int, int]] = []
    frame_durations_ms: List[int] = []
    fxfp_span: Optional[Tuple[int, int]] = None
    fxfp_payload: Optional[bytes] = None
    seen_fxfp = False

    while offset < n:
        if offset + 8 > n:
            raise WebPParseError("TRUNCATED_CHUNK_HEADER", f"Truncated RIFF chunk header at offset {offset}.")
        fourcc = data[offset : offset + 4]
        chunk_size = struct.unpack_from("<I", data, offset + 4)[0]
        padded_size = chunk_size + (chunk_size & 1)
        chunk_end = offset + 8 + padded_size
        if chunk_end > n:
            raise WebPParseError(
                "TRUNCATED_CHUNK",
                f"Chunk {fourcc!r} declares {chunk_size} bytes (padded {padded_size}), exceeds EOF.",
            )
        body = data[offset + 8 : offset + 8 + chunk_size]

        if fourcc == b"VP8X":
            if chunk_size < 10:
                raise WebPParseError("MALFORMED_VP8X", f"VP8X chunk too short: {chunk_size}.")
            width = _u24_le(body, 4) + 1
            height = _u24_le(body, 7) + 1
        elif fourcc == b"ANIM":
            if chunk_size < 6:
                raise WebPParseError("MALFORMED_ANIM", f"ANIM chunk too short: {chunk_size}.")
            loop_count = struct.unpack_from("<H", body, 4)[0]
        elif fourcc == b"ANMF":
            if chunk_size < 16:
                raise WebPParseError("MALFORMED_ANMF", f"ANMF chunk too short: {chunk_size}.")
            if seen_fxfp:
                raise WebPParseError(
                    "FXFP_ORDER_VIOLATION",
                    "FXFP chunk must appear after the final ANMF frame chunk.",
                )
            dur_ms = _u24_le(body, 12)
            frame_durations_ms.append(dur_ms)
            anmf_spans.append((offset, chunk_end))
        elif fourcc == FXFP_FOURCC:
            if fxfp_payload is not None:
                raise WebPParseError(
                    "DUPLICATE_FXFP_CHUNK",
                    "Multiple FXFP chunks found; refusing ambiguous WebP artifact.",
                )
            fxfp_payload = body
            fxfp_span = (offset, chunk_end)
            seen_fxfp = True

        offset = chunk_end

    if width is None or height is None:
        raise WebPParseError("MISSING_VP8X", "Animated WebP requires a VP8X canvas header.")

    return ParsedWebP(
        width=width,
        height=height,
        anmf_spans=anmf_spans,
        fxfp_span=fxfp_span,
        fxfp_payload=fxfp_payload,
        loop_count=loop_count,
        frame_durations_ms=frame_durations_ms,
    )


def encode_fxfp_chunk(payload: bytes) -> bytes:
    """Wrap raw FLUXFLIP1.0 receipt bytes in an even-padded RFC 9649 RIFF FXFP chunk."""
    pad = b"\x00" if (len(payload) & 1) else b""
    return FXFP_FOURCC + struct.pack("<I", len(payload)) + payload + pad


def inject_webp_receipt(
    webp_bytes: bytes,
    receipt: FluxFlipReceipt,
    *,
    replace_existing: bool = False,
) -> bytes:
    """Append a single FXFP chunk after the final ANMF chunk and update RIFF file size."""
    parsed = parse_webp_stream(webp_bytes)
    working = bytearray(webp_bytes)

    if parsed.fxfp_span is not None:
        if not replace_existing:
            raise WebPParseError(
                "EXISTING_FXFP_CHUNK",
                "WebP already contains an FXFP chunk (pass replace_existing=True to overwrite).",
            )
        start, end = parsed.fxfp_span
        del working[start:end]

    working.extend(encode_fxfp_chunk(receipt.to_bytes()))
    struct.pack_into("<I", working, 4, len(working) - 8)
    return bytes(working)


def extract_webp_receipt(webp_bytes: bytes) -> Tuple[ParsedWebP, FluxFlipReceipt]:
    """Extract and structurally validate the FLUXFLIP1.0 receipt from a WebP RIFF stream."""
    parsed = parse_webp_stream(webp_bytes)
    if parsed.fxfp_payload is None:
        raise WebPParseError(
            "MISSING_FXFP_CHUNK",
            "No FXFP RIFF chunk found in WebP artifact.",
        )
    receipt = FluxFlipReceipt.from_bytes(parsed.fxfp_payload)
    return parsed, receipt


def decode_webp_canonical_rgba(webp_bytes: bytes) -> Tuple[int, int, List[bytes]]:
    """Decode lossless animated WebP frames via Pillow into canonical RGBA buffers."""
    try:
        with Image.open(io.BytesIO(webp_bytes)) as im:
            if im.format != "WEBP":
                raise ValueError(f"Decoded format is {im.format}, expected WEBP.")
            width, height = im.size
            frames: List[bytes] = []
            for frame in ImageSequence.Iterator(im):
                rgba = frame.convert("RGBA")
                if rgba.size != (width, height):
                    raise ValueError(f"Frame size {rgba.size} != canvas {(width, height)}.")
                frames.append(rgba.tobytes())
            return width, height, frames
    except Exception as exc:
        raise WebPParseError("WEBP_DECODE_FAILED", f"WebP decoder failed: {exc}") from exc
