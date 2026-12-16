"""
Fail-closed GIF89a binary parser and FLUXFLIP1.0 Application Extension extractor.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Tuple

from fluxflip_format import (
    APP_AUTH_CODE,
    APP_IDENTIFIER,
    FluxFlipFormatError,
    FluxFlipReceipt,
)


class GifParseError(ValueError):
    """Raised on any malformed, truncated, or ambiguous GIF89a stream."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ParsedGif:
    version: bytes
    width: int
    height: int
    trailer_offset: int
    image_block_offsets: List[Tuple[int, int]]  # (start, end) byte spans of image descriptors+data
    fluxflip_span: Optional[Tuple[int, int]]    # (start, end) byte span of FLUXFLIP1.0 extension
    fluxflip_payload: Optional[bytes]


def _read_subblocks(data: bytes, offset: int) -> Tuple[bytes, int]:
    chunks: List[bytes] = []
    n = len(data)
    while True:
        if offset >= n:
            raise GifParseError("TRUNCATED_SUBBLOCK", "Unexpected EOF waiting for sub-block size.")
        size = data[offset]
        offset += 1
        if size == 0:
            return b"".join(chunks), offset
        if offset + size > n:
            raise GifParseError(
                "TRUNCATED_SUBBLOCK",
                f"Sub-block declares {size} bytes but only {n - offset} remain.",
            )
        chunks.append(data[offset : offset + size])
        offset += size


def parse_gif_stream(data: bytes) -> ParsedGif:
    """Strictly parse a GIF89a/GIF87a byte stream, failing closed on any truncation or corruption."""
    n = len(data)
    if n < 13:
        raise GifParseError("TRUNCATED_GIF", "GIF stream shorter than 13-byte header + LSD.")

    version = data[0:6]
    if version not in (b"GIF89a", b"GIF87a"):
        raise GifParseError("INVALID_GIF_HEADER", f"Not a GIF header: {version!r}")

    width = int.from_bytes(data[6:8], "little")
    height = int.from_bytes(data[8:10], "little")
    packed = data[10]
    offset = 13

    if packed & 0x80:
        gct_size = 3 * (1 << ((packed & 0x07) + 1))
        if offset + gct_size > n:
            raise GifParseError("TRUNCATED_GCT", "Unexpected EOF inside Global Color Table.")
        offset += gct_size

    image_spans: List[Tuple[int, int]] = []
    fluxflip_span: Optional[Tuple[int, int]] = None
    fluxflip_payload: Optional[bytes] = None
    trailer_offset: Optional[int] = None

    while offset < n:
        introducer = data[offset]
        if introducer == 0x3B:  # Trailer
            trailer_offset = offset
            offset += 1
            if offset != n:
                raise GifParseError(
                    "TRAILING_GIF_BYTES",
                    f"Found {n - offset} unexpected bytes after GIF trailer 0x3B.",
                )
            break

        if introducer == 0x2C:  # Image Descriptor
            block_start = offset
            if offset + 10 > n:
                raise GifParseError("TRUNCATED_IMAGE_DESC", "Unexpected EOF in Image Descriptor.")
            img_packed = data[offset + 9]
            offset += 10
            if img_packed & 0x80:
                lct_size = 3 * (1 << ((img_packed & 0x07) + 1))
                if offset + lct_size > n:
                    raise GifParseError("TRUNCATED_LCT", "Unexpected EOF in Local Color Table.")
                offset += lct_size
            if offset >= n:
                raise GifParseError("TRUNCATED_LZW", "Unexpected EOF before LZW min code size.")
            offset += 1  # LZW minimum code size
            _, offset = _read_subblocks(data, offset)
            image_spans.append((block_start, offset))

        elif introducer == 0x21:  # Extension
            ext_start = offset
            if offset + 2 > n:
                raise GifParseError("TRUNCATED_EXTENSION", "Unexpected EOF reading extension label.")
            label = data[offset + 1]
            offset += 2

            if label == 0xFF:  # Application Extension
                if offset >= n:
                    raise GifParseError("TRUNCATED_EXTENSION", "Unexpected EOF in App Extension size.")
                block_size = data[offset]
                offset += 1
                if block_size != 0x0B:
                    raise GifParseError(
                        "MALFORMED_APP_EXTENSION",
                        f"Application Extension block size must be 11, got {block_size}.",
                    )
                if offset + 11 > n:
                    raise GifParseError("TRUNCATED_EXTENSION", "Unexpected EOF in App Extension ID.")
                app_id = data[offset : offset + 8]
                auth_code = data[offset + 8 : offset + 11]
                offset += 11
                payload, offset = _read_subblocks(data, offset)
                if app_id == APP_IDENTIFIER and auth_code == APP_AUTH_CODE:
                    if fluxflip_payload is not None:
                        raise GifParseError(
                            "DUPLICATE_FLUXFLIP_EXTENSION",
                            "Multiple FLUXFLIP1.0 extensions found; refusing ambiguous artifact.",
                        )
                    fluxflip_payload = payload
                    fluxflip_span = (ext_start, offset)

            elif label == 0xF9:  # Graphic Control Extension
                if offset + 6 > n:
                    raise GifParseError("TRUNCATED_GCE", "Unexpected EOF in Graphic Control Extension.")
                if data[offset] != 0x04 or data[offset + 5] != 0x00:
                    raise GifParseError("MALFORMED_GCE", "Invalid Graphic Control Extension framing.")
                offset += 6

            elif label == 0x01:  # Plain Text Extension
                if offset >= n or data[offset] != 0x0C or offset + 13 > n:
                    raise GifParseError("MALFORMED_PLAIN_TEXT", "Invalid Plain Text Extension header.")
                offset += 13
                _, offset = _read_subblocks(data, offset)

            elif label == 0xFE:  # Comment Extension
                _, offset = _read_subblocks(data, offset)

            else:
                # Unknown extension label: still parse sub-blocks strictly to detect truncation
                _, offset = _read_subblocks(data, offset)
        else:
            raise GifParseError(
                "MALFORMED_GIF_BLOCK",
                f"Unknown GIF block introducer 0x{introducer:02x} at byte offset {offset}.",
            )

    if trailer_offset is None:
        raise GifParseError("TRUNCATED_GIF", "GIF stream ended without 0x3B trailer.")

    return ParsedGif(
        version=version,
        width=width,
        height=height,
        trailer_offset=trailer_offset,
        image_block_offsets=image_spans,
        fluxflip_span=fluxflip_span,
        fluxflip_payload=fluxflip_payload,
    )


def extract_fluxflip_receipt(gif_bytes: bytes) -> Tuple[ParsedGif, FluxFlipReceipt]:
    """Extract and structurally validate the FLUXFLIP1.0 receipt from a GIF89a byte stream."""
    parsed = parse_gif_stream(gif_bytes)
    if parsed.version != b"GIF89a":
        raise GifParseError(
            "UNSUPPORTED_GIF_VERSION",
            f"FLUXFLIP1.0 requires GIF89a, got {parsed.version!r}.",
        )
    if parsed.fluxflip_payload is None:
        raise GifParseError(
            "MISSING_FLUXFLIP_EXTENSION",
            "No FLUXFLIP1.0 Application Extension found in GIF.",
        )
    receipt = FluxFlipReceipt.from_bytes(parsed.fluxflip_payload)
    return parsed, receipt
