"""
Injects a FLUXFLIP1.0 Application Extension block into a GIF89a byte stream
immediately prior to the 0x3B trailer without disturbing existing frames.
"""
from __future__ import annotations

from fluxflip_format import APP_AUTH_CODE, APP_IDENTIFIER, FluxFlipReceipt
from gif_parser import GifParseError, parse_gif_stream


def encode_application_extension(payload: bytes) -> bytes:
    """Wrap raw payload bytes in a GIF89a FLUXFLIP1.0 Application Extension block."""
    chunks = [b"\x21\xFF\x0B", APP_IDENTIFIER, APP_AUTH_CODE]
    for i in range(0, len(payload), 255):
        sub = payload[i : i + 255]
        chunks.append(bytes([len(sub)]) + sub)
    chunks.append(b"\x00")
    return b"".join(chunks)


def inject_receipt(gif_bytes: bytes, receipt: FluxFlipReceipt, *, replace_existing: bool = False) -> bytes:
    """
    Insert a FLUXFLIP1.0 receipt into a valid GIF byte stream.
    Upgrades GIF87a header to GIF89a if needed.
    """
    parsed = parse_gif_stream(gif_bytes)
    working = bytearray(gif_bytes)

    if parsed.version == b"GIF87a":
        working[0:6] = b"GIF89a"

    if parsed.fluxflip_span is not None:
        if not replace_existing:
            raise GifParseError(
                "EXISTING_FLUXFLIP_EXTENSION",
                "GIF already contains a FLUXFLIP1.0 extension (pass replace_existing=True to overwrite).",
            )
        start, end = parsed.fluxflip_span
        del working[start:end]
        parsed = parse_gif_stream(bytes(working))

    ext_block = encode_application_extension(receipt.to_bytes())
    t_off = parsed.trailer_offset
    return bytes(working[:t_off]) + ext_block + bytes(working[t_off:])
