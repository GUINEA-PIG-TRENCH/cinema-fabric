#!/usr/bin/env python3
"""
Standalone FLUXFLIP1.0 CLI for third-party verification, inspection, and artifact building.

Usage:
  python fluxflip_cli.py verify artifact.gif [--json]
  python fluxflip_cli.py inspect artifact.gif [--json]
  python fluxflip_cli.py build out.gif [--kernel ep001.q32.geometry] [--width 128] [--height 128] [--frames 16] [--period 16]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

# Ensure sibling modules resolve cleanly regardless of caller CWD
_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from dcri_merkle_kernel import EP001DcriMerkleDiffKernel
from double_pendulum_kernel import EP001DoublePendulumChaosKernel
from fluxflip_format import FluxFlipFormatError
from gif_parser import GifParseError, extract_fluxflip_receipt
from periodic_pendulum_kernel import EP001PeriodicPendulumKernel
from gif_verifier import (
    DEFAULT_KERNEL_REGISTRY,
    EP001FixtureKernel,
    VerificationReport,
    build_fluxflip_artifact,
    detect_container_format,
    verify_artifact,
)
from q32_rasterizer import EP001Q32GeometryKernel
from q32_vs_f32_kernel import EP001Q32VsF32DriftKernel
from webp_container import WebPParseError, extract_webp_receipt


def _report_to_dict(report: VerificationReport, artifact: str) -> Dict[str, Any]:
    return {
        "verifier": "verifier_a_python",
        "artifact": artifact,
        "passed": report.passed,
        "outcomes": {
            "state_validity": report.state_validity,
            "receipt_validity": report.receipt_validity,
            "artifact_validity": report.artifact_validity,
            "reproducibility": report.reproducibility,
        },
        "kernel_id": report.kernel_id,
        "kernel_version": report.kernel_version,
        "frame_count": report.frame_count,
        "layers_checked": ["CONTAINER", "RECEIPT", "EXECUTION", "PROVENANCE", "VISUAL", "LOOP_CLOSURE"],
        "failure_count": len(report.failures),
        "failures": [
            {
                "layer": f.layer,
                "code": f.code,
                "frame_index": f.frame_index,
                "detail": f.detail,
            }
            for f in report.failures
        ],
    }


def _cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.artifact)
    if not target.is_file():
        msg = f"Artifact not found: {target}"
        if args.json:
            print(json.dumps({"artifact": str(target), "passed": False, "error": msg}, indent=2))
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 2

    raw_bytes = target.read_bytes()
    report = verify_artifact(raw_bytes)
    if args.json:
        out = _report_to_dict(report, str(target))
        out["container_format"] = detect_container_format(raw_bytes)
        print(json.dumps(out, indent=2))
    else:
        print(report.summary())
    return 0 if report.passed else 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    target = Path(args.artifact)
    if not target.is_file():
        msg = f"Artifact not found: {target}"
        if args.json:
            print(json.dumps({"artifact": str(target), "ok": False, "error": msg}, indent=2))
        else:
            print(f"ERROR: {msg}", file=sys.stderr)
        return 2

    raw_bytes = target.read_bytes()
    container = detect_container_format(raw_bytes)
    try:
        if container == "webp":
            _, receipt = extract_webp_receipt(raw_bytes)
            container_version = "WEBP-RIFF"
        else:
            parsed, receipt = extract_fluxflip_receipt(raw_bytes)
            container_version = parsed.version.decode("ascii")
    except (GifParseError, WebPParseError, FluxFlipFormatError) as exc:
        if args.json:
            print(json.dumps({"artifact": str(target), "ok": False, "code": exc.code, "error": exc.message}, indent=2))
        else:
            print(f"FAIL [{exc.code}] {exc.message}", file=sys.stderr)
        return 1

    payload = {
        "artifact": str(target),
        "ok": True,
        "container_format": container,
        "container_version": container_version,
        "artifact_bytes": len(raw_bytes),
        "width": receipt.width,
        "height": receipt.height,
        "frame_count": receipt.frame_count,
        "format_version": receipt.format_version,
        "serialization_version": receipt.serialization_version,
        "hash_alg_id": receipt.hash_alg_id,
        "loop_closure_asserted": receipt.loop_closure_asserted,
        "kernel_id": receipt.kernel_id,
        "kernel_version": receipt.kernel_version,
        "arithmetic_spec": receipt.arithmetic_spec,
        "initial_params_hex": receipt.initial_params.hex(),
        "genesis_hash": receipt.genesis_hash.hex(),
        "receipt_digest": receipt.receipt_digest.hex(),
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for k, v in payload.items():
            print(f"{k}: {v}")
    return 0


def _resolve_kernel(kernel_id: str) -> object:
    by_id = {
        EP001FixtureKernel.kernel_id: EP001FixtureKernel(),
        EP001Q32GeometryKernel.kernel_id: EP001Q32GeometryKernel(),
        EP001Q32VsF32DriftKernel.kernel_id: EP001Q32VsF32DriftKernel(),
        EP001DcriMerkleDiffKernel.kernel_id: EP001DcriMerkleDiffKernel(),
        EP001DoublePendulumChaosKernel.kernel_id: EP001DoublePendulumChaosKernel(),
        EP001PeriodicPendulumKernel.kernel_id: EP001PeriodicPendulumKernel(),
    }
    if kernel_id in by_id:
        return by_id[kernel_id]
    for (kid, _), kobj in DEFAULT_KERNEL_REGISTRY.items():
        if kid == kernel_id:
            return kobj
    raise ValueError(f"Unknown kernel_id {kernel_id!r}. Available: {sorted(by_id.keys())}")


def _cmd_build(args: argparse.Namespace) -> int:
    try:
        kernel = _resolve_kernel(args.kernel)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fmt = args.format or ("webp" if out_path.suffix.lower() == ".webp" else "gif")

    artifact_bytes = build_fluxflip_artifact(
        fmt=fmt,
        width=args.width,
        height=args.height,
        frame_count=args.frames,
        seed=args.seed,
        period=args.period,
        radius_px=args.radius,
        loop_closure_asserted=not args.no_loop_closure,
        kernel=kernel,
    )
    out_path.write_bytes(artifact_bytes)

    if args.emit_receipt:
        if fmt == "webp":
            _, rcpt = extract_webp_receipt(artifact_bytes)
        else:
            _, rcpt = extract_fluxflip_receipt(artifact_bytes)
        receipt_path = Path(args.emit_receipt)
        receipt_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_json = {
            "format": "FLUXFLIP1.0",
            "container_format": fmt,
            "artifact_name": out_path.name,
            "width": rcpt.width,
            "height": rcpt.height,
            "frame_count": rcpt.frame_count,
            "loop_closure_asserted": rcpt.loop_closure_asserted,
            "kernel_id": rcpt.kernel_id,
            "kernel_version": rcpt.kernel_version,
            "arithmetic_spec": rcpt.arithmetic_spec,
            "initial_params_hex": rcpt.initial_params.hex(),
            "genesis_hash": rcpt.genesis_hash.hex(),
            "receipt_digest": rcpt.receipt_digest.hex(),
            "frames": [
                {
                    "frame_index": fr.frame_index,
                    "state_hash": fr.state_hash.hex(),
                    "provenance_hash": fr.provenance_hash.hex(),
                    "pixel_hash": fr.pixel_hash.hex(),
                }
                for fr in rcpt.frames
            ],
        }
        receipt_path.write_text(json.dumps(receipt_json, indent=2) + "\n", encoding="utf-8")

    report = verify_artifact(artifact_bytes)
    if args.json:
        out = _report_to_dict(report, str(out_path))
        out["container_format"] = fmt
        out["bytes_written"] = len(artifact_bytes)
        print(json.dumps(out, indent=2))
    else:
        print(f"Wrote {out_path} ({len(artifact_bytes)} bytes, format={fmt})")
        print(report.summary())
    return 0 if report.passed else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fluxflip",
        description="FLUXFLIP1.0 self-verifying GIF89a CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Fail-closed 3-layer verification of a FLUXFLIP1.0 GIF.")
    p_verify.add_argument("artifact", help="Path to .gif file")
    p_verify.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    p_verify.set_defaults(func=_cmd_verify)

    p_inspect = sub.add_parser("inspect", help="Inspect FLUXFLIP1.0 header and receipt metadata.")
    p_inspect.add_argument("artifact", help="Path to .gif file")
    p_inspect.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_build = sub.add_parser("build", help="Build and self-verify a deterministic FLUXFLIP1.0 GIF.")
    p_build.add_argument("output", help="Output .gif path")
    p_build.add_argument(
        "--format",
        choices=("gif", "webp"),
        default="",
        help="Container format ('gif' or 'webp'; defaults from output extension)",
    )
    p_build.add_argument(
        "--kernel",
        default=EP001Q32GeometryKernel.kernel_id,
        help="Kernel ID (default: ep001.q32.geometry)",
    )
    p_build.add_argument("--width", type=int, default=128)
    p_build.add_argument("--height", type=int, default=128)
    p_build.add_argument("--frames", type=int, default=16)
    p_build.add_argument("--period", type=int, default=16)
    p_build.add_argument("--seed", type=int, default=7)
    p_build.add_argument("--radius", type=int, default=38)
    p_build.add_argument("--no-loop-closure", action="store_true")
    p_build.add_argument("--emit-receipt", default="", help="Optional path to write standalone JSON execution receipt")
    p_build.add_argument("--json", action="store_true")
    p_build.set_defaults(func=_cmd_build)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
