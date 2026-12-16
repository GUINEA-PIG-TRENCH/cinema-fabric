#!/usr/bin/env python3
"""
DCRI Independent Conformance 1.0 — Cross-Verifier & Atomic Artifact Publisher.

Runs standalone Python Verifier A and clean-room Node.js Verifier B against:
  1. Positive 16-frame Merkle/rasterization reconstruction (F00..F15, F15 == F00)
  2. Adversarial rejection proofs (CONTENT_DIGEST_MISMATCH, HASH_PROVIDER_COLLISION_TEST, VERSION_CONFLICT)
  3. Staged GIF89a and WebP artifacts (verified by BOTH verifiers before atomic publication)

Atomic publication invariant:
  Neither GIF nor WebP appears in artifacts/ until BOTH verifiers pass 100%.
  On any failure, diagnostics are preserved in artifacts/_failed_diagnostics/
  and no final artifact is published.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Tuple

CONFORMANCE_DIR = Path(__file__).resolve().parent
DCRI_ROOT = CONFORMANCE_DIR.parent
VERIFIER_A = DCRI_ROOT / "verifier_a_py" / "verify_dcri.py"
VERIFIER_B = DCRI_ROOT / "verifier_b_node" / "verify_dcri.mjs"
EXPECTED_FAILURES_PATH = CONFORMANCE_DIR / "expected_failures.json"
TEST_VECTORS_PATH = CONFORMANCE_DIR / "test_vectors.json"
ARTIFACTS_DIR = DCRI_ROOT / "artifacts"


def _run_json(cmd: List[str]) -> Tuple[int, Dict[str, Any]]:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    if not proc.stdout.strip():
        raise RuntimeError(f"Command {cmd} produced empty stdout; stderr={proc.stderr!r}")
    return proc.returncode, json.loads(proc.stdout)


def run_cross_verification(*, publish_artifacts: bool = True) -> Dict[str, Any]:
    errors: List[str] = []

    rc_a, suite_a = _run_json([sys.executable, str(VERIFIER_A), "run-suite", str(DCRI_ROOT)])
    rc_b, suite_b = _run_json(["node", str(VERIFIER_B), "run-suite", str(DCRI_ROOT)])

    if rc_a != 0 or not suite_a.get("passed"):
        errors.append("Verifier A (Python) failed run-suite.")
    if rc_b != 0 or not suite_b.get("passed"):
        errors.append("Verifier B (Node.js) failed run-suite.")

    # 1. Exact summary & Merkle tree agreement
    if suite_a["summary"] != suite_b["summary"]:
        errors.append("Verifier A and Verifier B disagree on Merkle summary.")
    if suite_a["invariants"] != suite_b["invariants"]:
        errors.append("Verifier A and Verifier B disagree on invariants.")

    # 2. Frame-by-frame agreement across all 16 frames
    if len(suite_a["frames"]) != 16 or len(suite_b["frames"]) != 16:
        errors.append("Expected 16 frames from both verifiers.")
    else:
        for f in range(16):
            if suite_a["frames"][f] != suite_b["frames"][f]:
                errors.append(f"Frame {f} digest mismatch between Verifier A and Verifier B.")

    # 3. Adversarial rejection agreement against expected_failures.json
    expected = json.loads(EXPECTED_FAILURES_PATH.read_text(encoding="utf-8"))["required_rejections"]
    if suite_a["adversarial"] != suite_b["adversarial"]:
        errors.append("Verifier A and Verifier B disagree on adversarial rejection results.")

    by_case = {r["case_id"]: r for r in suite_a["adversarial"]}
    accepted_root = suite_a["summary"]["accepted_root"]
    for exp in expected:
        got = by_case.get(exp["case_id"])
        if got is None:
            errors.append(f"Missing adversarial case {exp['case_id']}.")
            continue
        if not got["rejected"] or got["failure_code"] != exp["expected_failure_code"]:
            errors.append(f"Case {exp['case_id']}: expected {exp['expected_failure_code']}, got {got['failure_code']}.")
        if got["candidate_id"] != exp["candidate_id"]:
            errors.append(f"Case {exp['case_id']}: candidate_id mismatch.")
        if got["simulated_hash_provider"] != exp["simulated_hash_provider"]:
            errors.append(f"Case {exp['case_id']}: simulated_hash_provider mismatch.")
        if got["accepted_root_unchanged"] != accepted_root:
            errors.append(f"Case {exp['case_id']}: accepted_root mutated.")
        if got["baseline_mutated"]:
            errors.append(f"Case {exp['case_id']}: baseline was mutated.")
        if got["artifact_emitted"]:
            errors.append(f"Case {exp['case_id']}: artifact was emitted on failure.")

    # 4. Stage artifacts in temporary directory & verify BOTH GIF and WebP with BOTH verifiers
    artifact_checks: Dict[str, Any] = {}
    staging_tmp = Path(tempfile.mkdtemp(prefix="dcri_stage_"))
    try:
        if not errors:
            rc_st, st_info = _run_json([
                sys.executable, str(VERIFIER_A), "stage-artifacts", str(DCRI_ROOT), str(staging_tmp)
            ])
            if rc_st != 0 or not st_info.get("staged"):
                errors.append("Failed to stage GIF/WebP artifacts.")

        if not errors:
            for fname in ("dcri_merkle_diff.gif", "dcri_merkle_diff.webp"):
                fpath = staging_tmp / fname
                rc_va, rep_va = _run_json([sys.executable, str(VERIFIER_A), "verify-artifact", str(DCRI_ROOT), str(fpath)])
                rc_vb, rep_vb = _run_json(["node", str(VERIFIER_B), "verify-artifact", str(DCRI_ROOT), str(fpath)])
                artifact_checks[fname] = {"verifier_a": rep_va, "verifier_b": rep_vb}
                if rc_va != 0 or not rep_va.get("passed"):
                    errors.append(f"Verifier A rejected staged {fname}.")
                if rc_vb != 0 or not rep_vb.get("passed"):
                    errors.append(f"Verifier B rejected staged {fname}.")

        # 5. Atomic publication (only if 100% passed!)
        published = False
        if not errors and publish_artifacts:
            ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
            for fname in ("dcri_merkle_diff.gif", "dcri_merkle_diff.webp", "manifest.json"):
                src = staging_tmp / fname
                dst = ARTIFACTS_DIR / fname
                tmp_dst = ARTIFACTS_DIR / f".{fname}.tmp"
                shutil.copy2(src, tmp_dst)
                os.replace(tmp_dst, dst)
            published = True

            # Write canonical test_vectors.json
            TEST_VECTORS_PATH.write_text(
                json.dumps({
                    "spec_id": "FLUXFLIP.DCRI.CONFORMANCE",
                    "spec_version": "1.0.0",
                    "verified_by": ["verifier_a_py", "verifier_b_node"],
                    "summary": suite_a["summary"],
                    "invariants": suite_a["invariants"],
                    "frames": suite_a["frames"],
                }, indent=2) + "\n",
                encoding="utf-8",
            )
        elif errors:
            diag_dir = ARTIFACTS_DIR / "_failed_diagnostics"
            diag_dir.mkdir(parents=True, exist_ok=True)
            (diag_dir / "failure_report.json").write_text(
                json.dumps({"errors": errors, "artifact_checks": artifact_checks}, indent=2) + "\n",
                encoding="utf-8",
            )
    finally:
        shutil.rmtree(staging_tmp, ignore_errors=True)

    return {
        "passed": len(errors) == 0,
        "published_atomically": published,
        "errors": errors,
        "summary": suite_a["summary"],
        "invariants": suite_a["invariants"],
        "adversarial_cases_passed": sum(1 for r in suite_a["adversarial"] if r["matches_expected"]),
        "adversarial_cases_total": len(expected),
        "artifact_checks": {
            k: {
                "verifier_a_passed": v["verifier_a"]["passed"],
                "verifier_b_passed": v["verifier_b"]["passed"],
                "f15_equals_f00_pixels": v["verifier_a"]["f15_equals_f00_pixels"] and v["verifier_b"]["f15_equals_f00_pixels"],
            }
            for k, v in artifact_checks.items()
        },
    }


def main() -> int:
    result = run_cross_verification(publish_artifacts=True)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
