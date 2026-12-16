"""SHA-256 Content-Addressed Checkpointing for CINEMA-FABRIC (stdlib-only)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def create_checkpoint(episode_dir: Path, state: str) -> Dict[str, Any]:
    manifests = {}
    for fname in ("story.json", "shots.json", "timeline.json"):
        fp = episode_dir / fname
        if not fp.is_file():
            raise FileNotFoundError(f"Required episode manifest missing: {fp}")
        manifests[fname] = {
            "bytes": fp.stat().st_size,
            "sha256": sha256_file(fp),
        }

    record: Dict[str, Any] = {
        "schema": "cinema-fabric-checkpoint-v1",
        "episode_id": episode_dir.name,
        "state": state,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "manifests": manifests,
    }
    record["checkpoint_sha256"] = hashlib.sha256(canonical_json_bytes(record)).hexdigest()

    out_path = episode_dir / "checkpoint.json"
    out_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return record


def verify_checkpoint(episode_dir: Path) -> Tuple[bool, str]:
    cp_path = episode_dir / "checkpoint.json"
    if not cp_path.is_file():
        return False, f"Missing checkpoint file: {cp_path}"
    data = json.loads(cp_path.read_text(encoding="utf-8"))
    recorded_hash = data.pop("checkpoint_sha256", "")
    recomputed = hashlib.sha256(canonical_json_bytes(data)).hexdigest()
    if recorded_hash != recomputed:
        return False, f"Checkpoint seal mismatch: expected {recorded_hash}, got {recomputed}"

    for fname, meta in data.get("manifests", {}).items():
        fp = episode_dir / fname
        if not fp.is_file():
            return False, f"Manifest missing during checkpoint verification: {fname}"
        actual = sha256_file(fp)
        if actual != meta.get("sha256"):
            return False, f"Manifest tamper detected in {fname}: expected {meta.get('sha256')}, got {actual}"

    return True, f"Verified checkpoint {recorded_hash[:16]} for {data.get('episode_id')} ({len(data.get('manifests', {}))} manifests)"
