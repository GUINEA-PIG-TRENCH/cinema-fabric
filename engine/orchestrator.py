#!/usr/bin/env python3
"""CINEMA-FABRIC Sprint 1 Orchestrator CLI (stdlib-only, fail-closed)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from checkpoint import create_checkpoint, verify_checkpoint
from continuity import validate_episode_dir
from state_machine import EpisodeStateMachine


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CINEMA-FABRIC episode validator & checkpointer")
    parser.add_argument("command", choices=["validate", "checkpoint", "verify"])
    parser.add_argument("episode_dir", type=Path)
    args = parser.parse_args(argv)

    ep_dir = args.episode_dir.resolve()
    ok, errors, summary = validate_episode_dir(ep_dir)
    if not ok:
        print(json.dumps({"status": "FAIL", "errors": errors}, indent=2))
        return 1

    if args.command == "validate":
        print(json.dumps({"status": "PASS", "summary": summary}, indent=2))
        return 0

    if args.command == "checkpoint":
        sm = EpisodeStateMachine(episode_id=str(summary["episode_id"]))
        sm.transition("SCRIPT_LOCKED", "story.json schema validated")
        sm.transition("SHOTS_PLANNED", "shots.json and timeline.json continuity verified")
        record = create_checkpoint(ep_dir, state=sm.state)
        print(json.dumps({"status": "PASS", "state": sm.state, "checkpoint_sha256": record["checkpoint_sha256"]}, indent=2))
        return 0

    cp_ok, cp_msg = verify_checkpoint(ep_dir)
    print(json.dumps({"status": "PASS" if cp_ok else "FAIL", "message": cp_msg}, indent=2))
    return 0 if cp_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
