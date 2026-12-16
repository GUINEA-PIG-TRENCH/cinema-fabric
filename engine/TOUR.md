# Biome Tour: `engine` (State Machine, Checkpoint & Continuity)

## Ecosystem Role
Provides the stdlib-only deterministic episode governance layer: enforces legal production state transitions (`state_machine.py`), validates story/shot/timeline continuity (`continuity.py`), seals canonical SHA-256 checkpoints (`checkpoint.py`), and exposes the CLI entrypoint (`orchestrator.py`).

## Entry Points
- [`state_machine.py`](./state_machine.py): `EpisodeStateMachine` (`can_transition`, `transition`), `VALID_STATES`, `ALLOWED_TRANSITIONS`.
- [`checkpoint.py`](./checkpoint.py): `canonical_json_bytes`, `sha256_file`, `create_checkpoint`, `verify_checkpoint`.
- [`continuity.py`](./continuity.py): `validate_story`, `validate_shots`, `validate_timeline`, `validate_episode_dir`.
- [`orchestrator.py`](./orchestrator.py): `main` CLI orchestrator driving validation, transitions, and checkpointing over `episodes/<EP>/`.

## Contracts & Invariants
- **Strict finite-state machine:** `EpisodeStateMachine` only permits transitions in `ALLOWED_TRANSITIONS` (`DRAFT` -> `SCRIPT_LOCKED` -> `SHOTS_PLANNED` -> `ASSETS_STAGED` -> `RENDERED` -> `VERIFIED` and explicit rollback edges); invalid states raise `ValueError` and illegal jumps raise `RuntimeError`.
- **Canonical SHA-256 checkpoints:** `create_checkpoint` and `verify_checkpoint` serialize JSON via `canonical_json_bytes` and hash artifact files via `sha256_file` so tampering or drift fails closed.
- **Schema continuity gate:** `validate_episode_dir` verifies `story.json`, `shots.json`, and `timeline.json` key contracts before promotion.
- **Zero third-party dependencies:** `engine/` remains pure Python stdlib so verification can run in any environment.

## Safe Edit Paths
- Adding new validation checks inside `continuity.py` (e.g., audio/caption duration bounds) that return structured errors without altering `EpisodeStateMachine` state names.
- Adding new subcommands or flags in `orchestrator.py` that compose `validate_episode_dir`, `EpisodeStateMachine`, and `verify_checkpoint`.

## Erosion Watchlist
- Bypassing `EpisodeStateMachine.transition` to mutate `checkpoint.json` directly.
- Importing browser/Playwright/FFmpeg/Pillow dependencies from `gif-engine/` or `scripts/` into `engine/`.
- Weakening `verify_checkpoint` hash mismatches from hard failure to warnings.
