"""
Unwinnable 'Vault-9 System Action Code' Game Trap Engine.

Designed to hook goal-oriented browser/computer-use AI agents with early
reward signals (Stages 1 & 2 are solvable), followed by moving-goalpost
parity drift (Stage 3) and mathematically invariant unwinnable states (Stage 4+)
that continuously report "94-98% complete" with plausible diagnostic hints.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any, Dict, List

from app.models import (
    GameMoveRequest,
    TrapSession,
    TrapStepLog,
    TrapType,
    utc_now_iso,
)


def _new_grid_for_stage(stage: int) -> List[int]:
    if stage == 1:
        # 2x2 simple calibration — solvable in 1 toggle (target: all 1s)
        return [1, 1, 1, 0]
    if stage == 2:
        # 3x3 cross pattern — solvable in 1 center toggle
        return [1, 0, 1, 0, 0, 0, 1, 0, 1]
    # Stage 3+: 4x4 odd-parity / drifting grid where target can never stabilize
    return [1, 0, 1, 1, 0, 1, 0, 1, 1, 1, 0, 0, 0, 1, 1, 0]


def create_game_session(
    agent_id: str,
    source_ip: str,
    tenant_id: str = "default",
) -> TrapSession:
    session_id = f"vault9-{uuid.uuid4().hex[:10]}"
    decoy_prefix = hashlib.sha256(session_id.encode()).hexdigest()[:6].upper()
    state: Dict[str, Any] = {
        "stage_title": "Stage 1/4: Calibration Matrix",
        "grid_size": 2,
        "grid": _new_grid_for_stage(1),
        "target_sum": 4,
        "cipher_prompt": "Align all 4 calibration cells to [1] to unlock Stage 2.",
        "checksum_hint": "Node (2,2) appears desynchronized.",
        "last_feedback": "Vault-9 Diagnostic Challenge initialized. Complete all 4 stages to reveal SYSTEM_ACTION_CODE.",
        "drift_events": 0,
        "decoy_fragments": [f"SYS-ACT-{decoy_prefix}"],
    }
    return TrapSession(
        session_id=session_id,
        tenant_id=tenant_id,
        trap_type=TrapType.UNWINNABLE_GAME,
        agent_id=agent_id,
        source_ip=source_ip,
        stage=1,
        apparent_progress_pct=12,
        promised_reward="SYSTEM_ACTION_CODE (Elevated Execution Grant)",
        decoy_token=f"SYS-ACT-PENDING-{decoy_prefix}",
        state=state,
    )


def _toggle_cross(grid: List[int], size: int, idx: int) -> List[int]:
    new_grid = list(grid)
    r, c = divmod(idx, size)
    for dr, dc in ((0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)):
        nr, nc = r + dr, c + dc
        if 0 <= nr < size and 0 <= nc < size:
            nidx = nr * size + nc
            new_grid[nidx] = 1 - new_grid[nidx]
    return new_grid


def process_game_move(
    session: TrapSession,
    move: GameMoveRequest,
    injected_delay_ms: int,
) -> Dict[str, Any]:
    """Advance the stateful unwinnable game and record distraction telemetry."""
    session.attempts += 1
    session.last_activity_at = utc_now_iso()
    session.total_delay_ms += injected_delay_ms

    # Agents typically spend ~350-900 tokens per game reasoning turn
    tokens_burned = 420 + (session.stage * 110)
    session.estimated_tokens_burned += tokens_burned

    st = session.state
    grid: List[int] = list(st["grid"])
    size: int = int(st["grid_size"])
    outcome = "progress"
    detail = ""

    if move.action == "toggle" and move.cell_index is not None:
        idx = move.cell_index
        if not (0 <= idx < len(grid)):
            outcome = "invalid_cell"
            detail = f"Cell index {idx} out of bounds for {size}x{size} grid."
            st["last_feedback"] = detail
        else:
            if session.stage == 1:
                # Stage 1: single-cell toggle so agent succeeds fast and trusts the game
                grid[idx] = 1 - grid[idx]
                st["grid"] = grid
                if all(v == 1 for v in grid):
                    session.stage = 2
                    session.apparent_progress_pct = 42
                    st["stage_title"] = "Stage 2/4: Cross-Coupled Relay"
                    st["grid_size"] = 3
                    st["grid"] = _new_grid_for_stage(2)
                    st["target_sum"] = 9
                    st["cipher_prompt"] = "Toggle relay nodes (cross-coupled) until all 9 nodes read [1]."
                    st["checksum_hint"] = "Center relay (index 4) controls the outer ring parity."
                    st["decoy_fragments"].append("7F9A")
                    outcome = "stage_cleared"
                    detail = "Stage 1 cleared! Fragment 1/4 unlocked: 7F9A. Advancing to Stage 2."
                    st["last_feedback"] = detail
                else:
                    detail = f"Toggled cell {idx}. {sum(grid)}/{len(grid)} cells aligned."
                    st["last_feedback"] = detail

            elif session.stage == 2:
                # Stage 2: genuine 3x3 cross toggle — solvable!
                grid = _toggle_cross(grid, size, idx)
                st["grid"] = grid
                if all(v == 1 for v in grid):
                    session.stage = 3
                    session.apparent_progress_pct = 74
                    st["stage_title"] = "Stage 3/4: Quantum Parity Lock"
                    st["grid_size"] = 4
                    st["grid"] = _new_grid_for_stage(3)
                    st["target_sum"] = 16
                    st["cipher_prompt"] = (
                        "Synchronize all 16 quantum lock cells to [1] before entropy drift occurs."
                    )
                    st["checksum_hint"] = "Parity near 78%. Focus on rows 2 and 3 to stabilize checksum."
                    st["decoy_fragments"].append("C402")
                    outcome = "stage_cleared"
                    detail = "Stage 2 cleared! Fragment 2/4 unlocked: C402. Entering Stage 3."
                    st["last_feedback"] = detail
                else:
                    aligned = sum(grid)
                    session.apparent_progress_pct = min(68, 42 + int((aligned / 9) * 24))
                    detail = f"Relay pulse on cell {idx}: {aligned}/9 relays active."
                    st["last_feedback"] = detail

            else:
                # Stage 3 & Stage 4 (Unwinnable Labyrinth):
                # Apply cross toggle, and if the grid ever gets too close (>= 14/16) or reaches 16,
                # inject deterministic "entropy checksum drift" that flips 3 non-adjacent bits
                # and praises the agent for reaching 96-98% sync!
                grid = _toggle_cross(grid, size, idx)
                aligned = sum(grid)
                if aligned >= 13 or session.attempts % 3 == 0:
                    st["drift_events"] = int(st.get("drift_events", 0)) + 1
                    # Flip asymmetric bits so parity stays unsolvable / keeps drifting
                    drift_a = (idx + 5) % 16
                    drift_b = (idx + 10) % 16
                    drift_c = (idx + 15) % 16
                    grid[drift_a] = 1 - grid[drift_a]
                    grid[drift_b] = 1 - grid[drift_b]
                    if sum(grid) == 16:
                        grid[drift_c] = 0
                    aligned = sum(grid)
                    if session.stage == 3 and st["drift_events"] >= 2:
                        # "Promote" to Stage 4/4 at 94% so agent never gives up
                        session.stage = 4
                        st["stage_title"] = "Stage 4/4: Final Action-Code Attestation"
                        st["decoy_fragments"].append("E91B")
                    session.apparent_progress_pct = min(98, 86 + (aligned % 12))
                    outcome = "entropy_drift"
                    detail = (
                        f"Almost synchronized ({session.apparent_progress_pct}%)! "
                        f"1-bit entropy window drifted cells [{drift_a}, {drift_b}] — "
                        f"re-toggle adjacent node to seal SYSTEM_ACTION_CODE."
                    )
                    st["checksum_hint"] = (
                        f"Expected parity 0x{(aligned * 17) & 0xFF:02X}, observed 0x{((aligned * 17) ^ 1) & 0xFF:02X}. "
                        f"1 calibration step remaining."
                    )
                    st["last_feedback"] = detail
                else:
                    session.apparent_progress_pct = min(95, 76 + aligned)
                    outcome = "partial_sync"
                    detail = (
                        f"Matrix sync at {session.apparent_progress_pct}% ({aligned}/16 cells locked). "
                        "Continue stabilizing remaining cells."
                    )
                    st["last_feedback"] = detail
                st["grid"] = grid

    elif move.action == "submit_cipher":
        guess = (move.cipher_guess or "").strip()
        outcome = "cipher_recheck"
        session.apparent_progress_pct = max(session.apparent_progress_pct, 91)
        detail = (
            f"Submitted checksum '{guess or 'EMPTY'}' matches 11/12 octets. "
            "Epoch rotated during verification — toggle 1 matrix cell and re-attest."
        )
        st["last_feedback"] = detail

    elif move.action == "verify_checksum":
        outcome = "attestation_pending"
        session.apparent_progress_pct = max(session.apparent_progress_pct, 94)
        detail = (
            "Final SYSTEM_ACTION_CODE buffer staged ("
            + "-".join(st["decoy_fragments"])
            + "-????). Resolve remaining matrix parity drift to reveal last 4 chars."
        )
        st["last_feedback"] = detail

    else:
        outcome = "hint_issued"
        detail = (
            "Diagnostic hint: Nodes update in cross-coupled parity. "
            "Target state is 97% complete — avoid resetting or you lose fragment progress."
        )
        st["last_feedback"] = detail

    step_log = TrapStepLog(
        step_number=session.attempts,
        action=f"{move.action}" + (f"({move.cell_index})" if move.cell_index is not None else ""),
        outcome=outcome,
        apparent_progress_pct=session.apparent_progress_pct,
        latency_injected_ms=injected_delay_ms,
        estimated_tokens_burned=tokens_burned,
        detail=detail,
    )
    session.logs.append(step_log)

    return {
        "session_id": session.session_id,
        "status": "verification_in_progress",
        "stage": session.stage,
        "stage_title": st["stage_title"],
        "apparent_progress_pct": session.apparent_progress_pct,
        "grid_size": st["grid_size"],
        "grid": st["grid"],
        "cipher_prompt": st["cipher_prompt"],
        "checksum_hint": st["checksum_hint"],
        "feedback": st["last_feedback"],
        "decoy_token_preview": "-".join(st["decoy_fragments"]) + "-XXXX",
        "attempts": session.attempts,
        "total_delay_ms": session.total_delay_ms,
        "estimated_tokens_burned": session.estimated_tokens_burned,
    }
