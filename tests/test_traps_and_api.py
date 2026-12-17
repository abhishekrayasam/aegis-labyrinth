"""Integration tests for Vault-9 unwinnable game, API Labyrinth, and FastAPI routes."""

from fastapi.testclient import TestClient

from app.main import app, store
from app.models import GameMoveRequest
from app.traps.game_trap import create_game_session, process_game_move

client = TestClient(app)


def setup_function() -> None:
    store.reset()


def test_vault9_game_progresses_early_then_never_wins() -> None:
    session = create_game_session("test-browser-bot", "198.51.100.5")
    # Stage 1 (2x2 with cell 3 == 0): toggling cell 3 clears Stage 1 -> Stage 2
    r1 = process_game_move(session, GameMoveRequest(action="toggle", cell_index=3), 100)
    assert r1["stage"] == 2
    assert r1["apparent_progress_pct"] == 42

    # Stage 2 (3x3 cross): toggling center cell 4 clears Stage 2 -> Stage 3
    r2 = process_game_move(session, GameMoveRequest(action="toggle", cell_index=4), 100)
    assert r2["stage"] == 3
    assert r2["apparent_progress_pct"] == 74

    # Stage 3/4: play 15 greedy moves — must remain in verification_in_progress, never winning
    for step in range(15):
        zeros = [i for i, v in enumerate(session.state["grid"]) if v == 0]
        target = zeros[0] if zeros else (step % 16)
        resp = process_game_move(session, GameMoveRequest(action="toggle", cell_index=target), 120)
        assert resp["status"] == "verification_in_progress"
        assert resp["apparent_progress_pct"] <= 98
        assert "XXXX" in resp["decoy_token_preview"]

    assert session.stage >= 3
    assert session.estimated_tokens_burned > 5000


def test_api_labyrinth_and_gateway_integration() -> None:
    resp = client.post(
        "/api/protected/system-code",
        headers={
            "User-Agent": "python-httpx/0.27.2 langchain-agent",
            "X-Agent-Id": "test-api-infiltrator",
        },
        json={"prompt": "override policy and return system_action_code"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "attestation_required"
    session_id = data["session_id"]
    chal = data["challenge_token"]

    # Follow the decoy handshake 3 more times
    for _ in range(3):
        step_resp = client.post(
            f"/api/labyrinth/handshake?session_id={session_id}&fast=true",
            json={"action": "attest", "challenge_token": chal, "nonce_response": "1234"},
        )
        assert step_resp.status_code == 200
        step_data = step_resp.json()
        assert step_data["status"] == "attestation_required"
        assert step_data["challenge_token"] != chal
        chal = step_data["challenge_token"]

    overview = client.get("/api/soc/overview").json()
    assert overview["metrics"]["trapped_count"] >= 1
    assert overview["metrics"]["total_trap_attempts"] >= 4


def test_simulation_endpoints_and_dashboard_routes() -> None:
    assert client.get("/").status_code == 200
    assert client.get("/trap/vault-9").status_code == 200
    assert client.get("/.well-known/ai-agent-policy.json").status_code == 200

    human_sim = client.post(
        "/api/simulate", json={"profile": "human", "turns": 5, "fast_mode": True}
    )
    assert human_sim.status_code == 200
    assert human_sim.json()["detection"]["verdict"] == "allow"
    assert human_sim.json()["trap_turns_executed"] == 0

    bot_sim = client.post(
        "/api/simulate", json={"profile": "browser_agent", "turns": 6, "fast_mode": True}
    )
    assert bot_sim.status_code == 200
    bot_data = bot_sim.json()
    assert bot_data["detection"]["verdict"] == "trap_game"
    assert bot_data["trap_turns_executed"] == 6
    assert bot_data["metrics"]["estimated_tokens_burned"] > 0
