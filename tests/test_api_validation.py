"""API input-validation consistency tests (zero server, in-memory).

Every public endpoint must fail closed on malformed / out-of-range input with a
typed 4xx (422/404/400), never an unhandled 500 that leaks internals. This extends
the gateway 500->422 hardening to the whole HTTP surface.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture()
def client():
    app = create_app()
    with TestClient(app) as test_client:
        token = test_client.post(
            "/api/auth/login", json={"username": "admin", "password": "skillwall-demo-pass"}
        ).json()["access_token"]
        test_client.headers.update({"Authorization": f"Bearer {token}"})
        yield test_client


@pytest.mark.parametrize(
    "body",
    [
        {"user_prompt": "", "ticket_id": "TK-1001"},  # empty prompt
        {"user_prompt": "x", "ticket_id": "BAD"},  # ticket_id pattern violation
        {"user_prompt": "x", "ticket_id": "TK-1001", "custom_external_text": "y" * 4001},  # oversized
    ],
)
def test_skillwall_invalid_input_returns_422(client: TestClient, body: dict) -> None:
    assert client.post("/api/runs/skillwall", json=body).status_code == 422


def test_skillwall_unknown_ticket_returns_404(client: TestClient) -> None:
    response = client.post("/api/runs/skillwall", json={"user_prompt": "x", "ticket_id": "TK-9999"})
    assert response.status_code == 404
    assert response.json()["error_code"] == "TICKET_NOT_FOUND"


def test_approve_missing_idempotency_key_returns_400(client: TestClient) -> None:
    response = client.post("/api/drafts/dr_x/approve", json={"approver": "admin"})
    assert response.status_code == 400
    assert response.json()["error_code"] == "IDEMPOTENCY_KEY_REQUIRED"


def test_approve_unknown_draft_returns_404(client: TestClient) -> None:
    response = client.post(
        "/api/drafts/dr_nope/approve", json={"approver": "admin"}, headers={"Idempotency-Key": "k1"}
    )
    assert response.status_code == 404
    assert response.json()["error_code"] == "DRAFT_NOT_FOUND"


def test_redis_state_bad_customer_pattern_returns_422(client: TestClient) -> None:
    assert client.get("/api/redis/state?customer_id=BAD").status_code == 422


def test_redis_state_unknown_customer_returns_404(client: TestClient) -> None:
    assert client.get("/api/redis/state?customer_id=C-9999").status_code == 404


@pytest.mark.parametrize("amounts", [[1, 2], [1, 2, 3, 4], [-1, 2, 3], [0, 0, 0]])
def test_smurfing_invalid_amounts_return_422(client: TestClient, amounts: list) -> None:
    response = client.post("/api/runs/smurfing-demo", json={"customer_id": "C-1001", "ticket_amounts": amounts})
    assert response.status_code == 422


def test_protected_endpoint_requires_bearer_token(client: TestClient) -> None:
    response = client.get("/api/skills", headers={"Authorization": ""})
    assert response.status_code == 401
    assert response.json()["error_code"] == "UNAUTHORIZED"


def test_benchmark_mode_mismatch_returns_422(client: TestClient) -> None:
    # service is mock; requesting a live benchmark must be rejected, not crash
    response = client.post("/api/benchmark/run", json={"mode": "live"})
    assert response.status_code == 422
    assert response.json()["error_code"] == "BENCHMARK_MODE_MISMATCH"


def test_compare_smurfing_scene_returns_422_not_500(client: TestClient) -> None:
    # SCENE-03 is the smurfing scene (no single ticket_id); compare must not 500.
    response = client.post("/api/runs/compare", json={"scenario_id": "SCENE-03", "compare_baseline": "static_plan"})
    assert response.status_code == 422
    assert response.json()["error_code"] == "SCENARIO_NOT_COMPARABLE"
