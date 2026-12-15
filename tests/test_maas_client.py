"""MaaS client robustness & credential-redaction tests (contract drift defense).

Simulates upstream contract drift (noisy/invalid/empty JSON), retry exhaustion,
retry-then-success, and verifies error excerpts never leak credentials.
"""
from __future__ import annotations

import httpx
import pytest

from app.llm_client import (
    MaaSClient,
    MaaSClientError,
    MaaSResponseError,
    extract_json_safely,
)


def _client(handler, **kwargs) -> MaaSClient:
    return MaaSClient(
        base_url="http://maas.test/v1",
        api_key="sk-secret-key-123",
        mock_mode=False,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
        **kwargs,
    )


# --- extract_json_safely: contract drift on the upstream text ---

def test_extract_clean_json() -> None:
    assert extract_json_safely('{"a": 1}') == {"a": 1}


def test_extract_json_surrounded_by_noise() -> None:
    assert extract_json_safely('preface {"a": 1} trailing') == {"a": 1}


def test_extract_json_from_markdown_fence() -> None:
    text = '```json\n{"plan_id": "p", "nodes": []}\n```'
    assert extract_json_safely(text)["plan_id"] == "p"


def test_extract_invalid_json_raises() -> None:
    with pytest.raises(MaaSResponseError):
        extract_json_safely("this is not json at all")


def test_extract_empty_raises() -> None:
    with pytest.raises(MaaSResponseError):
        extract_json_safely("   ")


def test_extract_oversized_raises() -> None:
    with pytest.raises(MaaSResponseError):
        extract_json_safely("{" + " " * 1_000_001)


# --- retry behaviour on transport/upstream errors ---

def test_retry_exhausted_raises_maas_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="upstream down")

    client = _client(handler, max_retries=0)  # no retries -> immediate failure
    with pytest.raises(MaaSClientError):
        client.complete_raw([{"role": "user", "content": "hi"}], task="plan")


def test_retry_then_success_recovers() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200, json={"choices": [{"message": {"content": "{}"}}], "usage": {}})

    client = _client(handler, max_retries=2)
    data = client.complete_raw([{"role": "user", "content": "hi"}], task="plan")
    assert calls["n"] == 2  # first 429 retried, second succeeded
    assert "choices" in data


def test_mock_mode_never_touches_http() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("mock mode must not perform HTTP")

    client = MaaSClient(
        mock_mode=True,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    data = client.complete_raw(
        [{"role": "user", "content": '{"ticket_id": "TK-1001", "user_prompt": "处理工单"}'}],
        task="plan",
    )
    assert "choices" in data  # answered by the local mock, no HTTP


# --- credential redaction in error excerpts ---

def test_response_excerpt_redacts_credentials() -> None:
    client = _client(lambda request: httpx.Response(500))
    response = httpx.Response(
        500,
        text="boom sk-secret-key-123 Bearer abcdefghijklmn id=11010519491231002X",
    )
    excerpt = client._response_excerpt(response)
    assert "sk-secret-key-123" not in excerpt
    assert "11010519491231002X" not in excerpt
    assert "abcdefghijklmn" not in excerpt  # bearer token body
    assert "REDACTED" in excerpt
