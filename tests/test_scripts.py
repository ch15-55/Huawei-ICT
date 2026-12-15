"""Regression tests for scripts/gen_env.py security properties.

Locks down: LF-only rendering, dotenv quoting of special chars, placeholder
rejection, mock-mode flag, strong random JWT, and terraform output unwrapping.
"""
from __future__ import annotations

import argparse

import pytest

from scripts.gen_env import (
    build_env,
    check_placeholders,
    dotenv_value,
    load_tf_outputs,
    render,
)
from scripts.smoke_verify import benchmark_refresh_required


def test_smoke_refreshes_non_core48_report_even_when_mode_matches() -> None:
    all72 = {"mode": "mock", "total_cases": 72, "total_details": 288, "dataset": {"name": "all"}}
    core48 = {"mode": "mock", "total_cases": 48, "total_details": 192, "dataset": {"name": "core48"}}
    assert benchmark_refresh_required(200, all72, "mock") is True
    assert benchmark_refresh_required(200, core48, "mock") is False
    assert benchmark_refresh_required(200, core48, "live") is True
    assert benchmark_refresh_required(404, None, "mock") is True
    assert benchmark_refresh_required(200, all72, "none") is False


def test_dotenv_value_quotes_special_chars() -> None:
    assert dotenv_value("plain") == "plain"
    assert dotenv_value("has space") == '"has space"'
    assert dotenv_value("hash#tag") == '"hash#tag"'
    assert dotenv_value('has"quote') == '"has\\"quote"'


def test_check_placeholders_rejects_placeholder() -> None:
    with pytest.raises(SystemExit):
        check_placeholders({"MAAS_API_KEY": "REPLACE_WITH_REAL"})


def test_check_placeholders_accepts_real_values() -> None:
    check_placeholders({"MAAS_API_KEY": "real-key", "MAAS_BASE_URL": "https://maas.cn/v1"})


def _args(mock: bool) -> argparse.Namespace:
    return argparse.Namespace(
        mock=mock,
        maas_base_url="",
        maas_api_key="",
        maas_planner_model="",
        maas_reader_model="",
        public_base_url="",
    )


def _values() -> dict:
    return {
        "rds_host": "10.0.0.1",
        "rds_password": "p@ss",
        "redis_host": "10.0.0.2",
        "redis_password": "rp",
        "auth_username": "admin",
        "auth_password": "ap",
    }


def test_build_env_mock_mode_sets_mock_and_generates_jwt() -> None:
    env = build_env(_args(mock=True), _values())
    assert env["MOCK_MODE"] == "true"
    assert len(env["JWT_SECRET"]) == 64  # secrets.token_hex(32)


def test_build_env_real_mode_requires_maas() -> None:
    with pytest.raises(SystemExit):
        build_env(_args(mock=False), _values())  # no MaaS creds in env -> must abort


def test_render_is_lf_only_and_terminated() -> None:
    out = render({"A": "1", "B": "2"})
    assert "\r" not in out
    assert out.endswith("\n")
    assert "A=1" in out and "B=2" in out


def test_load_tf_outputs_unwraps_sensitive_value(tmp_path) -> None:
    path = tmp_path / "out.json"
    path.write_text('{"rds_host": {"sensitive": true, "value": "1.2.3.4"}, "plain": "x"}', encoding="utf-8")
    values = load_tf_outputs(path)
    assert values["rds_host"] == "1.2.3.4"
    assert values["plain"] == "x"
