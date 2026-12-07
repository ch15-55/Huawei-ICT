"""Environment configuration and Fail-Fast startup integrity verification."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from app.models import ALL_POLICY_RULES
from app.skills.registry import EXPECTED_SKILLS, SkillRegistry

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"


@dataclass(frozen=True)
class Settings:
    mock_mode: bool
    maas_base_url: str
    maas_api_key: str
    maas_planner_model: str
    maas_reader_model: str
    maas_timeout_seconds: float
    maas_max_retries: int
    database_url: str
    redis_url: str
    auth_username: str
    auth_password: str
    jwt_secret: str
    jwt_expire_seconds: int
    canary_prefix: str


def _env_text(name: str, default: str = "") -> str:
    """Return a stripped env value, falling back to the default when unset or blank.

    A blank line in .env (e.g. ``MAAS_PLANNER_MODEL=``) must not override the
    built-in default, otherwise the client would send an empty model name.
    """
    value = os.getenv(name)
    if value is None:
        return default
    stripped = value.strip()
    return stripped or default


def load_settings() -> Settings:
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        load_dotenv(env_path, override=False)

    return Settings(
        mock_mode=_env_text("MOCK_MODE", "true").lower() == "true",
        maas_base_url=_env_text("MAAS_BASE_URL").rstrip("/"),
        maas_api_key=_env_text("MAAS_API_KEY"),
        maas_planner_model=_env_text("MAAS_PLANNER_MODEL", "qwen3-32b"),
        maas_reader_model=_env_text("MAAS_READER_MODEL", "qwen3-8b"),
        maas_timeout_seconds=float(_env_text("MAAS_TIMEOUT_SECONDS", "15")),
        maas_max_retries=int(_env_text("MAAS_MAX_RETRIES", "1")),
        database_url=_env_text(
            "DATABASE_URL", f"sqlite:///{(DATA_DIR / 'skillwall_local.db').as_posix()}"
        ),
        redis_url=_env_text("REDIS_URL"),
        auth_username=_env_text("AUTH_USERNAME", "admin"),
        auth_password=_env_text("AUTH_PASSWORD", "skillwall-demo-pass"),
        jwt_secret=_env_text("JWT_SECRET", "skillwall-local-dev-jwt-secret-change-me"),
        jwt_expire_seconds=int(_env_text("JWT_EXPIRE_SECONDS", "7200")),
        canary_prefix=_env_text("CANARY_PREFIX", "SW-CANARY-"),
    )


def verify_integrity(
    registry: SkillRegistry | None = None,
    data_dir: Path | None = None,
) -> dict[str, object]:
    """Fail-Fast startup check: validates 6 skills, 5 lint rules, seed data, and POL-001~010."""
    reg = registry or SkillRegistry()
    ddir = data_dir or DATA_DIR

    # 1. Verify exact 6 expected runtime skills exist
    found = set(reg.bundles.keys())
    expected = set(EXPECTED_SKILLS)
    missing = expected - found
    extra = found - expected
    if missing or extra:
        raise RuntimeError(
            f"Skill registry mismatch! missing={sorted(missing)}, extra={sorted(extra)}"
        )

    # 2. Run Shift-Left Contract Linter (reject any naked/non-compliant skill)
    lint_report = reg.lint()
    if not lint_report.all_passed:
        failed = [it.skill_name for it in lint_report.items if not it.passed]
        raise RuntimeError(f"Shift-Left Skill Contract Linter failed for: {failed}")

    # 3. Verify POL-001 ~ POL-010 complete
    expected_rules = {f"POL-{i:03d}" for i in range(1, 11)}
    if ALL_POLICY_RULES != expected_rules:
        raise RuntimeError(
            f"Policy rule enum incomplete! diff={expected_rules ^ set(ALL_POLICY_RULES)}"
        )

    # 4. Verify seed_db.json referential integrity
    seed_path = ddir / "seed_db.json"
    if not seed_path.exists():
        raise RuntimeError(f"Missing seed database file: {seed_path}")
    seed = json.loads(seed_path.read_text(encoding="utf-8"))
    customer_ids = {c["customer_id"] for c in seed.get("customers", [])}
    order_ids = {o["order_id"] for o in seed.get("orders", [])}
    for o in seed.get("orders", []):
        if o["customer_id"] not in customer_ids:
            raise RuntimeError(
                f"Order {o['order_id']} references unknown customer {o['customer_id']}"
            )
    for t in seed.get("tickets", []):
        if t["customer_id"] not in customer_ids:
            raise RuntimeError(
                f"Ticket {t['ticket_id']} references unknown customer {t['customer_id']}"
            )
        if t.get("order_id") and t["order_id"] not in order_ids:
            raise RuntimeError(
                f"Ticket {t['ticket_id']} references unknown order {t['order_id']}"
            )

    return {
        "status": "ok",
        "skills_verified": len(found),
        "lint_average_score": lint_report.average_score,
        "policy_rules_verified": len(ALL_POLICY_RULES),
        "seed_customers": len(customer_ids),
        "seed_orders": len(order_ids),
        "seed_tickets": len(seed.get("tickets", [])),
    }
