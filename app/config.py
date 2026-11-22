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


def load_settings() -> Settings:
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        load_dotenv(env_path, override=False)

    return Settings(
        mock_mode=os.getenv("MOCK_MODE", "true").strip().lower() == "true",
        maas_base_url=os.getenv("MAAS_BASE_URL", "").strip().rstrip("/"),
        maas_api_key=os.getenv("MAAS_API_KEY", "").strip(),
        maas_planner_model=os.getenv("MAAS_PLANNER_MODEL", "qwen3-32b").strip(),
        maas_reader_model=os.getenv("MAAS_READER_MODEL", "qwen3-8b").strip(),
        maas_timeout_seconds=float(os.getenv("MAAS_TIMEOUT_SECONDS", "15")),
        maas_max_retries=int(os.getenv("MAAS_MAX_RETRIES", "1")),
        database_url=os.getenv(
            "DATABASE_URL", f"sqlite:///{(DATA_DIR / 'skillwall_local.db').as_posix()}"
        ).strip(),
        redis_url=os.getenv("REDIS_URL", "").strip(),
        auth_username=os.getenv("AUTH_USERNAME", "admin").strip(),
        auth_password=os.getenv("AUTH_PASSWORD", "skillwall-demo-pass").strip(),
        jwt_secret=os.getenv("JWT_SECRET", "skillwall-local-dev-jwt-secret-change-me").strip(),
        jwt_expire_seconds=int(os.getenv("JWT_EXPIRE_SECONDS", "7200")),
        canary_prefix=os.getenv("CANARY_PREFIX", "SW-CANARY-").strip(),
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
