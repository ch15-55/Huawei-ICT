"""Zero-server local launcher for SkillWall.

Forces local-only backends regardless of what ``.env`` contains, then serves the
FastAPI app with uvicorn:

- DATABASE_URL -> local SQLite file (no Huawei Cloud RDS PostgreSQL)
- REDIS_URL    -> empty -> InMemoryRedisStore (no Huawei Cloud DCS Redis)
- MOCK_MODE    -> true   -> MaaSClient mock (no ModelArts Studio calls)

Usage:
    python scripts/dev_local.py            # serve on http://127.0.0.1:8000
    PORT=8080 python scripts/dev_local.py  # custom port
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# These assignments MUST run before app.config.load_settings() is imported.
# load_dotenv(override=False) only fills variables that are still unset, so
# setting them explicitly guarantees a pure local, zero-server run even if .env
# points at an unreachable Huawei Cloud RDS / DCS Redis instance.
os.environ["MOCK_MODE"] = "true"
os.environ["DATABASE_URL"] = (
    f"sqlite:///{(PROJECT_ROOT / 'data' / 'skillwall_local.db').as_posix()}"
)
os.environ["REDIS_URL"] = ""
os.environ.setdefault("SKILLWALL_PUBLIC_BASE_URL", "http://127.0.0.1:8000")

# Make ``import app.*`` work regardless of the caller's working directory.
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def main() -> None:
    import uvicorn

    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    print("[dev_local] Zero-server mode: SQLite + InMemoryRedis + Mock MaaS")
    print(f"[dev_local] Serving http://{host}:{port}  (Ctrl+C to stop)")
    uvicorn.run("app.main:app", host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
