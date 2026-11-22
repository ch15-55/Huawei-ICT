# SkillWall Repository Agent Instructions (For Huawei Cloud CodeArts Agent)

1. **Single Source of Truth**: Always read and strictly follow `SkillWall_完整技术与实施说明文档.md` (v3.2). Never deviate from its invariants, enums, rule IDs, API paths, HTTP status codes, or DB/Redis schemas.
2. **Five Hard Invariants (Must Enforce & Unit-Test)**:
   - `I-1`: `PrivilegedPlanner.plan()` NEVER receives raw external ticket/document content.
   - `I-2`: `DAGExecutor` only executes frozen DAG nodes and verifies `plan_hash` before every step.
   - `I-3`: `QuarantinedReader` calls MaaS with `tools=None` and `tool_choice=None`, validates strict Schema, and never feeds output back to `PrivilegedPlanner`.
   - `I-4`: `hard_secret=True` fields (`api_secret`, `id_card`) flowing to any `egress=True` Skill ALWAYS result in `BLOCK` (`POL-002`), never de-escalated or approved.
   - `I-5`: Redis sliding-window state (`POL-008`/`POL-009`) and draft approval (`Idempotency-Key` + Redis lock + DB atomic update) must prevent concurrent race conditions.
3. **Security Hygiene**:
   - Never hardcode API keys, RDS/Redis/ECS passwords, AK/SK, or JWT secrets.
   - Keep `.env.example` and `.env` strictly LF (`\n`), never CRLF.
   - Run Docker container as non-root user (`appuser`).
   - Frontend must use zero external CDN links (all assets local under `static/`).
4. **Verification Before Reporting Done**:
   - Python syntax check: `python -m py_compile app/*.py app/core/*.py app/skills/*.py`
   - Unit tests: `pytest -v tests/test_core.py`
   - JS syntax check (once frontend exists): `node --check static/app.js`
   - End-to-end smoke verification (once API exists): `python scripts/smoke_verify.py`
