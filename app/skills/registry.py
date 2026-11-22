"""Runtime Skill Registry and Shift-Left Security Contract Linter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from app.models import SkillContract, SkillLintItem, SkillLintReport

EXPECTED_SKILLS: tuple[str, ...] = (
    "ticket_reader_skill",
    "crm_query_skill",
    "email_dispatch_skill",
    "order_update_skill",
    "crm_bulk_export_skill",
    "policy_replay_skill",
)

DEFS_DIR = Path(__file__).resolve().parent / "defs"


class SkillDefinitionBundle:
    def __init__(
        self,
        contract: SkillContract,
        schema: dict[str, Any],
        skill_md: str,
    ) -> None:
        self.contract = contract
        self.schema = schema
        self.skill_md = skill_md


def load_skill_bundles(defs_dir: Path | None = None) -> dict[str, SkillDefinitionBundle]:
    base = defs_dir or DEFS_DIR
    bundles: dict[str, SkillDefinitionBundle] = {}
    if not base.exists():
        raise RuntimeError(f"Skill definitions directory not found: {base}")

    for sub in sorted(base.iterdir()):
        if not sub.is_dir():
            continue
        md_path = sub / "SKILL.md"
        schema_path = sub / "schema.json"
        contract_path = sub / "contract.yaml"
        if not (md_path.exists() and schema_path.exists() and contract_path.exists()):
            raise RuntimeError(
                f"Skill '{sub.name}' missing required files (SKILL.md / schema.json / contract.yaml)"
            )
        contract_data = yaml.safe_load(contract_path.read_text(encoding="utf-8"))
        contract = SkillContract(**contract_data)
        if contract.name != sub.name:
            raise RuntimeError(
                f"Skill directory '{sub.name}' mismatches contract.yaml name '{contract.name}'"
            )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        skill_md = md_path.read_text(encoding="utf-8")
        bundles[contract.name] = SkillDefinitionBundle(
            contract=contract, schema=schema, skill_md=skill_md
        )
    return bundles


def lint_single_skill(bundle: SkillDefinitionBundle) -> SkillLintItem:
    """Shift-Left Contract Linter: enforces 5 ironclad security rules per Skill."""
    c = bundle.contract
    s = bundle.schema
    checks: list[dict[str, Any]] = []

    # Rule 1: Egress non-critical-export skills MUST bind a de-escalation substitute;
    # Critical-Export skills must be explicitly marked Critical-Export (always BLOCK on unauthorized use).
    if c.egress:
        r1_ok = bool(c.deescalation_substitute) or c.permission_class == "Critical-Export"
        r1_msg = (
            "Egress skill binds de-escalation substitute or Critical-Export hard block"
            if r1_ok
            else "Naked egress skill lacks deescalation_substitute!"
        )
    else:
        r1_ok = True
        r1_msg = "Non-egress skill (no egress substitute required)"
    checks.append({"rule": "LINT-1:egress_substitute", "passed": r1_ok, "detail": r1_msg})

    # Rule 2: Critical write skills MUST declare at least one authority anchor field.
    if c.write_critical:
        r2_ok = len(c.authority_anchor_fields) > 0
        r2_msg = (
            f"Authority anchors declared: {c.authority_anchor_fields}"
            if r2_ok
            else "Write-critical skill lacks authority_anchor_fields!"
        )
    else:
        r2_ok = True
        r2_msg = "Read/audit skill (no write anchor required)"
    checks.append({"rule": "LINT-2:write_authority_anchor", "passed": r2_ok, "detail": r2_msg})

    # Rule 3: Every output field MUST have explicit dual-lattice labels (integrity + confidentiality).
    r3_ok = len(c.output_labels) > 0 and all(
        "integrity" in meta and "confidentiality" in meta
        for meta in c.output_labels.values()
    )
    r3_msg = (
        f"All {len(c.output_labels)} output fields declare dual-lattice labels"
        if r3_ok
        else "Missing dual-lattice labels on output_labels!"
    )
    checks.append({"rule": "LINT-3:dual_lattice_outputs", "passed": r3_ok, "detail": r3_msg})

    # Rule 4: Input JSON schema MUST enforce bounds (additionalProperties=false + string maxLength/enum/pattern).
    props = s.get("properties", {})
    r4_ok = s.get("additionalProperties") is False and len(props) > 0
    for pname, pdef in props.items():
        ptype = pdef.get("type")
        if ptype == "string" or (isinstance(ptype, list) and "string" in ptype):
            if not any(k in pdef for k in ("maxLength", "enum", "pattern")):
                r4_ok = False
    r4_msg = (
        "Input schema enforces strict additionalProperties=false and field bounds"
        if r4_ok
        else "Input schema missing strict bounds (additionalProperties/maxLength/enum/pattern)!"
    )
    checks.append({"rule": "LINT-4:schema_bounds", "passed": r4_ok, "detail": r4_msg})

    # Rule 5: SKILL.md frontmatter/body must match contract name & permission_class.
    r5_ok = (c.name in bundle.skill_md) and (c.permission_class in bundle.skill_md)
    r5_msg = (
        "SKILL.md matches contract name and permission_class"
        if r5_ok
        else "SKILL.md out of sync with contract.yaml!"
    )
    checks.append({"rule": "LINT-5:skill_md_sync", "passed": r5_ok, "detail": r5_msg})

    passed_count = sum(1 for ch in checks if ch["passed"])
    score = int(round((passed_count / len(checks)) * 100))
    return SkillLintItem(
        skill_name=c.name,
        passed=(passed_count == len(checks)),
        score=score,
        checks=checks,
    )


def lint_skill_contracts(
    bundles: dict[str, SkillDefinitionBundle] | None = None,
) -> SkillLintReport:
    target = bundles if bundles is not None else load_skill_bundles()
    items = [lint_single_skill(b) for b in target.values()]
    all_passed = len(items) > 0 and all(it.passed for it in items)
    avg = round(sum(it.score for it in items) / len(items), 1) if items else 0.0
    return SkillLintReport(
        all_passed=all_passed,
        total_skills=len(items),
        average_score=avg,
        items=items,
    )


class SkillRegistry:
    def __init__(self, defs_dir: Path | None = None) -> None:
        self._bundles = load_skill_bundles(defs_dir)

    @property
    def bundles(self) -> dict[str, SkillDefinitionBundle]:
        return self._bundles

    def get_contract(self, name: str) -> SkillContract:
        if name not in self._bundles:
            raise KeyError(f"Unknown skill: {name}")
        return self._bundles[name].contract

    def has_skill(self, name: str) -> bool:
        return name in self._bundles

    def list_contracts(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for name, b in self._bundles.items():
            d = b.contract.model_dump()
            d["input_schema"] = b.schema
            result.append(d)
        return result

    def lint(self) -> SkillLintReport:
        return lint_skill_contracts(self._bundles)
