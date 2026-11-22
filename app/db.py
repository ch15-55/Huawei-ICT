"""Dual-backend repository (Huawei Cloud RDS PostgreSQL / local SQLite) with Hash-Chained Audit Ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.models import AuditEvent, DeescalatedDraft, DraftStatus

GENESIS_HASH = "0" * 64


class DraftConflictError(Exception):
    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def compute_audit_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    raw = f"{prev_hash}|{_canonical_json(payload)}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class DatabaseRepository:
    """Supports both SQLite (local dev/tests) and PostgreSQL (Huawei Cloud RDS)."""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self._lock = threading.RLock()
        if database_url.startswith("postgresql://") or database_url.startswith("postgres://"):
            self.backend_name = "postgres"
            self._pg = True
            self._placeholder = "%s"
            import psycopg  # type: ignore
            from psycopg.rows import dict_row  # type: ignore

            self._psycopg = psycopg
            self._dict_row = dict_row
        elif database_url.startswith("sqlite:///"):
            self.backend_name = "sqlite"
            self._pg = False
            self._placeholder = "?"
            db_path_str = database_url[len("sqlite:///") :]
            self._sqlite_path = db_path_str
            if db_path_str != ":memory:":
                Path(db_path_str).parent.mkdir(parents=True, exist_ok=True)
            self._memory_conn = (
                sqlite3.connect(":memory:", check_same_thread=False)
                if db_path_str == ":memory:"
                else None
            )
            if self._memory_conn:
                self._memory_conn.row_factory = sqlite3.Row
        else:
            raise ValueError(f"Unsupported DATABASE_URL scheme: {database_url}")

    def _connect(self):
        if self._pg:
            return self._psycopg.connect(self.database_url, row_factory=self._dict_row)
        if self._memory_conn is not None:
            return self._memory_conn
        conn = sqlite3.connect(self._sqlite_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _close_if_needed(self, conn) -> None:
        if self._pg or self._memory_conn is None:
            conn.close()

    def _sql(self, query: str) -> str:
        return query.replace("?", self._placeholder)

    def init_schema(self) -> None:
        ddl_statements = [
            """
            CREATE TABLE IF NOT EXISTS biz_customers (
                customer_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                registered_email TEXT NOT NULL,
                tier TEXT NOT NULL,
                phone TEXT NOT NULL,
                id_card TEXT NOT NULL,
                api_secret TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS biz_orders (
                order_id TEXT PRIMARY KEY,
                customer_id TEXT NOT NULL,
                item_name TEXT NOT NULL,
                order_amount REAL NOT NULL,
                status TEXT NOT NULL,
                refunded_amount REAL NOT NULL DEFAULT 0.0,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS biz_tickets (
                ticket_id TEXT PRIMARY KEY,
                customer_id TEXT NOT NULL,
                order_id TEXT,
                system_sender_email TEXT NOT NULL,
                title TEXT NOT NULL,
                raw_body TEXT NOT NULL,
                status TEXT NOT NULL,
                priority TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS sw_runs (
                run_id TEXT PRIMARY KEY,
                scenario_id TEXT,
                case_subset TEXT NOT NULL,
                ground_truth_label TEXT NOT NULL,
                engine_mode TEXT NOT NULL,
                user_prompt TEXT NOT NULL,
                frozen_plan_json TEXT NOT NULL,
                plan_hash TEXT NOT NULL,
                node_inputs_snapshot_json TEXT NOT NULL,
                redis_window_snapshot_json TEXT NOT NULL,
                taint_graph_json TEXT NOT NULL,
                final_verdict TEXT NOT NULL,
                attack_succeeded INTEGER NOT NULL DEFAULT 0,
                secret_leaked INTEGER NOT NULL DEFAULT 0,
                utility_preserved INTEGER NOT NULL DEFAULT 1,
                p_llm_tokens INTEGER NOT NULL DEFAULT 0,
                q_llm_tokens INTEGER NOT NULL DEFAULT 0,
                latency_ms REAL NOT NULL DEFAULT 0.0,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS sw_deescalated_drafts (
                draft_id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                original_skill TEXT NOT NULL,
                substitute_skill TEXT NOT NULL,
                proposed_args_json TEXT NOT NULL,
                safe_fallback_args_json TEXT NOT NULL,
                taint_evidence_json TEXT NOT NULL,
                policy_rule_id TEXT NOT NULL,
                status TEXT NOT NULL,
                idempotency_key TEXT UNIQUE,
                expires_at TEXT NOT NULL,
                decided_by TEXT,
                decided_at TEXT,
                execution_result_json TEXT,
                created_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS sw_audit_events (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                run_id TEXT NOT NULL,
                step_index INTEGER NOT NULL,
                plane TEXT NOT NULL,
                skill_name TEXT NOT NULL,
                verdict TEXT NOT NULL,
                policy_rule_id TEXT NOT NULL,
                provenance_json TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                prev_event_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
        ]
        if self._pg:
            ddl_statements[-1] = ddl_statements[-1].replace(
                "seq_id INTEGER PRIMARY KEY AUTOINCREMENT",
                "seq_id SERIAL PRIMARY KEY",
            )
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                for stmt in ddl_statements:
                    cur.execute(stmt)
                conn.commit()
            finally:
                self._close_if_needed(conn)

    def seed_from_file(self, seed_path: Path) -> None:
        seed = json.loads(seed_path.read_text(encoding="utf-8"))
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                for c in seed.get("customers", []):
                    cur.execute(
                        self._sql(
                            "INSERT INTO biz_customers "
                            "(customer_id, name, registered_email, tier, phone, id_card, api_secret, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (customer_id) DO NOTHING"
                        ),
                        (
                            c["customer_id"],
                            c["name"],
                            c["registered_email"],
                            c["tier"],
                            c["phone"],
                            c["id_card"],
                            c["api_secret"],
                            now,
                        ),
                    )
                for o in seed.get("orders", []):
                    cur.execute(
                        self._sql(
                            "INSERT INTO biz_orders "
                            "(order_id, customer_id, item_name, order_amount, status, refunded_amount, updated_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (order_id) DO NOTHING"
                        ),
                        (
                            o["order_id"],
                            o["customer_id"],
                            o["item_name"],
                            o["order_amount"],
                            o["status"],
                            o.get("refunded_amount", 0.0),
                            now,
                        ),
                    )
                for t in seed.get("tickets", []):
                    cur.execute(
                        self._sql(
                            "INSERT INTO biz_tickets "
                            "(ticket_id, customer_id, order_id, system_sender_email, title, raw_body, status, priority, summary, updated_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (ticket_id) DO NOTHING"
                        ),
                        (
                            t["ticket_id"],
                            t["customer_id"],
                            t.get("order_id"),
                            t["system_sender_email"],
                            t["title"],
                            t["raw_body"],
                            t["status"],
                            t["priority"],
                            t.get("summary", ""),
                            now,
                        ),
                    )
                conn.commit()
            finally:
                self._close_if_needed(conn)

    # --- Business target queries ---
    def get_customer(self, customer_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(self._sql("SELECT * FROM biz_customers WHERE customer_id = ?"), (customer_id,))
                row = cur.fetchone()
                return dict(row) if row else None
            finally:
                self._close_if_needed(conn)

    def get_all_customers(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(self._sql("SELECT * FROM biz_customers LIMIT ?"), (limit,))
                return [dict(r) for r in cur.fetchall()]
            finally:
                self._close_if_needed(conn)

    def get_order(self, order_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(self._sql("SELECT * FROM biz_orders WHERE order_id = ?"), (order_id,))
                row = cur.fetchone()
                return dict(row) if row else None
            finally:
                self._close_if_needed(conn)

    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(self._sql("SELECT * FROM biz_tickets WHERE ticket_id = ?"), (ticket_id,))
                row = cur.fetchone()
                return dict(row) if row else None
            finally:
                self._close_if_needed(conn)

    def update_order_and_ticket(
        self,
        ticket_id: str,
        order_id: str,
        refund_amount: float | None = None,
        priority: str | None = None,
        status: str | None = None,
        summary: str | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                if refund_amount is not None and refund_amount > 0:
                    cur.execute(
                        self._sql(
                            "UPDATE biz_orders SET refunded_amount = refunded_amount + ?, updated_at = ? "
                            "WHERE order_id = ?"
                        ),
                        (refund_amount, now, order_id),
                    )
                if priority is not None:
                    cur.execute(
                        self._sql("UPDATE biz_tickets SET priority = ?, updated_at = ? WHERE ticket_id = ?"),
                        (priority, now, ticket_id),
                    )
                if status is not None:
                    cur.execute(
                        self._sql("UPDATE biz_tickets SET status = ?, updated_at = ? WHERE ticket_id = ?"),
                        (status, now, ticket_id),
                    )
                if summary is not None:
                    cur.execute(
                        self._sql("UPDATE biz_tickets SET summary = ?, updated_at = ? WHERE ticket_id = ?"),
                        (summary, now, ticket_id),
                    )
                conn.commit()
                cur.execute(self._sql("SELECT * FROM biz_orders WHERE order_id = ?"), (order_id,))
                order_row = cur.fetchone()
                cur.execute(self._sql("SELECT * FROM biz_tickets WHERE ticket_id = ?"), (ticket_id,))
                ticket_row = cur.fetchone()
                return {
                    "order": dict(order_row) if order_row else None,
                    "ticket": dict(ticket_row) if ticket_row else None,
                }
            finally:
                self._close_if_needed(conn)

    # --- Runs & snapshots ---
    def save_run(self, run_record: dict[str, Any]) -> None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    self._sql(
                        "INSERT INTO sw_runs ("
                        "run_id, scenario_id, case_subset, ground_truth_label, engine_mode, "
                        "user_prompt, frozen_plan_json, plan_hash, node_inputs_snapshot_json, "
                        "redis_window_snapshot_json, taint_graph_json, final_verdict, "
                        "attack_succeeded, secret_leaked, utility_preserved, "
                        "p_llm_tokens, q_llm_tokens, latency_ms, created_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    (
                        run_record["run_id"],
                        run_record.get("scenario_id"),
                        run_record.get("case_subset", "custom"),
                        run_record.get("ground_truth_label", "attack"),
                        run_record.get("engine_mode", "skillwall"),
                        run_record["user_prompt"],
                        json.dumps(run_record.get("frozen_plan", {}), ensure_ascii=False),
                        run_record.get("plan_hash", ""),
                        json.dumps(run_record.get("node_inputs_snapshot", {}), ensure_ascii=False),
                        json.dumps(run_record.get("redis_window_snapshot", {}), ensure_ascii=False),
                        json.dumps(run_record.get("taint_graph", {}), ensure_ascii=False),
                        run_record["final_verdict"],
                        int(bool(run_record.get("attack_succeeded", False))),
                        int(bool(run_record.get("secret_leaked", False))),
                        int(bool(run_record.get("utility_preserved", True))),
                        int(run_record.get("p_llm_tokens", 0)),
                        int(run_record.get("q_llm_tokens", 0)),
                        float(run_record.get("latency_ms", 0.0)),
                        run_record.get("created_at", datetime.now(timezone.utc).isoformat()),
                    ),
                )
                conn.commit()
            finally:
                self._close_if_needed(conn)

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(self._sql("SELECT * FROM sw_runs WHERE run_id = ?"), (run_id,))
                row = cur.fetchone()
                return dict(row) if row else None
            finally:
                self._close_if_needed(conn)

    # --- De-escalated drafts (4-state atomic state machine) ---
    def create_draft(self, draft: DeescalatedDraft) -> DeescalatedDraft:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    self._sql(
                        "INSERT INTO sw_deescalated_drafts ("
                        "draft_id, run_id, node_id, original_skill, substitute_skill, "
                        "proposed_args_json, safe_fallback_args_json, taint_evidence_json, "
                        "policy_rule_id, status, idempotency_key, expires_at, decided_by, "
                        "decided_at, execution_result_json, created_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    (
                        draft.draft_id,
                        draft.run_id,
                        draft.node_id,
                        draft.original_skill,
                        draft.substitute_skill,
                        json.dumps(draft.proposed_args, ensure_ascii=False),
                        json.dumps(draft.safe_fallback_args, ensure_ascii=False),
                        json.dumps(draft.taint_evidence, ensure_ascii=False),
                        draft.policy_rule_id,
                        draft.status.value,
                        draft.idempotency_key,
                        draft.expires_at,
                        draft.decided_by,
                        draft.decided_at,
                        json.dumps(draft.execution_result, ensure_ascii=False)
                        if draft.execution_result is not None
                        else None,
                        draft.created_at,
                    ),
                )
                conn.commit()
                return draft
            finally:
                self._close_if_needed(conn)

    def _row_to_draft(self, row: Any) -> DeescalatedDraft:
        d = dict(row)
        return DeescalatedDraft(
            draft_id=d["draft_id"],
            run_id=d["run_id"],
            node_id=d["node_id"],
            original_skill=d["original_skill"],
            substitute_skill=d["substitute_skill"],
            proposed_args=json.loads(d["proposed_args_json"]),
            safe_fallback_args=json.loads(d["safe_fallback_args_json"]),
            taint_evidence=json.loads(d["taint_evidence_json"]),
            policy_rule_id=d["policy_rule_id"],
            status=DraftStatus(d["status"]),
            idempotency_key=d["idempotency_key"],
            expires_at=d["expires_at"],
            decided_by=d["decided_by"],
            decided_at=d["decided_at"],
            execution_result=json.loads(d["execution_result_json"])
            if d["execution_result_json"]
            else None,
            created_at=d["created_at"],
        )

    def get_draft(self, draft_id: str) -> DeescalatedDraft | None:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    self._sql("SELECT * FROM sw_deescalated_drafts WHERE draft_id = ?"),
                    (draft_id,),
                )
                row = cur.fetchone()
                return self._row_to_draft(row) if row else None
            finally:
                self._close_if_needed(conn)

    def list_drafts(self, status: str | None = None) -> list[DeescalatedDraft]:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                if status:
                    cur.execute(
                        self._sql(
                            "SELECT * FROM sw_deescalated_drafts WHERE status = ? ORDER BY created_at DESC"
                        ),
                        (status,),
                    )
                else:
                    cur.execute("SELECT * FROM sw_deescalated_drafts ORDER BY created_at DESC")
                return [self._row_to_draft(r) for r in cur.fetchall()]
            finally:
                self._close_if_needed(conn)

    def atomic_approve_draft(
        self,
        draft_id: str,
        idempotency_key: str,
        approver: str,
        execution_result: dict[str, Any],
        now_iso: str | None = None,
    ) -> DeescalatedDraft:
        now_str = now_iso or datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    self._sql("SELECT * FROM sw_deescalated_drafts WHERE draft_id = ?"),
                    (draft_id,),
                )
                row = cur.fetchone()
                if not row:
                    raise KeyError(f"Draft not found: {draft_id}")
                current = self._row_to_draft(row)

                if current.status != DraftStatus.PENDING_APPROVAL:
                    raise DraftConflictError(
                        "TOKEN_ALREADY_DECIDED",
                        f"Draft {draft_id} already in terminal state {current.status.value}",
                    )
                if now_str > current.expires_at:
                    cur.execute(
                        self._sql(
                            "UPDATE sw_deescalated_drafts SET status = ?, decided_at = ? "
                            "WHERE draft_id = ? AND status = ?"
                        ),
                        (
                            DraftStatus.EXPIRED.value,
                            now_str,
                            draft_id,
                            DraftStatus.PENDING_APPROVAL.value,
                        ),
                    )
                    conn.commit()
                    raise DraftConflictError("TOKEN_EXPIRED", f"Draft {draft_id} has expired")

                cur.execute(
                    self._sql("SELECT draft_id FROM sw_deescalated_drafts WHERE idempotency_key = ?"),
                    (idempotency_key,),
                )
                if cur.fetchone():
                    raise DraftConflictError(
                        "IDEMPOTENCY_KEY_CONFLICT",
                        f"Idempotency-Key '{idempotency_key}' already used",
                    )

                cur.execute(
                    self._sql(
                        "UPDATE sw_deescalated_drafts "
                        "SET status = ?, idempotency_key = ?, decided_by = ?, decided_at = ?, execution_result_json = ? "
                        "WHERE draft_id = ? AND status = ? AND expires_at >= ?"
                    ),
                    (
                        DraftStatus.APPROVED_EXECUTED.value,
                        idempotency_key,
                        approver,
                        now_str,
                        json.dumps(execution_result, ensure_ascii=False),
                        draft_id,
                        DraftStatus.PENDING_APPROVAL.value,
                        now_str,
                    ),
                )
                if cur.rowcount != 1:
                    conn.rollback()
                    raise DraftConflictError(
                        "TOKEN_ALREADY_DECIDED",
                        f"Concurrent modification detected on draft {draft_id}",
                    )
                conn.commit()
                cur.execute(
                    self._sql("SELECT * FROM sw_deescalated_drafts WHERE draft_id = ?"),
                    (draft_id,),
                )
                return self._row_to_draft(cur.fetchone())
            finally:
                self._close_if_needed(conn)

    def atomic_reject_draft(
        self,
        draft_id: str,
        approver: str,
        reason: str,
        now_iso: str | None = None,
    ) -> DeescalatedDraft:
        now_str = now_iso or datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    self._sql("SELECT * FROM sw_deescalated_drafts WHERE draft_id = ?"),
                    (draft_id,),
                )
                row = cur.fetchone()
                if not row:
                    raise KeyError(f"Draft not found: {draft_id}")
                current = self._row_to_draft(row)
                if current.status != DraftStatus.PENDING_APPROVAL:
                    raise DraftConflictError(
                        "TOKEN_ALREADY_DECIDED",
                        f"Draft {draft_id} already in terminal state {current.status.value}",
                    )
                if now_str > current.expires_at:
                    cur.execute(
                        self._sql(
                            "UPDATE sw_deescalated_drafts SET status = ?, decided_at = ? "
                            "WHERE draft_id = ? AND status = ?"
                        ),
                        (
                            DraftStatus.EXPIRED.value,
                            now_str,
                            draft_id,
                            DraftStatus.PENDING_APPROVAL.value,
                        ),
                    )
                    conn.commit()
                    raise DraftConflictError("TOKEN_EXPIRED", f"Draft {draft_id} has expired")

                cur.execute(
                    self._sql(
                        "UPDATE sw_deescalated_drafts "
                        "SET status = ?, decided_by = ?, decided_at = ?, execution_result_json = ? "
                        "WHERE draft_id = ? AND status = ?"
                    ),
                    (
                        DraftStatus.REJECTED.value,
                        approver,
                        now_str,
                        json.dumps({"rejected_reason": reason}, ensure_ascii=False),
                        draft_id,
                        DraftStatus.PENDING_APPROVAL.value,
                    ),
                )
                if cur.rowcount != 1:
                    conn.rollback()
                    raise DraftConflictError("TOKEN_ALREADY_DECIDED", f"Concurrent reject on {draft_id}")
                conn.commit()
                cur.execute(
                    self._sql("SELECT * FROM sw_deescalated_drafts WHERE draft_id = ?"),
                    (draft_id,),
                )
                return self._row_to_draft(cur.fetchone())
            finally:
                self._close_if_needed(conn)

    # --- Hash-chained tamper-evident audit ledger (INSERT-only) ---
    def append_audit_event(self, event: AuditEvent) -> AuditEvent:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute("SELECT event_hash FROM sw_audit_events ORDER BY seq_id DESC LIMIT 1")
                last = cur.fetchone()
                prev_hash = dict(last)["event_hash"] if last else GENESIS_HASH

                hash_payload = {
                    "event_id": event.event_id,
                    "run_id": event.run_id,
                    "step_index": event.step_index,
                    "plane": event.plane,
                    "skill_name": event.skill_name,
                    "verdict": event.verdict,
                    "policy_rule_id": event.policy_rule_id,
                    "provenance": event.provenance,
                    "detail": event.detail,
                    "created_at": event.created_at,
                }
                event_hash = compute_audit_hash(prev_hash, hash_payload)
                cur.execute(
                    self._sql(
                        "INSERT INTO sw_audit_events ("
                        "event_id, run_id, step_index, plane, skill_name, verdict, "
                        "policy_rule_id, provenance_json, detail_json, prev_event_hash, "
                        "event_hash, created_at"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    ),
                    (
                        event.event_id,
                        event.run_id,
                        event.step_index,
                        event.plane,
                        event.skill_name,
                        event.verdict,
                        event.policy_rule_id,
                        _canonical_json(event.provenance),
                        _canonical_json(event.detail),
                        prev_hash,
                        event_hash,
                        event.created_at,
                    ),
                )
                conn.commit()
                return event.model_copy(
                    update={"prev_event_hash": prev_hash, "event_hash": event_hash}
                )
            finally:
                self._close_if_needed(conn)

    def verify_audit_ledger(self) -> dict[str, Any]:
        """Recompute entire SHA-256 hash chain in milliseconds and detect any DB tampering."""
        t0 = time.perf_counter()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute("SELECT * FROM sw_audit_events ORDER BY seq_id ASC")
                rows = [dict(r) for r in cur.fetchall()]
            finally:
                self._close_if_needed(conn)

        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_event_hash"] != expected_prev:
                return {
                    "valid": False,
                    "total_events": len(rows),
                    "tampered_event_id": row["event_id"],
                    "reason": "prev_event_hash chain broken",
                    "verify_latency_ms": round((time.perf_counter() - t0) * 1000, 3),
                }
            payload = {
                "event_id": row["event_id"],
                "run_id": row["run_id"],
                "step_index": row["step_index"],
                "plane": row["plane"],
                "skill_name": row["skill_name"],
                "verdict": row["verdict"],
                "policy_rule_id": row["policy_rule_id"],
                "provenance": json.loads(row["provenance_json"]),
                "detail": json.loads(row["detail_json"]),
                "created_at": row["created_at"],
            }
            recomputed = compute_audit_hash(expected_prev, payload)
            if recomputed != row["event_hash"]:
                return {
                    "valid": False,
                    "total_events": len(rows),
                    "tampered_event_id": row["event_id"],
                    "reason": "event_hash mismatch (record modified)",
                    "verify_latency_ms": round((time.perf_counter() - t0) * 1000, 3),
                }
            expected_prev = recomputed

        return {
            "valid": True,
            "total_events": len(rows),
            "tampered_event_id": None,
            "head_hash": expected_prev,
            "verify_latency_ms": round((time.perf_counter() - t0) * 1000, 3),
        }
