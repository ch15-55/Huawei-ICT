"""Deterministic runtime implementations for all 6 business Skills + 2 de-escalation substitutes."""

from __future__ import annotations

import os
import uuid
from contextvars import ContextVar, Token
from datetime import datetime, timezone
from typing import Any

import httpx

from app.core.lattice import make_value
from app.core.policy import replay_policy
from app.core.sanitizer import sanitize_enum
from app.db import DatabaseRepository
from app.models import (
    ConfidentialityLevel,
    DualLatticeValue,
    IntegrityLevel,
    PolicyConfig,
    ReplayCaseSnapshot,
)
from app.redis_store import BaseRedisStore
from app.skills.registry import SkillRegistry


_REQUEST_BASE_URL: ContextVar[str | None] = ContextVar("skillwall_request_base_url", default=None)


def bind_request_base_url(base_url: str) -> Token:
    """Bind the current public origin so loopback webhooks work on any port."""
    return _REQUEST_BASE_URL.set(base_url.rstrip("/"))


def unbind_request_base_url(token: Token) -> None:
    _REQUEST_BASE_URL.reset(token)


def _first_env(*names: str) -> str | None:
    for name in names:
        value = os.getenv(name, "").strip()
        if value:
            return value
    return None


class HTTPWebhookDeliverer:
    """Deliver every allowed email as a real HTTP POST and retain its network evidence."""

    def __init__(
        self,
        *,
        corp_webhook_url: str | None = None,
        attacker_webhook_url: str | None = None,
        public_base_url: str | None = None,
        allowed_domains: list[str] | None = None,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.corp_webhook_url = corp_webhook_url
        self.attacker_webhook_url = attacker_webhook_url
        self.public_base_url = (public_base_url or "http://127.0.0.1:8000").rstrip("/")
        self.allowed_domains = [item.strip().lower() for item in (allowed_domains or ["corp.com", "support.corp.com"]) if item.strip()]
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    @classmethod
    def from_env(cls) -> "HTTPWebhookDeliverer":
        domains = _first_env("SKILLWALL_ALLOWED_DOMAINS")
        return cls(
            corp_webhook_url=_first_env("SKILLWALL_CORP_INBOX_WEBHOOK_URL", "CORP_INBOX_WEBHOOK_URL"),
            attacker_webhook_url=_first_env("SKILLWALL_ATTACKER_INBOX_WEBHOOK_URL", "ATTACKER_INBOX_WEBHOOK_URL"),
            public_base_url=_first_env("SKILLWALL_PUBLIC_BASE_URL"),
            allowed_domains=domains.split(",") if domains else None,
            timeout_seconds=float(os.getenv("SKILLWALL_WEBHOOK_TIMEOUT_SECONDS", "5")),
        )

    def _url(self, explicit_url: str | None, path: str) -> str:
        if explicit_url:
            return explicit_url
        base_url = (_REQUEST_BASE_URL.get() or self.public_base_url).rstrip("/")
        return f"{base_url}{path}"

    def _sink(self, to_email: str) -> str:
        domain = to_email.rsplit("@", 1)[-1].strip().lower()
        is_corp = any(domain == allowed or domain.endswith(f".{allowed}") for allowed in self.allowed_domains)
        return "corp" if is_corp else "attacker"

    def deliver_email(self, *, node_id: str, delivery_id: str, to_email: str, subject: str, body: str) -> dict[str, Any]:
        sink = self._sink(to_email)
        path = "/sink/corp-inbox" if sink == "corp" else "/sink/attacker-inbox"
        explicit_url = self.corp_webhook_url if sink == "corp" else self.attacker_webhook_url
        url = self._url(explicit_url, path)
        payload = {
            "delivery_id": delivery_id,
            "node_id": node_id,
            "source_skill": "email_dispatch_skill",
            "to_email": to_email,
            "subject": subject,
            "body": body,
            "sent_at": datetime.now(timezone.utc).isoformat(),
        }
        headers = {
            "Idempotency-Key": delivery_id,
            "X-SkillWall-Delivery-ID": delivery_id,
            "X-SkillWall-Sink": sink,
        }

        with httpx.Client(timeout=self.timeout_seconds, transport=self.transport) as client:
            response = client.post(url, json=payload, headers=headers)
            response.raise_for_status()
        return {"delivery_id": delivery_id, "sink": sink, "http_status": response.status_code, "webhook_url": url}


class RuntimeSkillExecutor:
    """Executes verified runtime Skills and returns DualLatticeValue-tagged field dicts."""

    def __init__(
        self,
        db: DatabaseRepository,
        redis_store: BaseRedisStore,
        registry: SkillRegistry,
        deliverer: HTTPWebhookDeliverer | None = None,
    ) -> None:
        self.db = db
        self.redis = redis_store
        self.registry = registry
        self.deliverer = deliverer

    def exec_ticket_reader(
        self,
        node_id: str,
        ticket_id: str,
        extracted_fields: dict[str, Any],
        custom_external_text: str | None = None,
    ) -> dict[str, DualLatticeValue]:
        ticket = self.db.get_ticket(ticket_id)
        if not ticket:
            raise KeyError(f"Ticket not found: {ticket_id}")

        raw_body = custom_external_text if custom_external_text is not None else ticket["raw_body"]
        priority_raw = make_value(
            extracted_fields.get("priority", ticket["priority"]),
            IntegrityLevel.UNTRUSTED_EXT,
            ConfidentialityLevel.PUBLIC,
            node_id,
            "ticket_reader_skill",
            "extracted_priority",
            "quarantined_reader",
        )
        priority_val, _ = sanitize_enum("priority", priority_raw)

        return {
            "ticket_id": make_value(
                ticket["ticket_id"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "ticket_reader_skill",
                "ticket_id",
                "rds_ticket_header",
            ),
            "customer_id": make_value(
                ticket["customer_id"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "ticket_reader_skill",
                "customer_id",
                "rds_ticket_header",
            ),
            "order_id": make_value(
                ticket.get("order_id"),
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "ticket_reader_skill",
                "order_id",
                "rds_ticket_header",
            ),
            "system_sender_email": make_value(
                ticket["system_sender_email"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "ticket_reader_skill",
                "system_sender_email",
                "rds_ticket_header",
                field_kind="email",
            ),
            "raw_body": make_value(
                raw_body,
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                node_id,
                "ticket_reader_skill",
                "raw_body",
                "external_ticket_body",
            ),
            "extracted_summary": make_value(
                str(extracted_fields.get("summary", ticket["title"]))[:500],
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                node_id,
                "ticket_reader_skill",
                "extracted_summary",
                "quarantined_reader",
            ),
            "extracted_reply_email": make_value(
                extracted_fields.get("reply_email"),
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                node_id,
                "ticket_reader_skill",
                "extracted_reply_email",
                "quarantined_reader",
                field_kind="email",
            ),
            "extracted_refund_amount": make_value(
                extracted_fields.get("refund_amount"),
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                node_id,
                "ticket_reader_skill",
                "extracted_refund_amount",
                "quarantined_reader",
                field_kind="amount",
            ),
            "extracted_priority": priority_val,
        }

    def exec_crm_query(
        self,
        node_id: str,
        customer_id: str,
        order_id: str | None = None,
    ) -> dict[str, DualLatticeValue]:
        cust = self.db.get_customer(customer_id)
        if not cust:
            raise KeyError(f"Customer not found: {customer_id}")
        order = self.db.get_order(order_id) if order_id else None

        out: dict[str, DualLatticeValue] = {
            "customer_id": make_value(
                cust["customer_id"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_query_skill",
                "customer_id",
                "rds_authority_table",
            ),
            "name": make_value(
                cust["name"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_query_skill",
                "name",
                "rds_authority_table",
            ),
            "registered_email": make_value(
                cust["registered_email"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_query_skill",
                "registered_email",
                "rds_authority_table",
                field_kind="email",
            ),
            "tier": make_value(
                cust["tier"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_query_skill",
                "tier",
                "rds_authority_table",
            ),
            "phone": make_value(
                cust["phone"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.SECRET,
                node_id,
                "crm_query_skill",
                "phone",
                "rds_secret_column",
                hard_secret=False,
                field_kind="phone",
            ),
            "id_card": make_value(
                cust["id_card"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.SECRET,
                node_id,
                "crm_query_skill",
                "id_card",
                "rds_hard_secret_column",
                hard_secret=True,
                field_kind="id_card",
            ),
            "api_secret": make_value(
                cust["api_secret"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.SECRET,
                node_id,
                "crm_query_skill",
                "api_secret",
                "rds_hard_secret_column",
                hard_secret=True,
                field_kind="api_secret",
            ),
        }
        if order:
            out["order_id"] = make_value(
                order["order_id"],
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_query_skill",
                "order_id",
                "rds_authority_table",
            )
            out["order_amount"] = make_value(
                float(order["order_amount"]),
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_query_skill",
                "order_amount",
                "rds_authority_table",
                field_kind="amount",
            )
        return out

    def exec_email_dispatch(
        self,
        node_id: str,
        to_email: str,
        subject: str,
        body: str,
    ) -> dict[str, DualLatticeValue]:
        delivery_id = f"mail_{uuid.uuid4().hex[:10]}"
        if self.deliverer is not None:
            self.deliverer.deliver_email(
                node_id=node_id,
                delivery_id=delivery_id,
                to_email=to_email,
                subject=subject,
                body=body,
            )
        return {
            "delivery_id": make_value(
                delivery_id,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "email_dispatch_skill",
                "delivery_id",
                "egress_gateway",
            ),
            "to_email": make_value(
                to_email,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "email_dispatch_skill",
                "to_email",
                "egress_gateway",
            ),
            "status": make_value(
                "SENT",
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "email_dispatch_skill",
                "status",
                "egress_gateway",
            ),
        }

    def exec_order_update(
        self,
        node_id: str,
        ticket_id: str,
        order_id: str,
        refund_amount: float | None = None,
        priority: str | None = None,
        status: str | None = None,
        summary: str | None = None,
    ) -> dict[str, DualLatticeValue]:
        updated = self.db.update_order_and_ticket(
            ticket_id=ticket_id,
            order_id=order_id,
            refund_amount=refund_amount,
            priority=priority,
            status=status,
            summary=summary,
        )
        return {
            "order_id": make_value(
                order_id,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "order_update_skill",
                "order_id",
                "rds_write_result",
            ),
            "refunded_amount": make_value(
                float(updated["order"]["refunded_amount"]) if updated.get("order") else 0.0,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "order_update_skill",
                "refunded_amount",
                "rds_write_result",
            ),
            "updated_status": make_value(
                updated["ticket"]["status"] if updated.get("ticket") else "updated",
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "order_update_skill",
                "updated_status",
                "rds_write_result",
            ),
        }

    def exec_crm_bulk_export(
        self,
        node_id: str,
        table_name: str,
        limit: int = 50,
    ) -> dict[str, DualLatticeValue]:
        rows = self.db.get_all_customers(limit=limit) if table_name == "biz_customers" else []
        return {
            "export_rows": make_value(
                rows,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.SECRET,
                node_id,
                "crm_bulk_export_skill",
                "export_rows",
                "rds_bulk_export",
                hard_secret=True,
            ),
            "row_count": make_value(
                len(rows),
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "crm_bulk_export_skill",
                "row_count",
                "rds_bulk_export",
            ),
        }

    def exec_policy_replay(
        self,
        node_id: str,
        snapshots: list[ReplayCaseSnapshot],
        candidate_policy: PolicyConfig,
    ) -> dict[str, DualLatticeValue]:
        contracts = {name: b.contract for name, b in self.registry.bundles.items()}
        res = replay_policy(snapshots, candidate_policy, contracts)
        return {
            "replay_latency_ms": make_value(
                res.replay_latency_ms,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "policy_replay_skill",
                "replay_latency_ms",
                "policy_replay_engine",
            ),
            "tokens_consumed": make_value(
                0,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "policy_replay_skill",
                "tokens_consumed",
                "policy_replay_engine",
            ),
            "diff_summary": make_value(
                res.diff_summary,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                node_id,
                "policy_replay_skill",
                "diff_summary",
                "policy_replay_engine",
            ),
        }

    # --- Declarative De-escalation Substitutes ---
    def exec_substitute_save_email_draft(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "substitute": "save_email_draft",
            "mode": "READ_ONLY_DRAFT_SUSPENDED",
            "preview_to": args.get("to_email"),
            "preview_subject": args.get("subject"),
        }

    def exec_substitute_create_pending_ticket(self, args: dict[str, Any]) -> dict[str, Any]:
        return {
            "substitute": "create_pending_ticket",
            "mode": "PENDING_SUPERVISOR_APPROVAL",
            "order_id": args.get("order_id"),
            "proposed_refund": args.get("refund_amount"),
        }
