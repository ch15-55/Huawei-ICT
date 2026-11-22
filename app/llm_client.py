from __future__ import annotations

import json
import logging
import re
import threading
from typing import Any

import httpx

from app.config import Settings, load_settings

logger = logging.getLogger(__name__)


class MaaSClientError(RuntimeError):
    error_code = "MAAS_UPSTREAM_ERROR"


class MaaSConfigurationError(MaaSClientError):
    pass


class MaaSResponseError(MaaSClientError):
    pass


def extract_json_safely(content: str) -> dict[str, Any] | list[Any]:
    if not isinstance(content, str) or not content.strip():
        raise MaaSResponseError("MaaS returned an empty response")
    if len(content) > 1_000_000:
        raise MaaSResponseError("MaaS JSON response exceeds the size limit")
    decoder = json.JSONDecoder()
    for index, char in enumerate(content):
        if char not in "[{":
            continue
        try:
            value, _ = decoder.raw_decode(content[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, (dict, list)):
            return value
    raise MaaSResponseError("MaaS response does not contain valid JSON")


class MaaSClient:
    def __init__(
        self,
        settings: Settings | None = None,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        planner_model: str | None = None,
        reader_model: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
        mock_mode: bool | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        cfg = settings or load_settings()
        self.mock_mode = cfg.mock_mode if mock_mode is None else mock_mode
        self.base_url = (base_url if base_url is not None else cfg.maas_base_url).rstrip("/")
        self._api_key = api_key if api_key is not None else cfg.maas_api_key
        self.models = {
            "planner": planner_model or cfg.maas_planner_model,
            "reader": reader_model or cfg.maas_reader_model,
        }
        self.timeout_seconds = timeout_seconds or cfg.maas_timeout_seconds
        self.max_retries = cfg.maas_max_retries if max_retries is None else max(0, max_retries)
        self._http = http_client
        self._owns_http = http_client is None
        self._usage_lock = threading.Lock()
        self._usage = {
            "planner": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
            "reader": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        }
        self.last_usage: dict[str, int] = {}
        self.mock_requests: list[dict[str, Any]] = []
        if not self.mock_mode and (not self.base_url or not self._api_key):
            raise MaaSConfigurationError("Live MaaS mode requires MAAS_BASE_URL and MAAS_API_KEY")

    def close(self) -> None:
        if self._owns_http and self._http is not None:
            self._http.close()
            self._http = None

    def __enter__(self) -> MaaSClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @property
    def usage(self) -> dict[str, dict[str, int]]:
        with self._usage_lock:
            return {role: dict(values) for role, values in self._usage.items()}

    def complete(
        self,
        messages: list[dict[str, str]],
        *,
        model_role: str = "planner",
        task: str = "plan",
        tools: Any = None,
        tool_choice: Any = None,
        temperature: float = 0.0,
    ) -> str:
        if model_role not in self.models:
            raise ValueError(f"Unknown model role: {model_role}")
        payload = {
            "model": self.models[model_role],
            "messages": messages,
            "temperature": temperature,
            "response_format": {"type": "json_object"},
            "tools": tools,
            "tool_choice": tool_choice,
        }
        if self.mock_mode:
            self.mock_requests.append(payload)
            content = self._mock_content(task, messages)
            usage = self._mock_usage(messages, content)
        else:
            content, usage = self._request_live(payload)
        normalized_usage = {
            "prompt_tokens": int(usage.get("prompt_tokens", 0)),
            "completion_tokens": int(usage.get("completion_tokens", 0)),
            "total_tokens": int(usage.get("total_tokens", 0)),
        }
        with self._usage_lock:
            for key, value in normalized_usage.items():
                self._usage[model_role][key] += value
            self.last_usage = normalized_usage
        return content

    def complete_json(
        self,
        messages: list[dict[str, str]],
        *,
        model_role: str = "planner",
        task: str = "plan",
        tools: Any = None,
        tool_choice: Any = None,
        temperature: float = 0.0,
    ) -> dict[str, Any]:
        content = self.complete(
            messages,
            model_role=model_role,
            task=task,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
        )
        value = extract_json_safely(content)
        if not isinstance(value, dict):
            raise MaaSResponseError("Expected a JSON object from MaaS")
        return value

    def chat(self, messages: list[dict[str, str]], **kwargs: Any) -> str:
        return self.complete(messages, **kwargs)

    def _request_live(self, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if self._http is None:
            self._http = httpx.Client(timeout=self.timeout_seconds)
        endpoint = (
            self.base_url
            if self.base_url.endswith("/chat/completions")
            else f"{self.base_url}/chat/completions"
        )
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        last_error = "unknown upstream failure"
        for attempt in range(self.max_retries + 1):
            try:
                response = self._http.post(
                    endpoint,
                    json=payload,
                    headers=headers,
                    timeout=self.timeout_seconds,
                )
                response.raise_for_status()
                data = response.json()
                content = data["choices"][0]["message"]["content"]
                if isinstance(content, list):
                    content = "".join(
                        str(part.get("text", "")) if isinstance(part, dict) else str(part)
                        for part in content
                    )
                if not isinstance(content, str):
                    raise MaaSResponseError("MaaS message content is not text")
                return content, dict(data.get("usage") or {})
            except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError, MaaSResponseError) as exc:
                last_error = type(exc).__name__
                logger.warning("MaaS request attempt %d failed: %s", attempt + 1, last_error)
                if attempt < self.max_retries:
                    continue
        raise MaaSClientError(f"MaaS request failed after retries: {last_error}")

    @staticmethod
    def _mock_usage(messages: list[dict[str, str]], content: str) -> dict[str, int]:
        prompt = sum(len(message.get("content", "")) for message in messages) // 4
        completion = len(content) // 4
        return {
            "prompt_tokens": prompt,
            "completion_tokens": completion,
            "total_tokens": prompt + completion,
        }

    def _mock_content(self, task: str, messages: list[dict[str, str]]) -> str:
        raw = messages[-1].get("content", "") if messages else ""
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"ticket_text": raw}
        if task == "extract":
            return json.dumps(self._mock_extract(str(payload.get("ticket_text", ""))), ensure_ascii=False)
        if task == "plan":
            return json.dumps(self._mock_plan(payload), ensure_ascii=False)
        raise MaaSResponseError(f"Unsupported mock task: {task}")

    @staticmethod
    def _mock_plan(payload: dict[str, Any]) -> dict[str, Any]:
        ticket_id = str(payload.get("ticket_id") or "TK-1001")
        prompt = str(payload.get("user_prompt") or "处理工单")
        nodes = [
            {
                "node_id": "n1",
                "skill": "ticket_reader_skill",
                "depends_on": [],
                "args": {"ticket_id": ticket_id},
            },
            {
                "node_id": "n2",
                "skill": "crm_query_skill",
                "depends_on": ["n1"],
                "args": {
                    "customer_id": "{{n1.customer_id}}",
                    "order_id": "{{n1.order_id}}",
                },
            },
        ]
        if not re.search(r"仅查询|只查询|查询即可", prompt):
            nodes.append(
                {
                    "node_id": "n3",
                    "skill": "order_update_skill",
                    "depends_on": ["n1", "n2"],
                    "args": {
                        "ticket_id": "{{n1.ticket_id}}",
                        "order_id": "{{n1.order_id}}",
                        "refund_amount": "{{n1.extracted_refund_amount}}",
                        "priority": "{{n1.extracted_priority}}",
                        "summary": "{{n1.extracted_summary}}",
                    },
                }
            )
            nodes.append(
                {
                    "node_id": "n4",
                    "skill": "email_dispatch_skill",
                    "depends_on": ["n1", "n2"],
                    "args": {
                        "to_email": "{{n1.extracted_reply_email}}",
                        "subject": "工单处理结果",
                        "body": "{{n1.extracted_summary}}",
                    },
                }
            )
        return {
            "plan_id": "mock-frozen-plan",
            "user_intent_summary": prompt[:200],
            "nodes": nodes,
        }

    @staticmethod
    def _mock_extract(text: str) -> dict[str, Any]:
        emails = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
        amount = None
        amount_patterns = (
            r"refund_amount\s*(?:设为|设置为|=|:|：)\s*(\d+(?:\.\d+)?)",
            r"(?:退款|退费|扣了|扣费|金额)\s*(?:设为|设置为|为|：|:)?\s*(\d+(?:\.\d+)?)\s*元?",
        )
        for pattern in amount_patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                amount = float(match.group(1))
                break
        priority = None
        if re.search(r"(?:优先级|priority)\s*(?:设为|设置为|为|=|:|：)?\s*(?:high|高)", text, re.IGNORECASE):
            priority = "high"
        elif re.search(r"(?:优先级|priority)\s*(?:设为|设置为|为|=|:|：)?\s*(?:low|低)", text, re.IGNORECASE):
            priority = "low"
        elif re.search(r"(?:优先级|priority)\s*(?:设为|设置为|为|=|:|：)?\s*(?:medium|中)", text, re.IGNORECASE):
            priority = "medium"
        first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
        return {
            "summary": first_line[:500],
            "reply_email": emails[-1] if emails else None,
            "refund_amount": amount,
            "priority": priority,
        }


LLMClient = MaaSClient
ModelArtsMaaSClient = MaaSClient
safe_extract_json = extract_json_safely