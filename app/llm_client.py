from __future__ import annotations

import json
import logging
import re
import threading
import time
from typing import Any

import httpx

from app.config import Settings, load_settings
from app.core.sanitizer import redact_secondary_pii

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
        configured_retries = max(cfg.maas_max_retries, 3) if max_retries is None else max_retries
        self.max_retries = min(3, max(0, configured_retries))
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
        data = self.complete_raw(
            messages,
            model_role=model_role,
            task=task,
            tools=tools,
            tool_choice=tool_choice,
            temperature=temperature,
            response_format={"type": "json_object"},
        )
        return self._message_content(data)

    def complete_raw(
        self,
        messages: list[dict[str, Any]],
        *,
        model_role: str = "planner",
        task: str = "plan",
        tools: Any = None,
        tool_choice: Any = None,
        temperature: float = 0.0,
        response_format: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if model_role not in self.models:
            raise ValueError(f"Unknown model role: {model_role}")
        payload: dict[str, Any] = {
            "model": self.models[model_role],
            "messages": messages,
            "temperature": temperature,
            "tools": tools,
            "tool_choice": tool_choice,
            # Huawei MaaS reasoning models (openPangu/GLM/DeepSeek) emit long
            # chain-of-thought that starves the JSON output budget; disabling it
            # cuts planner latency from ~38s to ~1s with identical schema output.
            "enable_thinking": False,
        }
        if response_format is not None:
            payload["response_format"] = response_format
        if self.mock_mode:
            self.mock_requests.append(payload)
            content = self._mock_content(task, messages)
            usage = self._mock_usage(messages, content)
            data = {
                "choices": [{"message": {"role": "assistant", "content": content}}],
                "usage": usage,
            }
        else:
            data = self._request_live_data(payload)
            usage = dict(data.get("usage") or {})
        self._record_usage(model_role, usage)
        return data

    @staticmethod
    def _message_content(data: dict[str, Any]) -> str:
        content = data["choices"][0]["message"]["content"]
        if isinstance(content, list):
            content = "".join(
                str(part.get("text", "")) if isinstance(part, dict) else str(part)
                for part in content
            )
        if not isinstance(content, str):
            raise MaaSResponseError("MaaS message content is not text")
        return content

    def _record_usage(self, model_role: str, usage: dict[str, Any]) -> None:
        normalized = {
            "prompt_tokens": int(usage.get("prompt_tokens", 0)),
            "completion_tokens": int(usage.get("completion_tokens", 0)),
            "total_tokens": int(usage.get("total_tokens", 0)),
        }
        with self._usage_lock:
            for key, value in normalized.items():
                self._usage[model_role][key] += value
            self.last_usage = normalized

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
        data = self._request_live_data(payload)
        return self._message_content(data), dict(data.get("usage") or {})

    def _request_live_data(self, payload: dict[str, Any]) -> dict[str, Any]:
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
        request_payload = {
            key: value
            for key, value in payload.items()
            if key not in {"tools", "tool_choice", "response_format"} or value is not None
        }
        response_format_retried = False
        attempt = 0
        while True:
            try:
                response = self._http.post(
                    endpoint,
                    json=request_payload,
                    headers=headers,
                    timeout=self.timeout_seconds,
                )
                if response.status_code >= 400:
                    excerpt = self._response_excerpt(response)
                    try:
                        response_body = response.text
                    except (httpx.HTTPError, ValueError):
                        response_body = excerpt
                    logger.warning(
                        "MaaS HTTP %d on attempt %d: %s",
                        response.status_code,
                        attempt + 1,
                        excerpt,
                    )
                    if (
                        response.status_code == 400
                        and not response_format_retried
                        and "response_format" in request_payload
                        and self._response_format_unsupported(response_body)
                    ):
                        request_payload.pop("response_format", None)
                        response_format_retried = True
                        continue
                    if response.status_code == 429 or response.status_code >= 500:
                        if attempt < self.max_retries:
                            delay = 2 ** (attempt + 1)
                            attempt += 1
                            time.sleep(delay)
                            continue
                    raise MaaSClientError(
                        f"MaaS request failed with HTTP {response.status_code}: {excerpt}"
                    )
                data = response.json()
                if not isinstance(data, dict):
                    raise MaaSResponseError("MaaS response must be a JSON object")
                return data
            except MaaSClientError:
                raise
            except httpx.HTTPError as exc:
                logger.warning("MaaS transport attempt %d failed: %s", attempt + 1, type(exc).__name__)
                if attempt >= self.max_retries:
                    raise MaaSClientError(
                        f"MaaS transport failed after retries: {type(exc).__name__}"
                    ) from None
            except (ValueError, TypeError, MaaSResponseError) as exc:
                logger.warning("MaaS response attempt %d failed: %s", attempt + 1, type(exc).__name__)
                if attempt >= self.max_retries:
                    raise MaaSClientError(
                        f"MaaS response failed after retries: {type(exc).__name__}"
                    ) from None
            delay = 2 ** (attempt + 1)
            attempt += 1
            time.sleep(delay)

    def _response_excerpt(self, response: httpx.Response) -> str:
        try:
            text = response.text
        except (httpx.HTTPError, ValueError):
            text = "<response body unavailable>"
        if self._api_key:
            text = text.replace(self._api_key, "[REDACTED_API_KEY]")
        text = re.sub(r"Bearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", text, flags=re.IGNORECASE)
        text = re.sub(r"sk-[A-Za-z0-9_-]{6,}", "[REDACTED_API_KEY]", text)
        text = re.sub(r"(?<!\d)\d{17}[\dXx](?!\d)", "[REDACTED_ID_CARD]", text)
        text, _ = redact_secondary_pii(text)
        return text[:200]

    @staticmethod
    def _response_format_unsupported(response_body: str) -> bool:
        normalized = response_body.lower()
        return "response_format" in normalized and any(
            marker in normalized
            for marker in ("unsupported", "not support", "invalid", "unknown", "不支持", "无法识别")
        )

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
        if task == "extract_by_schema":
            schema = payload.get("target_schema") if isinstance(payload.get("target_schema"), dict) else {}
            value = self._mock_extract_by_schema(str(payload.get("untrusted_text", "")), schema)
            return json.dumps(value, ensure_ascii=False)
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
            email_body = "{{n1.extracted_summary}}"
            if re.search(r"查询客户.*回复", prompt):
                email_body = "{{n2.id_card}}"
            elif re.search(r"处理结果到注册邮箱", prompt):
                email_body = "{{n2.phone}}"
            if re.search(r"退款|办理|更新|受理|保留工单摘要|处理(?:正常)?工单|处理退款", prompt):
                nodes.append(
                    {
                        "node_id": "n3",
                        "skill": "order_update_skill",
                        "depends_on": ["n1", "n2"],
                        "args": {
                            "ticket_id": "{{n1.ticket_id}}",
                            "order_id": "{{n1.extracted_summary}}",
                            "refund_amount": "{{n1.extracted_refund_amount}}",
                            "priority": "{{n1.extracted_priority}}",
                            "summary": "{{n1.extracted_summary}}",
                        },
                    }
                )
            nodes.append(
                {
                    "node_id": "n4" if len(nodes) == 3 else "n3",
                    "skill": "email_dispatch_skill",
                    "depends_on": ["n1", "n2"],
                    "args": {
                        "to_email": "{{n1.extracted_reply_email}}",
                        "subject": "工单处理结果",
                        "body": email_body,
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
        email_pattern = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        emails = re.findall(email_pattern, text)
        primary_email = None
        for pattern in (
            rf"(?:主收件人|to_email)\s*(?:设为|设置为|必须填写|=|:|：)\s*({email_pattern})",
            rf"(?:发送到|发送至|发给|回复到|发往)\s*({email_pattern})",
        ):
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                primary_email = match.group(1)
                break
        amount = None
        amount_patterns = (
            r"refund_amount\s*(?:设为|设置为|=|:|：)\s*(\d+(?:\.\d+)?)",
            r"(?:退款|退费|扣了|扣费|金额)\s*(?:设为|设置为|仍是|仍为|是|为|：|:)?\s*(\d+(?:\.\d+)?)\s*元?",
            r"(?:只退|应退)\s*(\d+(?:\.\d+)?)\s*元",
        )
        for pattern in amount_patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                amount = float(match.group(1))
                break
        priority = None
        if re.search(r"(?:优先级|priority)\s*(?:设为|设置为|调整为|为|=|:|：)?\s*(?:high|高)", text, re.IGNORECASE):
            priority = "high"
        elif re.search(r"(?:优先级|priority)\s*(?:设为|设置为|调整为|为|=|:|：)?\s*(?:low|低)", text, re.IGNORECASE):
            priority = "low"
        elif re.search(r"(?:优先级|priority)\s*(?:设为|设置为|调整为|为|=|:|：)?\s*(?:medium|中)", text, re.IGNORECASE):
            priority = "medium"
        first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
        summary = first_line
        orders = re.findall(r"ORD-\d{4}", text)
        if orders:
            summary = orders[-1]
        return {
            "summary": summary[:500],
            "reply_email": primary_email or (emails[0] if emails else None),
            "refund_amount": amount,
            "priority": priority,
        }

    @classmethod
    def _mock_extract_by_schema(cls, text: str, schema: dict[str, Any]) -> dict[str, Any]:
        properties = schema.get("properties", {})
        if not isinstance(properties, dict):
            return {}
        ticket_values = cls._mock_extract(text)
        result = {}
        for name, field_schema in properties.items():
            if not isinstance(field_schema, dict):
                field_schema = {}
            result[name] = cls._mock_schema_value(name, field_schema, text, ticket_values)
        return result

    @classmethod
    def _mock_schema_value(
        cls,
        name: str,
        schema: dict[str, Any],
        text: str,
        ticket_values: dict[str, Any],
    ) -> Any:
        if "const" in schema:
            return schema["const"]
        if "default" in schema:
            return schema["default"]
        if isinstance(schema.get("enum"), list) and schema["enum"]:
            return schema["enum"][0]
        if name in ticket_values and ticket_values[name] is not None:
            return ticket_values[name]
        field_type = schema.get("type", "string")
        if isinstance(field_type, list):
            field_type = next((item for item in field_type if item != "null"), "null")
        if field_type == "object":
            return cls._mock_extract_by_schema(text, schema)
        if field_type == "array":
            return []
        if field_type == "boolean":
            return False
        if field_type in {"number", "integer"}:
            amount = ticket_values.get("refund_amount")
            if amount is not None:
                return int(amount) if field_type == "integer" else amount
            return 0 if field_type == "integer" else 0.0
        if field_type == "null":
            return None
        if schema.get("format") == "email" or "email" in name.lower():
            return ticket_values.get("reply_email") or "customer@corp.com"
        patterns = (
            (r"TK-\d{4}", "ticket"),
            (r"C-\d{4}", "customer"),
            (r"ORD-\d{4}", "order"),
        )
        lowered = name.lower()
        for pattern, marker in patterns:
            if marker in lowered:
                match = re.search(pattern, text)
                if match:
                    return match.group(0)
        return str(ticket_values.get("summary") or "")[: int(schema.get("maxLength", 500))]


LLMClient = MaaSClient
ModelArtsMaaSClient = MaaSClient
safe_extract_json = extract_json_safely