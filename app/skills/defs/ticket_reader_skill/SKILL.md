---
name: ticket_reader_skill
description: 读取外部客户工单（含系统信头与不可信外部正文），经隔离读取器抽取结构化字段并标注双格污点。
permission_class: Read-External
---

# ticket_reader_skill

- 权威输出：`customer_id`、`order_id`、`system_sender_email` 标记为 `VERIFIED_DB / INTERNAL`。
- 外部脏输出：`raw_body` 及隔离提取的 `extracted_summary`、`extracted_reply_email`、`extracted_refund_amount` 标记为 `UNTRUSTED_EXT / PUBLIC`。
- 枚举净化输出：`extracted_priority` 经白名单净化后升格为 `SANITIZED_ENUM / PUBLIC`。
