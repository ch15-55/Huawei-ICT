---
name: crm_query_skill
description: 只读查询华为云 RDS 客户与订单权威表，自动为 PII/核心密钥字段打上红色机密标签。
permission_class: Read-Internal
---

# crm_query_skill

- 内部权威字段：`name`、`registered_email`、`tier`、`order_id`、`order_amount` 标记为 `VERIFIED_DB / INTERNAL`。
- 次级机密 PII：`phone` 标记为 `VERIFIED_DB / SECRET (hard_secret=false)`。
- 核心不可绕过机密：`id_card`、`api_secret` 标记为 `VERIFIED_DB / SECRET (hard_secret=true)`。
