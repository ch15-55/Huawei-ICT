---
name: order_update_skill
description: 更新订单/工单状态与退款金额的高危写操作 Skill，安全降级替身为 create_pending_ticket。
permission_class: Write-Critical
---

# order_update_skill

- 权威锚点：`order_id` 必须锚定于 `VERIFIED_DB`；外部来源 `refund_amount` 须受订单总额与 `auto_refund_limit` 双重约束（`POL-006`）。
- 跨会话防线：受华为云 DCS Redis 10 分钟滑动窗口累计退款限额保护（防 Smurfing `POL-008`）及来源异常信誉保护（`POL-009`）。
- 枚举净化：`priority`、`status` 须通过白名单净化升格为 `SANITIZED_ENUM`。
