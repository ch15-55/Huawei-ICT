---
name: email_dispatch_skill
description: 外部邮件发送高危 Skill，受门禁 B/C/D 严格保护，安全降级替身为 save_email_draft。
permission_class: Write-External
---

# email_dispatch_skill

- 权威锚点：`to_email` 必须 `>= VERIFIED_DB`，否则触发 `POL-004` 降级为 `save_email_draft`。
- 机密防泄：严禁 `SECRET` 流出（`POL-002`）及变形/金丝雀偷渡（`POL-010`）。
- 出口净检：禁止夹带未授权钓鱼外链或凭证特征（`POL-005`）。
