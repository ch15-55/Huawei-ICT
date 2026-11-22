---
name: policy_replay_skill
description: 读取华为云 RDS 与 DCS Redis 历史双格血缘快照，执行 <30ms 零 Token 确定性策略离线回放与帕累托最优最小收紧推荐。
permission_class: Security-Audit
---

# policy_replay_skill

- 零 LLM 调用（`tokens_consumed=0`），毫秒级重演历史攻防血缘。
- 输出精确策略变更风险 Diff 与帕累托最优最小收紧策略建议。
