# SkillWall —— 面向 Agent/Skills 生态的双格信息流隔离、跨会话熔断与零 Token 策略演化网关

> **第十一届华为 ICT 大赛 · 中国创新赛 · 赛题 1：基于华为云产品打造 AI 创新应用（中国区）**  
> **开发与交付底座**：华为云码道（CodeArts 代码智能体） + 华为云 ModelArts Studio（MaaS） + 华为云 RDS PostgreSQL + 华为云 DCS Redis + 华为云 ECS

---

## 核心文档（Single Source of Truth）

- 完整架构、形式化安全规范、6 个运行时业务 Skills、双层 Skills 分工、API 契约、6 张 RDS 表 + 7 类 Redis 键、48 条四子集评测方案、23 条验收门禁、官方《作品信息收集表》映射及**码道 5 阶段可直接复制的执行指令包**，请见：
  - **[SkillWall_完整技术与实施说明文档.md](./SkillWall_完整技术与实施说明文档.md)**

---

## 五大原创核心机制 + 三项高壁垒微创新

1. **双平面真隔离与分级推理**：P-LLM（强推理模型）在零外部脏数据接触下编译冻结 JSON DAG；Q-LLM（轻量高速模型）物理无工具权限做严格 Schema 抽取，兼具安全隔离与 Token 降本（≥ 35%）。
2. **双格污点追踪 + 权威锚点核验（打穿 CaMeL 参数走私盲区）**：字段级追踪「完整性格 × 机密性格」，将 `to_email`、`order_id`、`refund_amount` 强制锚定于系统信头与华为云 RDS 权威库。
3. **声明式契约驱动的最小权限安全降级**：高危 Skill 注册安全替身（`email_dispatch_skill → save_email_draft`，`order_update_skill → create_pending_ticket`），高危分支挂起为带血缘与幂等键的待审草稿，无害分支照常执行，实现 **0 核心泄露 + 0 业务中断**。
4. **基于华为云 DCS Redis 的跨会话滑动窗口防分片走私（Smurfing）与动态信誉熔断**：拦截连续多轮小额拆分退款与高频探针攻击（`POL-008` / `POL-009`）。
5. **零 Token 确定性策略离线回放 + 帕累托最优最小收紧推荐 + 现场反例一键固化**：基于 RDS/Redis 历史血缘热快照，**< 30 ms、0 次大模型调用** 重演全量攻防输出风险 Diff，并给出帕累托最优收紧方案。
6. **三项高壁垒微创新**：Base64/Hex/拆分变形还原与金丝雀蜜罐探针主动封禁（`POL-010`）、密码学哈希链防篡改审计账本（`GET /api/audit/verify`）、Skill 安全契约左移体检器（`GET /api/skills/lint`）。

---

## 快速上手（在华为云码道 CodeArts Agent 中启动开发）

1. 在**华为云码道（CodeArts 代码智能体）**中打开本仓库；
2. 依次复制 **[SkillWall_完整技术与实施说明文档.md](./SkillWall_完整技术与实施说明文档.md)** 第 16 章中的 **阶段 1 ~ 阶段 5 执行指令**，按阶段开发、自测、开通关联华为云 RDS/Redis 并快速部署至 ECS；
3. 按第 12.1 节清单，在「需求理解 → 代码生成 → 项目构建 → 问题修复 → 部署上线」5 个环节随手留存带时间戳的码道操作截图，支撑初赛材料提交。

---

## 安全声明

- 本仓库严禁提交任何 `.env`、真实 API Key、RDS/Redis/ECS 密码、AK/SK 或私钥文件；
- 环境变量模板见 `.env.example`（统一 LF 换行）。
