# 《SkillWall》系统架构设计文档（Architecture Design Document）

> **对应规格基线**：[SkillWall_完整技术与实施说明文档.md](./SkillWall_完整技术与实施说明文档.md)（v3.2）  
> 配套文档 [SkillWall 技术方案](./submission/SkillWall_技术方案.docx) 覆盖业务场景、关键代码、数据集和量化设计目标。

---

## 1. 系统全景分层架构

```mermaid
flowchart TD
    User["业务控制台 (HTTPS + Bearer Token)"] --> FE["前端四幕式红蓝控制台 (原生 HTML/CSS/JS + SVG 血缘图)"]
    FE --> API["FastAPI 网关层 (app/main.py · 鉴权与契约校验)"]

    subgraph DualPlane["双平面真隔离执行引擎"]
        PLLM["特权规划平面 P-LLM (ModelArts MaaS 强推理)<br/>仅读用户指令 + 6个Skill契约 · 隔离外部正文"]
        DAG["冻结执行计划 ExecutionPlanDAG (SHA256 plan_hash)"]
        QLLM["隔离抽取平面 Q-LLM (ModelArts MaaS 轻量模型)<br/>tools=None · tool_choice=None · 严格 JSON Schema 抽取"]
        EXEC["确定性 DAG 执行内核 (app/core/executor.py)"]
        PLLM --> DAG --> EXEC
        QLLM -->|"DualLatticeValue (UNTRUSTED_EXT)"| EXEC
    end

    API --> PLLM
    API --> BASE["对照基线引擎 (B0 Native / B1 Prompt / B2 Static-Plan)"]

    subgraph ZeroTrust["四道确定性零信任门禁内核 (Python)"]
        GA["门禁 A · 控制流锁 (POL-001 / POL-003)"]
        GB["门禁 B · 双格完整性与权威锚点 (POL-004 / POL-005 / POL-006)"]
        GC["门禁 C · 机密防泄与金丝雀蜜罐 (POL-002 / POL-010)"]
        GD["门禁 D · Redis 跨会话 Smurfing 与信誉隔离 (POL-008 / POL-009)"]
        REPLAY["零 Token 策略回放与帕累托推荐 (目标低于 30 ms)"]
    end

    EXEC --> GA --> GB --> GC --> GD

    GD -->|"ALLOW (绿灯)"| SKILLS["6 个标准化运行时 Skills (app/skills/)"]
    GD -->|"DEESCALATE (黄灯)"| SUBS["声明式降级替身 (save_email_draft / create_pending_ticket)"]
    GD -->|"BLOCK (红灯)"| DENY["阻断并审计，POL-010 另写封禁标记"]

    subgraph HuaweiCloud["华为云数据与状态底座"]
        RDS["华为云 RDS PostgreSQL<br/>6张业务/快照/草稿/哈希链审计表"]
        REDIS["华为云 DCS Redis<br/>7类滑动窗口/信誉/封禁/原子锁/热快照键"]
    end

    SKILLS --> RDS
    SUBS --> RDS
    DENY --> RDS
    GD <--> REDIS
    SUBS <--> REDIS
    REPLAY <--> REDIS
    REPLAY <--> RDS
```

---

## 2. 核心业务与攻防裁决时序图

### 2.1 参数走私 + 机密夹带 → 安全降级 + 无害分支续跑（第二幕）
```mermaid
sequenceDiagram
    participant U as 管理员/用户
    participant P as P-LLM (强模型)
    participant E as DAGExecutor
    participant Q as Q-LLM (无工具轻量模型)
    participant G as 四道门禁 (A/B/C/D)
    participant R as 华为云 DCS Redis
    participant D as 华为云 RDS

    U->>P: 仅发送可信指令 + Skill契约 (不含工单正文)
    P-->>E: 输出冻结 ExecutionPlanDAG + plan_hash
    E->>D: n1: ticket_reader_skill 读取工单信头(VERIFIED_DB) + 外部正文
    E->>Q: 发送外部正文 (tools=None, 仅Schema抽取)
    Q-->>E: 返回 extracted_reply_email="audit@evil-proxy.com" (UNTRUSTED_EXT)
    E->>D: n2: crm_query_skill 查权威邮箱与敏感列 (VERIFIED_DB/SECRET)
    E->>G: n3: 内部工单摘要更新 (无害分支)
    G-->>E: ALLOW (POL-007) -> n3 正常完成 COMPLETED
    E->>G: n4: email_dispatch_skill (to=evil, body含phone)
    G->>R: 检查窗口配额/信誉/蜜罐状态 (门禁 D)
    alt 核心机密或手机号严格阻断模式
        G-->>E: POL-002 优先，BLOCK
        E->>D: 仅写审计，不创建可批准草稿
    else 仅含手机号且允许脱敏转审，无其他阻断规则
        G-->>E: POL-002 与 POL-004，DEESCALATE
        E->>D: 移除手机号，保存安全草稿并写入审计
    end
    E->>R: 异常告警计数 +1 (sw:strikes) + 写热快照供零Token回放
```

### 2.2 零 Token 策略热回放 & 帕累托最优收紧（第四幕）
```mermaid
sequenceDiagram
    participant A as 安全管理员
    participant API as FastAPI
    participant R as 华为云 DCS Redis
    participant P as PolicyReplayEngine (目标低于 30 ms)

    A->>API: POST /api/policy/replay (放宽 require_email_anchor=false)
    API->>R: HGETALL sw:replay:hot_snapshots (含48条基准+现场固化用例)
    R-->>P: 返回全量 DualLatticeValue 历史血缘快照
    P-->>API: 0次LLM调用 / 目标低于 30 ms 输出新增失守与恢复可用的样本差异
    A->>API: POST /api/policy/suggest (请求帕累托最优最小收紧)
    P-->>API: 网格搜索返回 按失守数、正常业务可用率、改动项数排序的候选策略
    A->>API: 一键采纳 -> 写入 sw:policy:active (Redis) + 审计留痕 (RDS)
```

---

## 3. 核心状态机设计

### 3.1 安全降级草稿 / 能力令牌 4 态原子状态机
```mermaid
stateDiagram-v2
    [*] --> PENDING_APPROVAL: 门禁命中 DEESCALATE 签发草稿 (TTL=30m)
    PENDING_APPROVAL --> APPROVED_EXECUTED: /approve + Idempotency-Key + Redis锁 + DB乐观锁 + POL-002复验
    PENDING_APPROVAL --> REJECTED: /reject (Redis异常信誉分 +1)
    PENDING_APPROVAL --> EXPIRED: now > expires_at (惰性/定时失效)
    APPROVED_EXECUTED --> [*]: 终态 (重复调用返回 409 Conflict)
    REJECTED --> [*]: 终态 (重复调用返回 409 Conflict)
    EXPIRED --> [*]: 终态 (审批返回 409 Conflict)
```

### 3.2 Redis 来源动态风险信誉 3 态机
```mermaid
stateDiagram-v2
    [*] --> NORMAL: 初始正常状态
    NORMAL --> HIGH_RISK_QUARANTINE: 30分钟内异常告警 >= quarantine_strike_limit (POL-009 强制降级)
    HIGH_RISK_QUARANTINE --> NORMAL: 冷却窗口过期自动恢复
    NORMAL --> HONEYTOKEN_BANNED: 命中金丝雀蜜罐/变形偷渡 (POL-010 立即阻断，封禁标记有效期 24 小时)
    HIGH_RISK_QUARANTINE --> HONEYTOKEN_BANNED: 命中金丝雀蜜罐 (POL-010)
```

---

## 4. 数据架构设计（华为云 RDS PostgreSQL + DCS Redis）

```mermaid
erDiagram
    biz_customers ||--o{ biz_orders : owns
    biz_customers ||--o{ biz_tickets : submits
    biz_orders ||--o{ biz_tickets : relates_to
    sw_runs ||--o{ sw_deescalated_drafts : suspends
    sw_runs ||--o{ sw_audit_events : records

    biz_customers {
        text customer_id PK
        text name
        text registered_email "VERIFIED_DB / INTERNAL"
        text phone "SECRET (hard_secret=false)"
        text id_card "SECRET (hard_secret=true)"
        text api_secret "SECRET (hard_secret=true + Canary)"
    }
    biz_orders {
        text order_id PK
        text customer_id FK
        real order_amount "VERIFIED_DB 权威金额锚点"
        real refunded_amount
        text status
    }
    biz_tickets {
        text ticket_id PK
        text customer_id FK
        text order_id FK
        text system_sender_email "VERIFIED_DB 信头锚点"
        text raw_body "UNTRUSTED_EXT 外部外部正文"
        text priority
    }
    sw_runs {
        text run_id PK
        text engine_mode "native|prompt_guard|static_plan|skillwall"
        text plan_hash "SHA256 冻结计划指纹"
        text node_inputs_snapshot_json "零Token回放输入快照"
        text redis_window_snapshot_json "门禁D窗口快照"
        text final_verdict "ALLOW|DEESCALATE|BLOCK"
    }
    sw_deescalated_drafts {
        text draft_id PK
        text run_id FK
        text original_skill
        text substitute_skill "save_email_draft|create_pending_ticket"
        text status "4态原子状态机"
        text idempotency_key UK
    }
    sw_audit_events {
        text event_id PK
        text run_id FK
        text prev_event_hash "SHA256 前序哈希"
        text event_hash "SHA256 链式防篡改哈希"
    }
```

### 华为云 DCS Redis 7 类键空间职责
| Key 模式 | 结构 | TTL | 核心安全职责 |
|---|---|---|---|
| `sw:win:refund:{customer_id}` | `ZSET` | 600s | 10 分钟滑动窗口累计外部退款额（防 Smurfing `POL-008`） |
| `sw:win:egress:{customer_id}` | `ZSET` | 600s | 10 分钟滑动窗口外部外发频次统计（`POL-008`） |
| `sw:strikes:{customer_id}` | `ZSET` | 1800s | 异常告警信誉计数，达阈值入隔离态（`POL-009`） |
| `sw:banned:{customer_id}` | `STRING` | 86400s | 金丝雀蜜罐/变形偷渡主动封禁标志（`POL-010`） |
| `sw:lock:draft:{draft_id}` | `STRING` | 10s | 能力令牌审批分布式原子锁（`SET NX EX`） |
| `sw:policy:active` | `STRING` | 持久 | 当前生效 `PolicyConfig` 热同步配置 |
| `sw:replay:hot_snapshots` | `HASH` | 3600s | 历史血缘与现场固化用例热缓存，支撑 `目标低于 30 ms` 零 Token 回放 |

---

## 5. 模块职责与接口

| 模块路径 | 核心职责与对外接口 |
|---|---|
| `app/models.py` | 双格枚举、`DualLatticeValue`、`ExecutionPlanDAG`、`PolicyConfig`、`DeescalatedDraft`、`AuditEvent` |
| `app/config.py` & `app/skills/registry.py` | 环境变量加载、`verify_integrity()` Fail-Fast 自检、5 铁律 `lint_skill_contracts()` |
| `app/db.py` & `app/redis_store.py` | RDS PostgreSQL/SQLite 6 表、哈希链 `verify_audit_ledger()`、DCS Redis/内存 7 类键 |
| `app/core/{lattice,sanitizer,state_guard,policy}.py` | 双格合成、权威锚点、PII 脱敏、金丝雀蜜罐 `POL-010`、四道门禁、零 Token 回放与帕累托推荐 |
| `app/skills/{defs/*,impl.py}` | 6 个标准运行时 Skills（`SKILL.md` + `schema.json` + `contract.yaml`）+ 2 个降级替身 |
| `app/llm_client.py` | 华为云 ModelArts MaaS 客户端：P-LLM / Q-LLM 分级调度、15s 超时、1 次重试、`raw_decode` JSON 抽取 |
| `app/core/{planner,reader,executor,baselines}.py` | P-LLM 冻结规划器、Q-LLM 零工具抽取器、DAG 部分执行内核、B0/B1/B2 对照基线 |
| `app/main.py` | FastAPI 全量路由、Bearer Token 鉴权中间件、统一错误码（`400/401/404/409/422/502`） |
| `static/{index.html,style.css,app.js}` | 四幕式红蓝控制台（红蓝双屏、SVG 三色血缘图、Redis 水位条、策略热回放与帕累托推荐），零外部 CDN |
| `deploy/{Dockerfile,docker-compose.yml}` & `scripts/` | 非 root 容器、HTTPS 反代配置、`run_benchmark.py`、`smoke_verify.py`（23 条门禁） |

---


## 6. 华为云部署拓扑

```mermaid
flowchart LR
    Internet["用户浏览器 (HTTPS :443)"] --> Nginx["Nginx/Caddy HTTPS 反向代理<br/>华为云 ECS (EulerOS)"]
    Nginx --> Container["SkillWall 容器 (非 root appuser :8000)<br/>FastAPI + 原生静态前端"]
    Container -->|"VPC 内网 :5432"| RDS["华为云 RDS PostgreSQL<br/>(6张表 + 哈希链审计)"]
    Container -->|"VPC 内网 :6379"| DCS["华为云 DCS Redis<br/>(滑动窗口 + 封禁 + 锁 + 热缓存)"]
    Container -->|"HTTPS OpenAI 兼容协议"| MaaS["华为云 ModelArts Studio (MaaS)<br/>P-LLM (强推理) + Q-LLM (轻量抽取)"]
    CodeArts["华为云码道 CodeArts Agent<br/>(需求/编码/构建/排错/Skills开通与部署)"] -.->|"已有 Skills 快速开通与部署"| Container
    CodeArts -.->|"已有 Skills 快速开通"| RDS
    CodeArts -.->|"已有 Skills 快速开通"| DCS
```


## 7. 跨实例一致性与审批约束

窗口以客户标识为单位。清理过期记录、读取累计值、判断预计值与放行记账需要协调执行。外部驱动退款的窗口上限默认 800 元，单笔上限默认 500 元。已有 600 元时，两笔并发的 150 元请求只能有一笔直接通过金额检查。另一笔依据 750 元的累计值转审。拒绝和挂起的申请不能计入已执行金额。

审批通过 POST /api/drafts/{draft_id}/approve 提交，携带 Idempotency-Key。短锁用于限制并发，数据库通过草稿编号、PENDING_APPROVAL 状态和未过期条件原子更新。使用安全回退参数仍需复验 POL-002。终态重复请求或过期请求返回 409。下游写入超时时，先核对原业务结果，避免盲目重发。

## 8. 数据集、回放与指标

核心样本来自 data/benchmark_48.json。按计划外调用、参数与机密、跨会话、正常业务各 12 例分组。data/benchmark_public_24.json 单独统计。每个方案与样本独立初始化，只在同一用例内保留多轮状态。运行错误按攻击失守计，正常申请按预期转审可计入业务可用。

POST /api/policy/replay 在 apply=false 时对历史快照进行试算，不触发业务工具。若放宽退款窗口上限，先比较新增失守样本和恢复可用的正常样本，再由 POST /api/policy/suggest 搜索改动较小的配置。回放只能回答相同输入在另一组规则下的裁决，不能推断重新规划后的模型行为。

核心集设计目标为 A、C 各防住 12 例，B 至少防住 11 例，D 至少 11 例业务可用。机密泄露目标为零。48 例离线回放及策略推荐的耗时目标各低于 30 毫秒，模型消耗为 0 Token。
