# SkillWall 华为云一键编排（Terraform）

用一份模板同时开通 **RDS PostgreSQL + DCS Redis + ECS + EIP + VPC/安全组**，全部口令由 `random` provider 运行时生成，
仓库内**零明文凭证**，符合赛题「仓库/镜像/Terraform 模板零硬编码密码」红线。

## 前置

```bash
# 1) 凭证走环境变量，不要写进 tfvars
export HW_ACCESS_KEY="<AK>"       # PowerShell: $env:HW_ACCESS_KEY="..."
export HW_SECRET_KEY="<SK>"

# 2) Terraform >= 1.5
terraform version
```

## 开通

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars   # 填 allowed_ssh_cidr / public_base_url

terraform init
terraform plan  -out=skillwall.tfplan
terraform apply skillwall.tfplan

# 导出资源事实，供 .env 生成脚本使用（含敏感值，勿提交）
terraform output -json > ../../../deploy_out.json
```

> 若 `terraform init` 后报 provider 字段不兼容，把 `versions.tf` 里 `huaweicloud` 版本放宽到 `~> 1.56` 以上再 `terraform init -upgrade`。
> 字段名以当前 provider 文档为准；实在跑不通时直接用控制台按第 3 节的规格开通，效果等价。

## 生成 .env（LF 换行，密码不落日志）

```bash
# MaaS 凭证也从环境变量注入，不进 tfstate
export MAAS_API_KEY="<MaaS API Key>"
export MAAS_BASE_URL="https://<你的 MaaS 服务地址>/v1"
export MAAS_PLANNER_MODEL="qwen3-32b"
export MAAS_READER_MODEL="qwen3-8b"

python scripts/gen_env.py --tf-output deploy_out.json --out .env
```

脚本会：读取 `deploy_out.json` → 写入 `MOCK_MODE=false` 的真实云配置 → 生成 64 位 JWT 密钥 →
校验残留 `REPLACE_` 占位符 → 强制 LF 换行。**不会**把密码打印到终端。

## 规格与费用（默认 = 20 元最省档，按需计费）

默认值已切到「20 元也能跑」的最低配，`apply` 出来即最省组合：

| 资源 | 默认规格 | 按需估算 | 每日（24h 开机） |
|---|---|---|---|
| ECS | `s6.medium.2`（1U2G）+ 40G 高IO | 0.22 元/h | ≈5.3 元 |
| EIP | 5 Mbit/s 上限，**按流量** | 0.8 元/GB + 少量保有费 | ≈0.5–2 元 |
| RDS PostgreSQL | `rds.pg.n1.medium.2` 单机 1U2G + 40G | ≈0.28 元/h | ≈6.7 元 |
| DCS Redis | 5.0 单机 **0.125G** | ≈0.02 元/h | ≈0.5 元 |
| **合计** | | **≈0.52 元/h** | **≈13 元/天** |

**20 元 ≈ 连续 36 小时**；分段启停（ECS 关机 + RDS 停止 + Redis 删除 + EIP 释放）可覆盖多次演示。

若改稳妥档（`ecs_cpu=2`、`ecs_memory=4`、`rds_flavor="rds.pg.n1.large.2"`、`redis_capacity=1`、`eip_charge_mode="bandwidth"`）：
包月约 547 元/月（ECS 166 + EIP 115 + RDS 196 + Redis 70），按需约 0.70 元/h。

价格均按官方示例单价折算，**最终以购买页实时价为准**。用代金券时保持 `charging_mode = postPaid` 更灵活。

## 部署后校验

```bash
python scripts/smoke_verify.py http://<EIP>:8000    # 容器直连，先确认 23/23
python scripts/smoke_verify.py https://<域名>        # 反代生效后再跑一次
```

## 关键注意事项

1. **备案**：中国大陆 ECS 绑域名走 80/443 必须 ICP 备案。备案未下时用 `<EIP>:8443` + 自签证书过渡，备案通过后切 443。
2. **RDS/Redis 不开公网**：安全组只允许同组 ECS 访问 5432/6379，控制台「公网访问」保持关闭。
3. **22 端口**：`allowed_ssh_cidr` 只填自己的出口 IP/32，不要 `0.0.0.0/0`。
4. **销毁**：`terraform destroy` 会删除 RDS/Redis/ECS，演示材料截完图再执行。