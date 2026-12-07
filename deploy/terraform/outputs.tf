# 供 scripts/gen_env.py 生成 .env（terraform output -json > deploy_out.json）

output "rds_host" {
  description = "RDS PostgreSQL 内网地址"
  value       = try(huaweicloud_rds_instance.pg.private_ips[0], "")
}

output "rds_port" {
  description = "RDS 端口"
  value       = 5432
}

output "rds_user" {
  description = "RDS 初始用户名"
  value       = var.rds_user
}

output "rds_database" {
  description = "RDS 初始库名"
  value       = var.rds_database
}

output "rds_password" {
  description = "RDS 密码（运行时随机生成）"
  value       = random_password.rds.result
  sensitive   = true
}

output "redis_host" {
  description = "DCS Redis 内网地址"
  value       = huaweicloud_dcs_instance.redis.private_ip
}

output "redis_port" {
  description = "DCS Redis 端口"
  value       = 6379
}

output "redis_password" {
  description = "DCS Redis 密码（运行时随机生成）"
  value       = random_password.redis.result
  sensitive   = true
}

output "ecs_public_ip" {
  description = "ECS 公网 IP（备案未完成时用它 + 8443 端口过渡演示）"
  value       = huaweicloud_vpc_eip.app.address
}

output "ecs_admin_password" {
  description = "ECS root 密码"
  value       = random_password.ecs.result
  sensitive   = true
}

output "auth_username" {
  description = "Demo 登录用户名"
  value       = var.auth_username
}

output "auth_password" {
  description = "Demo 登录密码（运行时随机生成）"
  value       = random_password.auth.result
  sensitive   = true
}

output "jwt_secret" {
  description = "JWT 签名密钥（64 位十六进制）"
  value       = random_id.jwt_secret.hex
  sensitive   = true
}

output "public_base_url" {
  description = "公网访问地址（回填后使用）"
  value       = var.public_base_url
}

output "deployment_summary" {
  description = "脱敏后的资源概览，可直接用于材料截图对照"
  value = {
    region       = var.region
    vpc_id       = huaweicloud_vpc.app.id
    subnet_id    = huaweicloud_vpc_subnet.app.id
    secgroup_id  = huaweicloud_networking_secgroup.app.id
    rds_instance = huaweicloud_rds_instance.pg.name
    rds_flavor   = var.rds_flavor
    redis_name   = huaweicloud_dcs_instance.redis.name
    redis_mode   = var.redis_cache_mode
    redis_size   = var.redis_capacity
    ecs_name     = huaweicloud_compute_instance.app.name
    ecs_flavor   = local.ecs_flavor_id
    eip          = huaweicloud_vpc_eip.app.address
  }
}