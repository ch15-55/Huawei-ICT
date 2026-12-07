# SkillWall 一键编排变量（全部可覆盖，零硬编码密码）
# 用法：cp terraform.tfvars.example terraform.tfvars 后按需修改（*.tfvars 已被 .gitignore 忽略）

variable "region" {
  description = "华为云区域 ID，推荐华北-北京四"
  type        = string
  default     = "cn-north-4"
}

variable "project_name" {
  description = "资源名前缀"
  type        = string
  default     = "skillwall"
}

variable "availability_zone" {
  description = "主可用区"
  type        = string
  default     = "cn-north-4a"
}

variable "availability_zone_secondary" {
  description = "Redis 主备模式的备可用区（cache_mode=ha 时生效）"
  type        = string
  default     = "cn-north-4b"
}

variable "vpc_cidr" {
  description = "VPC 网段"
  type        = string
  default     = "192.168.0.0/16"
}

variable "subnet_cidr" {
  description = "子网网段"
  type        = string
  default     = "192.168.1.0/24"
}

# ---------------------------------------------------------------------------
# ECS
# ---------------------------------------------------------------------------

variable "ecs_flavor_id" {
  description = "ECS 规格 ID；留空则按 ecs_cpu/ecs_memory 自动查询（推荐 s6.large.2 = 2U4G）"
  type        = string
  default     = ""
}

variable "ecs_cpu" {
  description = "自动查询规格时的 vCPU 数（默认 1，最省）"
  type        = number
  default     = 1
}

variable "ecs_memory" {
  description = "自动查询规格时的内存 GB（默认 2，最省）"
  type        = number
  default     = 2
}

variable "ecs_image_name" {
  description = "公共镜像名称（EulerOS / Ubuntu 均可）"
  type        = string
  default     = "EulerOS 2.9"
}

variable "ecs_disk_size" {
  description = "系统盘 GB"
  type        = number
  default     = 40
}

variable "eip_bandwidth" {
  description = "带宽峰值上限 Mbit/s（按流量计费时仅作限速，不按此计费）"
  type        = number
  default     = 5
}

variable "eip_charge_mode" {
  description = "traffic（按流量，最省，适合演示）或 bandwidth（按带宽固定）"
  type        = string
  default     = "traffic"

  validation {
    condition     = contains(["traffic", "bandwidth"], var.eip_charge_mode)
    error_message = "eip_charge_mode 只能是 traffic 或 bandwidth。"
  }
}

variable "allowed_ssh_cidr" {
  description = "允许 SSH 的来源网段；留空则不开放 22 端口（推荐只填你的出口 IP/32）"
  type        = string
  default     = ""
}

# ---------------------------------------------------------------------------
# RDS PostgreSQL
# ---------------------------------------------------------------------------

variable "rds_flavor" {
  description = "RDS 规格码；1U2G 单机 = rds.pg.n1.medium.2（默认最省），2U4G = rds.pg.n1.large.2"
  type        = string
  default     = "rds.pg.n1.medium.2"
}

variable "rds_version" {
  description = "PostgreSQL 版本"
  type        = string
  default     = "14"
}

variable "rds_volume_size" {
  description = "RDS 存储 GB（最小 40，步长 10）"
  type        = number
  default     = 40
}

variable "rds_database" {
  description = "初始连接库名（应用启动时自动建表，无需预建业务库）"
  type        = string
  default     = "postgres"
}

variable "rds_user" {
  description = "初始连接用户名（华为云 RDS PostgreSQL 默认管理员为 root）"
  type        = string
  default     = "root"
}

# ---------------------------------------------------------------------------
# DCS Redis
# ---------------------------------------------------------------------------

variable "redis_engine_version" {
  description = "Redis 引擎版本"
  type        = string
  default     = "5.0"
}

variable "redis_capacity" {
  description = "缓存容量 GB（0.125 = 最省，演示足够；1 = 稳妥）"
  type        = number
  default     = 0.125
}

variable "redis_cache_mode" {
  description = "single（单机，省钱）或 ha（主备）"
  type        = string
  default     = "single"

  validation {
    condition     = contains(["single", "ha"], var.redis_cache_mode)
    error_message = "redis_cache_mode 只能是 single 或 ha。"
  }
}

variable "redis_flavor" {
  description = "Redis 规格码；留空则由 cache_mode + capacity 自动查询"
  type        = string
  default     = ""
}

# ---------------------------------------------------------------------------
# Demo 鉴权与地址
# ---------------------------------------------------------------------------

variable "auth_username" {
  description = "Demo 登录用户名"
  type        = string
  default     = "admin"
}

variable "public_base_url" {
  description = "公网访问地址（如 https://skillwall.example.com）；备案未下来时可留空，部署后回填"
  type        = string
  default     = ""
}