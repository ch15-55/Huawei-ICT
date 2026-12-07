# SkillWall 华为云一键编排：VPC + 安全组 + RDS PostgreSQL + DCS Redis + ECS + EIP
# 所有密码由 random provider 运行时生成，仓库内零明文凭证。

locals {
  # PostgreSQL 连接串里的密码必须 URL 编码，否则 @ # ? 等字符会破坏 DSN。
  db_password_encoded    = urlencode(random_password.rds.result)
  redis_password_encoded = urlencode(random_password.redis.result)
  image_id               = data.huaweicloud_images_image.ecs.id
  ecs_flavor_id          = var.ecs_flavor_id != "" ? var.ecs_flavor_id : data.huaweicloud_compute_flavors.ecs.flavors[0].id
  redis_flavor           = var.redis_flavor != "" ? var.redis_flavor : data.huaweicloud_dcs_flavors.redis.flavors[0].name
  redis_azs              = var.redis_cache_mode == "ha" ? [var.availability_zone, var.availability_zone_secondary] : [var.availability_zone]
}

# ---------------------------------------------------------------------------
# 网络
# ---------------------------------------------------------------------------

resource "huaweicloud_vpc" "app" {
  name = "${var.project_name}-vpc"
  cidr = var.vpc_cidr
}

resource "huaweicloud_vpc_subnet" "app" {
  name       = "${var.project_name}-subnet"
  vpc_id     = huaweicloud_vpc.app.id
  cidr       = var.subnet_cidr
  gateway_ip = cidrhost(var.subnet_cidr, 1)
}

resource "huaweicloud_networking_secgroup" "app" {
  name        = "${var.project_name}-sg"
  description = "SkillWall demo: HTTPS in, RDS/Redis only from app host"
}

resource "huaweicloud_networking_secgroup_rule" "https" {
  security_group_id = huaweicloud_networking_secgroup.app.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = "0.0.0.0/0"
}

resource "huaweicloud_networking_secgroup_rule" "http" {
  security_group_id = huaweicloud_networking_secgroup.app.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 80
  port_range_max    = 80
  remote_ip_prefix  = "0.0.0.0/0"
}

# ICP 备案未下来时的过渡入口（自签证书 + 8443）
resource "huaweicloud_networking_secgroup_rule" "https_alt" {
  security_group_id = huaweicloud_networking_secgroup.app.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 8443
  port_range_max    = 8443
  remote_ip_prefix  = "0.0.0.0/0"
}

resource "huaweicloud_networking_secgroup_rule" "ssh" {
  count = var.allowed_ssh_cidr == "" ? 0 : 1

  security_group_id = huaweicloud_networking_secgroup.app.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = var.allowed_ssh_cidr
}

# RDS / Redis 仅允许同安全组内的 ECS 访问，绝不开放公网。
resource "huaweicloud_networking_secgroup_rule" "rds_internal" {
  security_group_id = huaweicloud_networking_secgroup.app.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 5432
  port_range_max    = 5432
  remote_group_id   = huaweicloud_networking_secgroup.app.id
}

resource "huaweicloud_networking_secgroup_rule" "redis_internal" {
  security_group_id = huaweicloud_networking_secgroup.app.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 6379
  port_range_max    = 6379
  remote_group_id   = huaweicloud_networking_secgroup.app.id
}

# ---------------------------------------------------------------------------
# 随机口令（运行时生成，length/字符集满足华为云口令策略）
# ---------------------------------------------------------------------------

resource "random_password" "rds" {
  length           = 24
  special          = true
  override_special = "-_=+"
  min_lower        = 3
  min_upper        = 3
  min_numeric      = 3
  min_special      = 2
}

resource "random_password" "redis" {
  length           = 24
  special          = true
  override_special = "-_=+"
  min_lower        = 3
  min_upper        = 3
  min_numeric      = 3
  min_special      = 2
}

resource "random_password" "ecs" {
  length           = 20
  special          = true
  override_special = "-_=+"
  min_lower        = 2
  min_upper        = 2
  min_numeric      = 2
  min_special      = 1
}

resource "random_password" "auth" {
  length  = 20
  special = false
}

resource "random_id" "jwt_secret" {
  byte_length = 32 # 32 字节 = 64 位十六进制，满足 JWT_SECRET 要求
}

# ---------------------------------------------------------------------------
# RDS PostgreSQL（单机 2U4G / 40G SSD，可用 rds_flavor 升主备）
# ---------------------------------------------------------------------------

resource "huaweicloud_rds_instance" "pg" {
  name              = "${var.project_name}-pg"
  flavor            = var.rds_flavor
  vpc_id            = huaweicloud_vpc.app.id
  subnet_id         = huaweicloud_vpc_subnet.app.id
  security_group_id = huaweicloud_networking_secgroup.app.id
  availability_zone = [var.availability_zone]
  charging_mode     = "postPaid"

  db {
    type     = "PostgreSQL"
    version  = var.rds_version
    password = random_password.rds.result
    port     = 5432
  }

  volume {
    type = "CLOUDSSD"
    size = var.rds_volume_size
  }

  backup_strategy {
    start_time = "03:00-04:00"
    keep_days  = 7
  }
}

# ---------------------------------------------------------------------------
# DCS Redis（默认单机 1G，演示足够；cache_mode=ha 可切主备）
# ---------------------------------------------------------------------------

data "huaweicloud_dcs_flavors" "redis" {
  cache_mode     = var.redis_cache_mode
  capacity       = var.redis_capacity
  engine         = "Redis"
  engine_version = var.redis_engine_version
}

resource "huaweicloud_dcs_instance" "redis" {
  name               = "${var.project_name}-redis"
  engine             = "Redis"
  engine_version     = var.redis_engine_version
  capacity           = var.redis_capacity
  flavor             = local.redis_flavor
  availability_zones = local.redis_azs
  vpc_id             = huaweicloud_vpc.app.id
  subnet_id          = huaweicloud_vpc_subnet.app.id
  security_group_id  = huaweicloud_networking_secgroup.app.id
  password           = random_password.redis.result
  charging_mode      = "postPaid"
}

# ---------------------------------------------------------------------------
# ECS（2U4G + Docker + Nginx，非 root 容器运行 SkillWall）
# ---------------------------------------------------------------------------

data "huaweicloud_images_image" "ecs" {
  name        = var.ecs_image_name
  most_recent = true
  visibility  = "public"
}

data "huaweicloud_compute_flavors" "ecs" {
  availability_zone = var.availability_zone
  performance_type  = "normal"
  cpu_core_count    = var.ecs_cpu
  memory_size       = var.ecs_memory
}

resource "huaweicloud_compute_instance" "app" {
  name              = "${var.project_name}-app"
  image_id          = local.image_id
  flavor_id         = local.ecs_flavor_id
  availability_zone = var.availability_zone
  security_groups   = [huaweicloud_networking_secgroup.app.id]
  admin_pass        = random_password.ecs.result
  system_disk_type  = "SAS"
  system_disk_size  = var.ecs_disk_size
  charging_mode     = "postPaid"

  user_data = base64encode(file("${path.module}/cloud-init.sh"))

  network {
    uuid = huaweicloud_vpc_subnet.app.id
  }
}

resource "huaweicloud_vpc_eip" "app" {
  publicip {
    type = "5_bgp"
  }

  bandwidth {
    name        = "${var.project_name}-eip"
    size        = var.eip_bandwidth
    charge_mode = var.eip_charge_mode
    share_type  = "PER"
  }
}

resource "huaweicloud_compute_eip_associate" "app" {
  public_ip   = huaweicloud_vpc_eip.app.address
  instance_id = huaweicloud_compute_instance.app.id
}